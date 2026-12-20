# 07 — CLI (`cv`), Loopback Web UI & Air-Gapped `.cvmsg` / QR Mode

- **Status:** Draft v0.1.0
- **Crates:** `bins/conclave`, `conclave-airgap`
- **Depends on:** `01-architecture.md`, `02-state-machine.md`, `03-crypto-and-envelopes.md`

---

## 1. CLI Ergonomics (`conclave` & `cv` Alias)

Installing `bins/conclave` builds two identical entrypoints: **`conclave`** and **`cv`**. Every command supports `--json` for deterministic scripting and automation, and `--vault <name-or-id-prefix>` (defaulting to the sole vault when only one exists).

### 1.1 Command Tree

```text
cv init       --name <NAME> --threshold <M> --total <N> [--network mainnet|stagenet|testnet] [--airgap]
              Creates a new vault room, spawns its isolated wallet, and outputs the invite URI,
              compact `cv1...` token, and terminal QR code.

cv join       <INVITE_URI_OR_CV1_TOKEN> [--alias <NAME>] [--airgap]
              Joins an invited vault room and automatically runs background DKG rounds to completion.

cv list       [--json]
              Lists all local vaults with threshold (M/N), status (Joining/Kex/Active/Faulted),
              current epoch, unlocked/total XMR balance, and pending action count.

cv status     [--vault <V>] [--verify-roster] [--json]
              Shows vault primary XMR address, SAS 6-word roster fingerprint, co-signer sync freshness,
              active epoch state, and signing baton progress.

cv sync       [--vault <V>] [--wait]
              Triggers immediate wallet refresh + `export_multisig_info` / Nostr mailbox sync.

cv propose    --to <XMR_ADDR> --amount <XMR> [--to <ADDR2> --amount <XMR2> ...] [--memo <TEXT>] [--sweep-all]
              Constructs a spend proposal, verifies it locally via `describe_transfer`, locks the epoch,
              and dispatches `ProposalCreated` + Baton(step=1).

cv inspect    [<PROPOSAL_ID>] [--vault <V>] [--json]
              Runs independent local `describe_transfer` on the proposal's txset and prints verified
              recipients, atomic amounts, fee, change address check, eligible signers, and baton holder.

cv approve    [<PROPOSAL_ID>] [--vault <V>]
              Records durable `LocalApprovalIntent` pinned to the locally verified transfer summary.
              Signs immediately if holding the baton, or arms automatic background verify-and-sign
              as soon as the baton arrives—no second manual click required.

cv reject     [<PROPOSAL_ID>] [--reason <TEXT>] [--vault <V>]
              Broadcasts `RejectionSignal`; aborts epoch immediately if rejection quorum (N - M + 1) is met.

cv cancel     [<PROPOSAL_ID>] [--vault <V>]
              Cancels own proposal if no second signer has signed yet (`step == 1`).

cv export     --out <PATH.cvmsg> [--qr] [--vault <V>]
              Exports pending outbox frames for an air-gapped vault as a signed `.cvmsg` file or QR stream.

cv import     <PATH.cvmsg | --qr-scan> [--vault <V>]
              Verifies and ingests an offline `.cvmsg` file or scanned QR stream, advancing the local FSM.

cv daemon     [--foreground]
              Runs the background coordinator daemon (Nostr/Tor mailbox sync + wallet RPC supervisor).

cv ui         [--port 7447] [--open]
              Starts (or attaches to) the daemon and serves the local loopback Web UI on 127.0.0.1.

cv audit      [--vault <V>] [--json]
              Prints and verifies the hash-chained tamper-evident local audit log.
```

### 1.2 Standard Exit Codes
- `0`: Success
- `1`: General operational / CLI argument error
- `2`: Security / verification failure (`TransferVerifier` mismatch, `AddressDivergence`, bad signature)
- `3`: Network / Tor unreachable (`tor.mode = "required"` fail-closed)
- `4`: Precondition not ready (e.g., fewer than $M - 1$ co-signers synced for current outputs).

---

## 2. Embedded Loopback Web UI (`127.0.0.1:7447`)

To give treasuries and non-CLI co-signers a clean, DocuSign-clarity interface without shipping Electron bloat or remote web servers, `conclave` embeds a single-binary `axum` web server with static compiled assets.

### 2.1 Loopback Security Hardening (Defeating `A5` Browser Attacks)
Binding to `127.0.0.1` alone is **not** enough—any malicious website open in another browser tab could attempt cross-origin POSTs or DNS rebinding (`attacker-domain.com -> 127.0.0.1`). `conclave::web` enforces four mandatory guards:
1. **Strict Loopback Socket Check:** Refuses to bind any non-loopback IP (`IpAddr::is_loopback()` enforced in code; binding `0.0.0.0` is rejected).
2. **`Host` Header Pinning:** Rejects every HTTP request whose `Host` header is not literally `127.0.0.1:<port>` or `[::1]:<port>` (blocks DNS rebinding completely, even `localhost` if rebindable).
3. **Per-Session Ephemeral Auth Token:** Generates a 256-bit random session token on startup (`ui_session.token`, `0600`), exchanged once via bootstrap URL (`http://127.0.0.1:7447/#token=...`) into an `HttpOnly; SameSite=Strict` cookie + `X-Conclave-CSRF` header requirement on all state-mutating (`POST`/`DELETE`) endpoints.
4. **Strict CSP:** `Content-Security-Policy: default-src 'self'; connect-src 'self'; script-src 'self'; frame-ancestors 'none'`—zero external fonts, CDNs, or analytics requests ever leave the browser.

### 2.2 Core Screens
1. **Vaults Overview:** Cards showing each vault's $M$-of-$N$ badge, Tor circuit health indicator, sync readiness (`3/3 Key Images Synced`), and unlocked XMR balance.
2. **Guided Vault Setup Wizard:** Live progress stepper (`Seat 2/3 Joined` → `DKG Round 1/3` → `DKG Round 2/3` → `Address Verified`) with QR invite display and 6-word SAS roster check badge.
3. **Proposal Review & One-Click Approval Card:**
   - Displays **Locally Verified via `describe_transfer`** badge in green (or full-screen red quarantine banner if tampered).
   - Exact recipient address(es) with chunked readability highlighting (`44Affq...8b2K`), XMR amount, network fee, encrypted memo, and **Visual Baton Track** (`Alice [Signed] ──▶ Bob [Pre-Approved · Waiting Baton] ──▶ Carol [Pending]`).
   - Air-gap toggle on the same card to download/upload `.cvmsg` or display/scan animated QR codes via browser camera (`getUserMedia` strictly local in browser).
4. **Tamper-Evident Audit Log:** Chronological ledger of every DKG round, key-image import, proposal, verification hash, baton signature, and broadcast `txid`.

---

## 3. Air-Gapped Workflow: `.cvmsg` & Animated QR (`conclave-airgap`)

Co-signers holding high-value backup or cold treasury keys on a permanently air-gapped laptop can participate in **any** Conclave vault—either in a 100% offline vault (`--airgap`) or a **hybrid vault** where 2 co-signers coordinate over Nostr+Tor and the 3rd cold co-signer imports/exports `.cvmsg` / QR from one of the online peers!

### 3.1 `.cvmsg` File Format (`CVMSG\x01`)

#### Binary Encoding
```text
Offset  Length  Field
0       6       Magic bytes: b"CVMSG\x01"
6       32      `vault_id` (allows quick vault routing before decryption)
38      2       `frame_count: u16` (big-endian; bundles 1..N pending outbox frames in one file!)
40      ...     Repeated `[u32_be(frame_len) || SealedConclaveFrame]`
EOF-32  32      `BLAKE3("conclave.cvmsg-checksum.v1" || all_preceding_bytes)` (detects USB bit-rot/truncation)
```

#### ASCII-Armored Mode (`--armor`)
For pasting through serial consoles or text-only channels, `.cvmsg` supports PEM-style Base64 armor:
```text
-----BEGIN CONCLAVE MESSAGE-----
Version: 1
Vault: c7f4a91e8b2041d3

Q1ZNU0cB...
-----END CONCLAVE MESSAGE-----
```

### 3.2 Multi-Frame Fountain-Coded Animated QR Streams
Because Monero `prepare_multisig` (~300 B) fits in a single QR code, whereas `export_multisig_info` or `multisig_txset` (10–60 KiB compressed) exceeds a single QR code's ~2.9 KiB binary capacity:
- `conclave-airgap::qr_stream` encodes any `.cvmsg` payload into a sequence of **`800-byte` QR frames** at `6–8 FPS` using **Luby Transform / Fountain coding** (rateless erasure frames with `BLAKE3` frame & message checksums, compatible with standard UR `bytes` framing):
  - An air-gapped camera starting mid-loop or dropping 15% of frames due to screen glare still reconstructs 100% of the `.cvmsg` payload in a single pass without bidirectional handshakes!
