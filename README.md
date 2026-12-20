<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/symbol.png" />
    <img src="assets/brand/conclave-community.png" width="240" alt="Conclave Community" />
  </picture>
</p>

# Conclave Community

Conclave is an open-source coordinator for shared Monero wallets. It lets a
group review and sign payments from separate devices, even when the signers
are online at different times. Each participant runs a local Monero wallet.
No Conclave account or hosted service is required.

Imagine a treasury with three signers and a two-signature spending rule.
One signer proposes a payment. A second can come online later, check the
recipient, amount and fee against their own wallet, and approve it. Conclave
coordinates the signing steps and submits the transaction once the wallet
has collected enough signatures. The third signer can stay offline.

> [!WARNING]
> **Experimental. Do not use real funds.** Conclave enables a multisig feature
> that [Monero v0.18.5.5](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet_rpc_server.cpp#L73)
> marks experimental. Funds could become inaccessible or be stolen. Independent
> review of Conclave is pending. The default configuration targets mainnet.
> Start with the [isolated regtest](docs/regtest.md).

## How it works

- **Set up a vault.** Choose how many signatures a payment requires. Confirm the
  verification words and full vault address with every participant over a
  separate, authenticated channel.
- **Review locally.** Use the command line or local web console.
  Each signer’s wallet decodes the proposed transaction so the coordinator can
  check recipients, amounts, fees and change before signing.
- **Exchange encrypted messages.** Signers can use Nostr relays over Tor or
  [host their own relay](docs/relay.md). Relay operators can observe some
  [delivery metadata](docs/services.md).
- **Keep a signing device offline.** Transfer signed messages using
  [files or animated QR codes](docs/airgap.md). An online participant can
  broadcast the completed payment.
- **Inspect local activity.** Run `cv status` and `cv audit` to check progress
  and identify wallet operations that stopped with an uncertain outcome.

See the [roadmap](ROADMAP.md), [architecture](specs/01-architecture.md), [release readiness checklist](docs/readiness.md)
and [contribution guide](CONTRIBUTING.md).

## Repository Layout

```text
conclave/
├── Cargo.toml                      # Rust 2024 workspace root (`unsafe_code = "forbid"`)
├── config/
│   └── config.example.toml         # Reference config for `~/.config/conclave/config.toml`
├── specs/                          # Complete modular engineering specification
│   ├── 00-overview.md              # Vision, naming conventions, threat model & invariants
│   ├── 01-architecture.md          # Topology, crate dependency DAG & POSIX filesystem layout
│   ├── 02-state-machine.md         # Deterministic DKG, Spend Epochs & Automatic Signing Baton
│   ├── 03-crypto-and-envelopes.md  # Key hierarchy, `cv1...` invites, SAS & NIP-59 Gift Wrap
│   ├── 04-wallet-backend.md        # `WalletBackend` trait, RPC isolation, verifier & FCMP++
│   ├── 05-transport-nostr-tor.md   # Multi-relay Nostr mailbox, Tor SOCKS5h & `conclave-relay`
│   ├── 06-storage-and-locking.md   # Encrypted `redb` schema, crash-safe WAL & epoch locks
│   ├── 07-cli-web-and-airgap.md    # `cv` CLI, loopback Web UI (127.0.0.1) & `.cvmsg`/QR air-gap
│   └── 08-simulation-and-roadmap.md# Chaos simulation harness & TDD milestones (M0–M3)
├── crates/
│   ├── conclave-core/              # Pure I/O-free deterministic Vault & Baton FSM
│   ├── conclave-crypto/            # Invites, SAS fingerprints, Ed25519/AEAD `ConclaveFrame`
│   ├── conclave-store/             # Argon2id + XChaCha20-Poly1305 encrypted `redb` persistence
│   ├── conclave-wallet/            # `WalletBackend`, `monero-wallet-rpc` supervisor & verifier
│   ├── conclave-transport/         # NIP-59 Gift Wrap multi-relay client & Tor SOCKS5h connector
│   ├── conclave-airgap/            # Signed `.cvmsg` file codec & fountain-coded animated QR
│   └── conclave-sim/               # Seeded multi-participant network & Byzantine fault simulator
└── bins/
    ├── conclave/                   # Main daemon, loopback Web UI & CLI (`conclave` + `cv` alias)
    └── conclave-relay/             # Optional self-hosted `.onion` / WebSocket NIP-59 mailbox relay
```

---

## Daemon Startup & CLI Usage (`conclave` / `cv`)

`bins/conclave` builds two identical entrypoints: **`conclave`** and **`cv`**. All CLI subcommands support `--json` for deterministic machine-readable output and `--vault <name-or-id-prefix>` (defaulting to the sole vault when only one exists).

### 1. Start the Local Coordinator Daemon

Create a `0700` data directory and a `0600` passphrase file (or pass `--passphrase-fd <FD>` / interactive TTY prompt in `--foreground` mode):

```bash
# Foreground daemon (systemd, Docker, or interactive passphrase prompt)
cv daemon --foreground --config ~/.config/conclave/config.toml --passphrase-file ~/.config/conclave/passphrase

# Detached background daemon (logs written to 0600 <data_dir>/daemon.log; IPC socket at 0600 <data_dir>/daemon.sock)
cv daemon --config ~/.config/conclave/config.toml --passphrase-file ~/.config/conclave/passphrase
```

Never pass wallet passwords, store passphrases, or invite tokens as daemon flags in shared logs or shell history.

See [local Linux releases](docs/release.md) for reproducible musl builds, verification and non-root Docker images.

### Optional embedded console

Use Node.js 22.13 or newer for the web build. From the workspace root, rebuild the bundle before compiling either binary whenever the frontend changes.

```bash
(cd web && npm ci && npm run build)
cargo build --release -p conclave --features web --bins
target/release/cv ui --open
# Alternatively, open the link manually on a different port
target/release/conclave ui --port 7448
```

The console attaches to the daemon for the selected data directory or starts one with the usual terminal unlock policy. Keep the terminal open. Both binaries include the assets and need no Node server at runtime. The listener binds only to 127.0.0.1, on port 7447 by default. Keep the same host and port throughout the session. For manual launch, replace the placeholder after `#token=` in the printed URL with the contents of the private `ui_session.token` file in that directory. Keep this link private. The first login consumes the file and clears the fragment. Reload restores the session from a browser cookie. **Fermer la session** or stopping the UI invalidates access. Restart the UI for a fresh link. If a forced exit left an unused token, first verify that no UI is running against that directory, then remove only the stale `ui_session.token` and relaunch.

Compare all six SAS words and the entire vault address with every participant over an independent channel before enabling spending. Repeat after a reload. On **Air-Gap**, check a physical camera by choosing **Scanner un QR**, granting permission and pointing it at a peer’s **Afficher les QR** stream. Check the import counts and confirm the camera indicator turns off on completion, **Arrêter** or navigation. With permission denied, transfer the exported `.cvmsg` using **Importer le fichier**. For a terminal-only workflow, use `cv status --verify-roster`, `cv audit` and the [offline signer guide](docs/airgap.md). Default Rust builds and regtests need neither Node nor web assets.

For browser tests, install Google Chrome or use `PLAYWRIGHT_CHANNEL=chromium` after installing Chromium with `npx playwright install chromium` in `web/`. After building the bundle, run the following from the workspace root.

```bash
(cd web && npm test)
cargo test -p conclave --features web
cargo build -p conclave --features web --bins
(cd web && npm run test:e2e)
```

The browser suite launches both debug binaries against disposable test daemons with simulated wallets and transport. Its camera uses generated video frames. Check physical camera operation separately.

### 2. Redacted Vault & Spend Workflow Examples

```bash
# Create a 2-of-3 vault (prints invite URI, compact cv1... token, and terminal QR code)
cv init --name treasury --threshold 2 --total 3 --network stagenet

# Join privately via stdin (avoids exposing the invite in process arguments)
printf '%s\n' '<REDACTED_INVITE_URI_OR_CV1_TOKEN>' | cv join - --alias bob

# Inspect local vaults, roster SAS 6-word fingerprint, balances, and sync state
cv list
cv status --vault treasury --verify-roster
cv sync --vault treasury --wait

# Propose a transfer (or --sweep-all without --amount); addresses are validated against vault network + Keccak-256 checksum
cv propose --vault treasury --to '<XMR_RECIPIENT_ADDRESS>' --amount 0.250000000000 --memo "invoice-42"
cv propose --vault treasury --to '<XMR_SWEEP_ADDRESS>' --sweep-all

# Independently verify txset via local describe_transfer, then approve, reject, or cancel
cv inspect --vault treasury
cv approve --vault treasury
cv reject --vault treasury --reason "unexpected fee"
cv cancel --vault treasury

# Verify the hash-chained tamper-evident local audit log
cv audit --vault treasury --json
```

If a wallet operation has an uncertain outcome, `cv status` and `cv audit` show `HaltedPendingRecovery` with the affected epoch and operation. JSON reports expose this current state in `recovery`, separately from the hash-chained audit entries. The daemon keeps receiving peer updates. Restarting preserves the halt and cannot force another signature or submission.

### 3. Offline participation

Follow the [offline signer guide](docs/airgap.md) for a private 2-of-3 setup, binary and armored CVMSG exchange, roster checks, explicit signer selection, approval windows and completion. Use `join --airgap` on a dedicated offline root and `--offline` for single commands there. A fully relay-free group supports setup and address verification only.

### 4. Standard Exit Codes

- `0`: Success
- `1`: Argument, input validation, or general operational error
- `2`: Security or verification failure (`TransferVerifier` mismatch, `AddressDivergence`, quarantined proposal, audit chain tampering)
- `3`: Network or Tor proxy unreachable (`tor.mode = "required"` fail-closed)
- `4`: Precondition not ready (e.g., vault still syncing, insufficient synced co-signers, no active proposal, recovery halt)

---

## Workspace verification

```bash
cargo check --workspace
cargo test --workspace
```

Run `bash tests/regtest/run.sh hybrid` for the [offline co-signer test](docs/regtest.md#offline-co-signer-and-online-broadcast). A and B use a container-local relay. C signs in a separate networkless container. A broadcasts once, restarts and imports the same handoff through a synthetic QR camera stream. The [negative control](docs/regtest.md#withhold-the-signed-handoff) verifies that B cannot take C's place after a slot expires.

Run `bash tests/regtest/run.sh two-spends` for the [isolated two-payment test](docs/regtest.md). It exercises three CLI clients, offline catchup and automatic synchronization of change.

### Monero compatibility

The [wallet mapping](specs/04-wallet-backend.md#3-monero-wallet-rpc-v01855) targets [Monero CLI v0.18.5.5](https://github.com/monero-project/monero/releases/tag/v0.18.5.5). To verify the pinned Linux binaries and mine three disposable blocks on each of two fresh offline chains, run the following from the repository root.

```bash
bash tests/regtest/run.sh fixture
```

The Docker build needs network access for the release, signer key and Rust dependencies. It verifies the signed [release manifest](tests/regtest/monero.lock) and archive digest. Tests run with networking disabled, temporary storage and no host wallet mounts. Native CLI installations stay outside version control. When updating Monero, replace the signed manifest intact, update the version in the Dockerfile and confirm the exchange behavior against real wallets before changing the simulator.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
