# Offline CVMSG transfer

## File exchange with an offline signer

Use disposable funds on a private test network. A creates a 2-of-3 vault, proposes the payment and broadcasts. A and B communicate over the relay. B independently checks the output set. C has no external connectivity. A carries signed messages between the relay and C. All three participants must support the same offline protocol revision.

To rehearse the full exchange with disposable funds, use the [Docker regtest](regtest.md#offline-co-signer-and-online-broadcast). It checks that C can reopen between each key exchange round. The wallet adapter restores Monero v0.18.5.5's in-memory multisig opt-in before `make_multisig` on a reopened wallet. The original signed first-round message remains authoritative. Operators do not repeat the join or exchange new first-round data.

## Prepare three separate hosts

Use the same network on all three. These examples assume stagenet, a private relay and a working stagenet node and Tor configuration on A and B. Use pinned Monero v0.18.5.5 wallet binaries. Set `WALLET_RPC` to the absolute path to `monero-wallet-rpc` with `monero-wallet-cli` alongside it. On each machine, prepare a different local passphrase file at `$HOME/.config/conclave/unlock` with mode 0600. Use a private working directory and a dedicated data root on each machine. Never copy a wallet, unlock file, database or key between machines.

```sh
umask 077
export CONCLAVE_DATA_DIR="$HOME/.local/share/conclave-demo"
mkdir -m 700 -p "$CONCLAVE_DATA_DIR" "$HOME/conclave-exchange"
cd "$HOME/conclave-exchange"
```

On **A and B** set `ONLINE_CONFIG` to the local TOML file with private relay, daemon and Tor settings. Run this in a separate terminal with the same environment. Keep it running during the exchange.

```sh
cv daemon --foreground --network stagenet --config "$ONLINE_CONFIG" \
  --monero-wallet-rpc-bin "$WALLET_RPC" --passphrase-file "$HOME/.config/conclave/unlock"
```

On **C** disable external networking independently. Leave loopback available for the authenticated wallet child. Use a clean configuration without relay, proxy or daemon endpoints. The invitation can contain relay hints. Joining with `--airgap` keeps C offline across restarts. Use this shell function on C for every command below.

```sh
cold() {
  cv --offline --network stagenet --monero-wallet-rpc-bin "$WALLET_RPC" \
    --passphrase-file "$HOME/.config/conclave/unlock" "$@"
}
```

`--offline` takes the root and vault locks for one invocation. It cannot take over a running daemon or an online root. Alternatively, after joining, run a dedicated daemon on C with the same local options, omitting `--offline`. It inherits the stored policy and processes ticks automatically. Use plain `cv` against it. A broken socket never changes modes.

## Invite and verify

On A, capture the invitation privately. Avoid shell tracing, terminal recordings and logs. This example uses `jq`. Give only the secret `invitation` file to B and C through a confidential authenticated channel.

```sh
cv init --network stagenet --name vault --alias A --threshold 2 --total 3 --json |
  jq -er .invite_token > invitation
```

On B run `cv join --network stagenet --alias B - < invitation`. On C run `cold join --alias C --airgap - < invitation`. A URI also works on stdin. Secure the invitation after use. Commands below assume one vault per root. With multiple vaults, add `--vault vault` or a unique hexadecimal ID prefix.

Start with C's join. Carry each output to the next host before its import. Use fresh filenames every pass. The armor flag is optional in either direction.

```sh
# C
cold export --out c01.cvmsg
# A
cv import c01.cvmsg
cv export --armor --out a01.cvmsg
# C
cold import a01.cvmsg
cold status --verify-roster
```

Repeat C → A → C through roster agreement, key exchange and address verification. On A and B use `cv status --verify-roster`. Before pinning, omit `--peer` to export the shared bootstrap queue. Once seats are assigned, take **zero-based** seat numbers from the verified roster. Record the actual numbers as `A_SEAT`, `B_SEAT` and `C_SEAT` on the machines that need them. Aliases and join order do not determine seat numbers. Use this loop with a new `ROUND` each pass.

```sh
# C
cold export --peer "$A_SEAT" --out "c-$ROUND.cvmsg"
# A
cv import "c-$ROUND.cvmsg"
cv export --peer "$C_SEAT" --out "a-$ROUND.cvmsg"
# C
cold import "a-$ROUND.cvmsg"
cold status --verify-roster
```

A relays C's original group traffic to B and includes B's original group messages in exports to C. If exchanging directly with B, substitute B's seat on C and C's seat on B. Recipient-specific files must go to the named recipient. Omit `--peer` only when a single destination has pending traffic.

**Before funding**, require Active on every host. Compare the full address, all six hyphen-separated SAS words and the roster identities over an independent authenticated channel. Verify that the output source is A. Stop on any mismatch. Active/Syncing is expected before funding.

## Agree on outputs and sign

1. Fund the verified address with disposable test funds and wait for unlocked outputs. Run `cv sync` on A and B. Repeat the file loop so C receives A's snapshot and B's independent attestation, and the online peers receive C's partial key images. A changed view needs a fresh exchange. Check `status --json` for matching `airgap.view_digest`, epoch and sequence, `view_usable` true and the required synchronized peers. On A check that C's roster entry is synced. C has no independent chain confirmation. A single-source warning means no independent observer attested.
2. On A set `RECIPIENT` to the intended test address and run the proposal below. Select exactly M−1 other synchronized seats with repeated `--signer`. The source is included automatically. Hybrid sweeps and offline construction are unavailable.

```sh
cv propose --to "$RECIPIENT" --amount 2.000000000000 --signer "$C_SEAT"
cv export --peer "$C_SEAT" --out proposal.cvmsg
```

3. On C import and inspect locally. Check the proposal ID, recipients, exact amounts, fee, change address and amount, intent hash, unlock time and selected signing identities against the intended payment. Stop if verification fails or A and C are not exactly the selected seats.

```sh
cold import proposal.cvmsg
cold inspect
```

4. If correct, set `PROPOSAL_ID` to that ID and run `cold approve "$PROPOSAL_ID"`. Import alone never approves. A durable approval can wait for baton ownership. Keep clocks accurate. The lease is 120 seconds, fallback slots are 60 seconds and the guard is 10 seconds. The displayed local window uses Unix milliseconds and excludes the end instant. During that window run `cold status` to advance an already approved intent by one tick. The actor rechecks ownership, eligibility and the transfer. B cannot replace C when a slot expires. An unavailable signer can stall the payment. Use only a valid cancellation or rejection quorum.
5. When C shows `airgap.pending_handoff`, return the signed result to A. A verifies it and submits. A sends completion to B over the relay. Return completion to C and exchange any remaining batches and receipts.

```sh
# C
cold export --peer "$A_SEAT" --out handoff.cvmsg
# A
cv import handoff.cvmsg
cv status
cv export --peer "$C_SEAT" --out completion.cvmsg
# C
cold import completion.cvmsg
cold status
cold audit
```

Check epoch 2 and `audit` on all three hosts and independently check the recipient on the online chain. Until authenticated completion arrives, C remains pending. A is the sole broadcaster. There is no external submission command.

## Relay-free setup and recovery

For setup without any relay, use a separate offline root on each machine. On A run `cold init --airgap --name vault --alias A --threshold 2 --total 3 --json | jq -er .invite_token > invitation`. On B and C use `cold join --alias B - < invitation` and `cold join --alias C - < invitation` respectively. The invitation forces offline mode. Exchange every participant's bootstrap files with every other participant. After pinning, use separate `--peer` exports for each other seat. Compare the address, SAS and identities as above. This topology supports setup and file exchange only. It has no online source for settlement.

- Use private local staging directories on filesystems supporting hard links. Export creates a fresh 0600 file and refuses existing names and symlinks. Copy the completed file to secure media. Import accepts regular files, up to 12 MiB armored or 8 MiB binary with at most 256 frames. A checksum protects framing. Signed originals establish authenticity.
- Export leaves custody unchanged. Only authenticated receipts release retained originals. A pending count can include replaceable receipts even after setup or settlement. Track phase and epoch for completion. At quota pressure, exchange signed receipts before retrying. Reuse a received file after an interruption or failed transfer. Never delete local state to clear a backlog.
- Import reports `applied`, `duplicate`, `deferred` and `rejected`. Earlier accepted frames survive a later error. Deferred frames may need earlier rounds or keys. Continue exchanging files and check delivery errors. Rejected frames require investigation. JSON counts remain on stdout for a completed import with rejected frames, and stderr reports exit 2. `airgap.last_import` records the latest completed bundle's counts and local time across restarts. It excludes background retries. An interruption between a frame commit and the report write can leave the previous summary.
- Exit 0 means success, 1 an input or operational error, 2 verification failure, 3 unreachable transport and 4 an unmet precondition. Check `status` for a busy root, empty queue, missing signatures, synchronization or recovery. On conflicting views, uncertain wallet effects or `HaltedPendingRecovery`, stop signing, preserve the wallet and vault, and inspect `audit` and the named recovery operation. Never reset reservations, sign again or submit manually.

## Choosing a file or QR

Use a binary `.cvmsg` file for bundles over 256 KiB, when a symbol will not fit the display, or when a camera cannot reliably read the stream. The file codec supports up to 8 MiB of binary data and 256 frames. ASCII armor is available for file transfer. Both transfer methods carry the same binary CVMSG, including its header and checksum. Keep files private and keep symbols out of logs.

A scan can begin midstream. Keep scanning until the decoder releases the complete bundle. A duplicate or damaged symbol does not advance progress. After 60 seconds without an independent block, the decoder discards its partial transfer. Restart the scan or switch to a file if progress stalls. Completion verifies transport integrity. The receiving application must still authenticate the enclosed frames.

### Animated QR on two devices

Use a private ANSI terminal with an alternate screen, UTF-8 half blocks,
black and white colors and a monospace font with cells about twice as tall
as they are wide. Start at 80 columns by 40 rows. Enlarge the terminal for
larger fragments. The sender fits the stream to the initial terminal size
and displays seven symbols per second on interactive stderr. Do not record,
share or redirect the terminal. With `--json`, stdout carries only the
final summary. Use either `--qr` or `--out PATH`. Armor only applies to files.

Install a trusted local `ffmpeg` executable on the receiver's PATH before
disconnecting it. Use a local camera supported by AVFoundation on macOS
(default camera at 30 FPS) or V4L2 on Linux (`/dev/video0`). Allow camera
access for the terminal or process on macOS and check device permissions
on Linux. The CLI asks FFmpeg for video only, scales and pads to 640 × 480
grayscale at 14 FPS and decodes frames in memory. The CLI accepts no camera
URL. It closes capture on success, failure or Ctrl-C. If no complete video
frame arrives for 15 seconds, check camera access and retry or use a file.

For a manual check, use two disposable test vault participants from the
setup above. Keep C disconnected throughout.

1. On C run `cold export --qr` for the pending join. On A run
   `cv import --qr-scan`. Aim the camera at the entire square including
   its white border. Keep the display steady, in focus and free of glare.
2. Interrupt the scan with Ctrl-C before it completes. Expect exit 1 and
   no new import summary. Restart the scan midstream and wait for the
   applied count. A completed scan enters the ordinary import path.
3. Press Ctrl-C on C to finish displaying. Expect exit 0 and the export
   summary. Display never acknowledges a delivery. Export the same pending
   join to a fresh file and import it on A to check the duplicate count.
4. Reverse directions for the next round, using `cv export --qr` and
   `cold import --qr-scan`. As with files, add `--peer SEAT` if multiple
   destinations have pending frames. Compare the SAS and address before
   funding.

The headless test `cargo test -p conclave --test airgap_qr --locked`
reconstructs a 1,176-byte bundle from rendered terminal glyphs in synthetic
640 × 480 images after skipping four symbols and dropping six of the next
40. It also checks a 776-byte single-symbol bundle. These are synthetic
measurements. Actual camera focus, light and font rendering can limit
throughput. The larger loss and memory tests below measure the UR decoder
separately from optical capture.

## Wire format and limits

The encoder wraps the binary CVMSG in one definite-length CBOR byte string and encodes it as standard UR `bytes`. A single symbol repeats if the CBOR fits. Otherwise the initial symbols contain successive source blocks and later symbols contain fountain combinations. Block size defaults to at most 800 bytes. The renderer can lower this with `Encoder::with_fragment_size`. Bytewords, indices and checksums add display overhead.

The decoder accepts one session at a time. It checks the Bytewords CRC, URI indices, block geometry, message length and fountain checksum metadata. It rejects conflicting sessions and uses local BLAKE3 fingerprints to deduplicate parts. On reconstruction it checks zero padding, the fountain message CRC and the exact CBOR and binary CVMSG framing, including the CVMSG checksum. No extra fingerprint appears on the wire.

The 256 KiB cap includes all binary CVMSG framing. The CBOR wrapper adds at most five bytes. Before allocating session state or sampling fountain indices the decoder caps symbols at 1,704 ASCII bytes and validates a maximum of 4,096 source blocks. A smaller display requiring more blocks calls for file transfer.

Only independent equations and their fingerprints are retained. With 4,096 blocks the bit matrix takes 2 MiB, padded block data takes at most 262,948 bytes, and the fingerprint map holds at most 4,096 entries. Temporary sampler arrays scale with the bounded block count. Reconstruction takes one padded message buffer. The decoder budget is 16 MiB.

## Verification

Run `cargo test -p conclave-airgap --test qr_stream --locked`. The independent reference fixtures come from Blockchain Commons [bc-ur tests](https://github.com/BlockchainCommons/bc-ur/blob/master/test/test.cpp), specifically `test_single_part_ur` and the 20 symbols from `test_ur_encoder`. The fixtures contain ordinary bytes, so the decoder must pass UR validation and then reject their CVMSG headers.

For seeds 0–99 at each of 300 bytes, 60 KiB and 256 KiB, all 300 transfers recovered within `3 × source blocks + 32` transmitted symbols. This includes a delayed start, shuffling, at least 15% loss, additional corrupted symbols and duplicate scans. Other loss patterns may require more time.

On Apple Silicon macOS, an isolated run of `qr_peak_memory` with 4,096 blocks of 64 bytes reached a peak resident size of 6,701,056 bytes (6.39 MiB). This measures the whole test process, including the encoder, original bundle, test harness and decoder. The measurement used Python's `resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss` after launching the built integration-test executable directly with `qr_peak_memory --exact` as its only child. This test exercises a full matrix and mixed fountain symbols without camera hardware.

## Offline delivery revision 1

A group with any offline join must agree on routing before starting wallet key exchange.
All messages use frame version 1, canonical CBOR and the existing Ed25519
signature over the BLAKE3 derive-key digest in domain `conclave.frame-sig.v1`.
The signed fields include the vault ID, epoch, sender signing key, sequence hint,
timestamp and complete tagged payload. The original ID is computed over the
signed frame in domain `conclave.msg-id.v1`. Neither an outer relay event nor a
file checksum authenticates the author.

* An online member sends the unchanged `JoinRequest`. An offline member sends
  only `OfflineJoin`, with the same five join fields and `revision = 1`.
  Both require the existing join proof. Replacing the tag or dropping the
  revision breaks the signature. Legacy participants cannot count the join.
* `HybridAgreement` carries the exact roster hash, delivery mode by canonical
  seat, optional source, ordered observer set and revision. The online creator
  proposes its own seat. Other members check all fields and countersign. Every
  other online seat is an observer. A fully offline group signs a null source
  and no observers. Each seat must sign both the roster and identical agreement.
  Joins, roster commits and agreements use the bootstrap key and epoch zero.
* A `Receipt` uses the roster key and epoch zero even during spending. Its
  recipient is the signing key of the destination that accepted the originals.
  It must equal the verified frame signer in the pinned roster. It lists 1 to
  256 accepted original IDs. A holder may clear only (signer, ID) entries in
  this vault. Receipts are group control messages so that the same signed
  evidence reaches any courier holding a copy. They never acknowledge each
  other. Each signer refreshes its recent acceptance window on redelivery.
  A newer receipt can replace that signer's previous control message. A lost
  receipt leaves the original pending for retransmission.
* A and B use relay mailboxes. A also carries group traffic in both directions
  for C. Relay forwarding preserves C's exact sealed bytes and uses fresh outer
  wraps. If B’s receipt is lost, carry C’s still-pending copy for B back
  through A. A forwards the original to the online members’ personal
  mailboxes, even for an old join. B regenerates its signed receipt without
  rerunning the wallet. Duplicate retries share a pending relay entry per
  destination and relay ingress never forwards the original again.
  Direct offline pairs exchange files. The source routes each signed
  output snapshot only to its named offline seat.

### Test vectors

Use byte arrays encoded as CBOR arrays of unsigned integers. For seats 0, 1,
2 with online creator 1 and offline seat 2, the signed agreement has modes
`{0: Online, 1: Online, 2: Offline}`, source `1`, observers `[0]` and revision
`1`. With three offline joins the modes are all `Offline`, source `null` and
observers `[]`. A receipt for seat 2's signing key signed by seat 0 is invalid,
even if seat 0 also received those IDs. The courier integration tests pin the
legacy canonical join and first exchange bytes and exercise signed delivery.

## Agreed output views

After unanimous roster, routing and address agreement, fund the shared
address and let the online wallets refresh. The source A announces a
`View` to online observers in an `OutputAttestation`. A sends each offline
member its own signed `OutputSnapshot`. B signs an `OutputAttestation` for
that view only when its own wallet produces the same fingerprint. Carry
all observer signatures to C as well as C's snapshot. A can forward B's
original signed frame. Only A can originate the snapshot. With no
independent observer, C relies entirely on the single source.

C knows which outputs were imported and who attested to them. **C cannot
verify chain freshness or confirmations.** Assess the source and observer
identities against the signed agreement. Neither an imported balance nor
an attestation authorizes a payment.

### Digest format

Each digest uses BLAKE3 derive-key mode with the stated context and
concatenated binary fields. All three results are 32 bytes.

* `conclave.wallet.hybrid-output-fingerprint.v1` hashes the little-endian
  u64 output count followed by sorted account-zero tuples. Sort by raw
  32-byte output public key, u64 global index, u64 atomic amount, u32
  subaddress major and u32 minor, comparing integers numerically. Encode
  each integer little-endian. Compact import loses height and transaction
  ID. Key images and spent flags can change during sync. Exclude these
  fields so the same outputs have the same identity on A, B and C.
* `conclave.hybrid.output-view.v1` hashes the 32-byte vault ID, big-endian
  u64 epoch, big-endian u64 sequence, 32-byte previous digest and 32-byte
  fingerprint. Each epoch begins at sequence 1 with 32 zero predecessor
  bytes. The next sequence increases by one and commits to the accepted
  digest, including when outputs change at the same height.
* `conclave.hybrid.output-snapshot.v1` hashes that view digest, the big-endian
  u16 source seat, big-endian u16 recipient seat and exact encrypted wallet
  export bytes. The source signs the original frame including view, recipient,
  digest and export. The receiver checks the source against the signed
  agreement and the recipient against its own seat.

For a vault ID of 32 bytes `01`, epoch 1, sequence 1, zero predecessor and
32 fingerprint bytes `07`, the view digest is
`e7422e4184bf6ef7745f427cb4db1c45e64bc2d38d62b6588478d1bf9cf0d46a`.
For source seat 0, recipient seat 2 and the synthetic single byte `07`,
the snapshot digest is
`eccc5b260b1e9acb4a5b0b06d18d36db821ece3a54e40ee49227f5d023a230b4`.

### Recovery and signing eligibility

A repeated view is idempotent. Missing predecessors must arrive in order.
Conflicting signed histories block signing. A proposal pins its view until
a valid abort or completion. For a new candidate, previous partial images
and eligibility expire. Exchange fresh signed `ViewSync` frames carrying
the agreed view and each member's partial key images before selecting
signers. An early export can wait in the bounded future-frame queue.

Before importing, C durably records both the previous head and the agreed
candidate, including the authenticated snapshot. Only a matching local
wallet fingerprint permits committing the candidate. On interruption C
reads the local wallet without refreshing or repeating the import. A
different or unreadable result halts recovery, even when it matches the
previous head. Preserve the encrypted store and wallet together. Never
delete the pending marker or reset a reservation to force a retry.

### Outputs changed before all observers voted

Check `last_wallet_error` in `cv status --json` or run `cv sync` on the
online members. If local outputs differ from a pending signed candidate,
sync halts and the warning survives restart. Check that the source and
observers have finished refreshing against their intended chains. A lagging
observer resumes automatically when its wallet matches the signed view.
A delayed vote alone cannot override a mismatch.

If a new deposit permanently changed the set before observers could attest,
stop funding and preserve each wallet and vault store for recovery. The
current protocol has no safe way to replace that pending view. Never roll
back the wallet, erase a vote, reuse its sequence or skip a predecessor.

## Returning a signed payment

The final signer C returns the sealed handoff to the online proposer A.
Only A can broadcast this proposal. A vault with every member disconnected
can finish setup and verify its address, but settlement needs a connected
broadcaster. Importing a bundle never changes a member’s connectivity.

C saves the signed transaction, its expected hash, and the queued handoff
in one checkpoint. Keep the vault and wallet together. C can export the
same queued frame after restart without signing again. A receipt confirms
delivery only. C waits for A’s signed completion even after that receipt.

A checks the final signer’s signature and signing window, the selected
members in signing order, and the preceding checkpoint against its own
active proposal. A runs the local transfer verifier again and derives the
expected transaction hash independently using its offline wallet CLI.
Let this operation finish while A owns the wallet lock. A rejected handoff
does not authorize submission. For a missing intermediate checkpoint,
import the earlier baton first and transfer the handoff again.

A reserves submission durably before contacting the wallet. Repeating a
file or QR import cannot repeat the broadcast. If the wallet response
is lost, the returned hash differs, or A stops before saving the result,
preserve A’s wallet and store for recovery. Never remove the reservation
or resubmit manually.

After a matching success, A sends a signed `TxSubmitted`. Return it to C.
C checks A’s identity, proposal, exact signer order and pending hash. B
checks the completion against the proposal as an observer. The next epoch
starts with fresh synchronization. This reports A’s submission and gives
C no independent proof of chain confirmation.

For a threshold of one, A’s construction already supplies the only
signature. A verifies the signed set and its hash locally before reserving
submission. Other members accept only A’s signed completion naming A as
the sole signer. They receive no signed transaction set.
