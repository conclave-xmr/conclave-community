# Two consecutive multisig payments

Run from the repository root with Docker and Bash. The build downloads Rust dependencies and the signed Monero v0.18.5.5 release. The [Dockerfile](../tests/regtest/Dockerfile) pins Rust 1.85 Bookworm by digest and checks the archive against the [signed manifest](../tests/regtest/monero.lock).

```bash
bash tests/regtest/run.sh two-spends
```

Each invocation starts with empty temporary directories. Docker runs as UID 1000 with only loopback networking, no published ports and no host wallet mounts. Mainnet-formatted addresses belong to a disposable offline regtest chain. Only the fixture wallets for mining and receiving use unauthenticated loopback RPC. Each Conclave daemon manages its own authenticated wallet. Keep the fixture inside the isolated container.

## Expected evidence

1. Three independent clients agree on the 2-of-3 vault address and roster fingerprint. A separate miner pays 10 XMR to the vault once. All block rewards go to the miner.
2. B goes offline. A proposes 2 XMR. Once the relay acknowledges delivery, B restarts, catches up, inspects and approves. The first recipient verifies receipt and the clients enter epoch 2.
3. The clients synchronize the unlocked change automatically. C proposes 1 XMR to a different wallet and A approves. The clients enter epoch 3. No manual sync or second deposit occurs.

The timeline contains elapsed seconds, signer pairs, confirmed hashes, fees in piconero and audit results. Compare the final balance with 7 XMR minus the two fees. The test checks fees against decoded chain transactions, amounts against recipient wallets, and available change against all three clients. It checks each local audit chain for the expected construction, signing and submission events. The scenario has a 15-minute deadline after the build.

## Negative control

```bash
bash tests/regtest/run.sh two-spends --negative-control
```

This sets `coordinator.auto_sync_post_spend = false` for all three daemons. Expect a nonzero exit with `timeout: fresh change synchronization` **after** the first confirmed payment and valid audits. Any earlier error is a fixture or integration failure. The positive case leaves automatic synchronization at its default.

## Disconnected multisig wallet probe

Run from the repository root with Docker, Bash and Python 3 on the host.

```bash
bash tests/regtest/run.sh offline-probe
```

The host starts two disposable containers with `--network none`, private tmpfs roots, Docker logging disabled and no shared volumes or published ports. The online side runs a private regtest node, relay, A, B, miner and recipient. The signer side runs C. All five wallets use HTTP Digest authentication. The host forwards only the expected message type in each direction, with an 8 MiB limit per line and a 900-second deadline after the build. These sensitive test messages stay in pipes. This experiment exercises the wallet operations independently of Conclave framing, courier authentication and approval policy.

Before setup, the fixture must detect a restarted child's unsuccessful external connection, loopback daemon attempt and DNS datagram. It must reject malformed, oversized and off-channel messages. A separate `strace -ff -s 0` run follows the signer from launch through all wallet restarts. Only connections to the authenticated wallet on the designated loopback port are allowed. Missing coverage or an unexpected endpoint fails the run. A receives the signed set only after the trace passes.

### Monero v0.18.5.5 capability table

| Stage | Verified operation and boundary |
| --- | --- |
| Startup | Start C's `monero-wallet-rpc` with `--offline --untrusted-daemon --wallet-dir`. Set `auto_refresh(enable=false)` before `create_wallet` and every `open_wallet`. Recreate the authenticated child on each reopen. |
| Setup | `prepare_multisig(enable_multisig_experimental=true)`, `make_multisig(threshold=2)`, then two `exchange_multisig_keys` rounds with peer-only data. All three wallets report ready via `is_multisig` and agree via `get_address`. |
| Funding | The miner pays 10 XMR once. A and B independently compare the single `incoming_transfers(transfer_type="all")` output by public key, global index, amount and subaddress. A calls `export_outputs(all=true,start=0,count=1)`. C calls `import_outputs(outputs_data_hex)`, checks one import, and repeats the output comparison after reopening. |
| Key images | All three call `export_multisig_info` and `import_multisig_info(info,refresh_after_import=false)` separately from output import. Only A and B call `refresh` to restore detached chain state. C retains the matching composite key image through another reopen and uses it to sign. |
| Spend | A calls `transfer(do_not_relay=true)` for 2 XMR. A and C use `describe_transfer(multisig_txset)` to check the recipient, amount, fee, change and unlock time. C calls `sign_multisig(tx_data_hex)` once. |
| Verification | A re-describes the signed bytes and independently derives the hash via the verified wallet CLI as described below. An altered set and a false hash each result in zero calls to `submit_multisig`. |
| Settlement | A calls `submit_multisig(tx_data_hex)` exactly once. After mining, the independent recipient's `get_transfers` entry and the confirmed chain transaction must match the signed hash, expected amount and fee. Expect `confirmed payments=1`. |

The pinned [output serializer](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet2.cpp#L15120-L15189) writes public keys, indices, flags, amount and subaddress data encrypted under the view secret. The export contains no wallet secret keys. Reject unknown format versions. [Import](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet2.cpp#L15271-L15376) requires a wallet that has never refreshed from a node. It resets the transaction ID and block height, so neither field is a stable identifier across the gap. This probe covers a single output and makes no chain freshness claim for C.

The pinned [description RPC](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet_rpc_server_commands_defs.h#L699-L780) omits the signed transaction hash. [Submission](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet_rpc_server.cpp#L4638) commits before returning it. A therefore closes its wallet RPC child and runs the same release's [`monero-wallet-cli --offline` with `export_raw_multisig_tx`](https://github.com/monero-project/monero/blob/v0.18.5.5/src/simplewallet/simplewallet.cpp#L1671-L1748) locally. The CLI computes the hash from the loaded transaction and names a raw file with it. Require one nonempty result in a fresh private directory, discard it, reopen A and compare the derived hash before submission. The CLI never broadcasts. This approach needs exclusive wallet access and relies on this release's prompts and filename convention.

## Offline co-signer and online broadcast

Use Bash, Python 3.9+ and Docker from the repository root. Allow 900 seconds per scenario after the image build. The image uses Rust 1.85 and the verified Monero v0.18.5.5 binaries. It optimizes Argon2 for repeated CLI unlocks with the production key derivation parameters.

```bash
bash tests/regtest/run.sh hybrid
```

Each run uses fresh private roots in two disposable containers with only loopback interfaces. No wallet directories, ports or cameras are shared with the host. The online container runs a private regtest chain, miner, recipient, relay and two daemons. The signer container runs C through separate `cv --offline` invocations. Before any exchange it tests the connection detector against blocked external, daemon and DNS attempts. Each invocation runs under `strace -ff -s 0` with its own recorded wallet RPC port. Unexpected connections, missing traces and failed cleanup fail the test.

1. A invites B and C over private stdin. After this bootstrap, only bounded binary CVMSG files carry protocol data across the gap. A forwards C's original traffic to B and carries B's group frames to C. The host compares commitments to all three participants' address, six SAS words and roster before funding.
2. A single 10 XMR transfer funds the vault. C imports A's snapshot after B independently attests to the output set. All three must report the same usable view and two synchronized peers. A selects C for a 2 XMR payment. C independently inspects the recipient, amount, fee, change, unlock time and signer set. The host compares the inspected intent with A's before authorizing approval.
3. C approves between signing slots and closes. A new `cv --offline status` in C's window triggers signing. Another restart must preserve the pending handoff. A imports the file and submits. After restarting A, the fixture renders that file into synthetic grayscale QR frames and uses `cv import --qr-scan` to check duplicate delivery. The test also compares reconstructed bytes with the file. Physical camera performance requires the [manual check](airgap.md).
4. A returns signed completion to C. The recipient must have exactly one payment, with the fee checked on chain and unlocked change verified on A and B. Local counting proxies observe authenticated wallet calls on A and B without recording RPC bodies. A must submit once and B zero times. The test checks epoch 2, valid audit chains, A's construction, C's signature and the matching transaction hash on every participant.

The submission check creates a separate private marker before forwarding each `submit_multisig` request. A complete HTTP 401 authentication challenge removes that attempt from the count. A complete success marks it confirmed. Any unresolved attempt fails the run, even if another submission succeeded or the wallet restarted. Only empty marker files survive between invocations in the client's temporary home.

Every hybrid run includes `python3 -B tests/regtest/test_meter.py`. This loopback-only control sends a challenge and a successful response, then consumes another request and closes the socket without responding. It requires the counter to reject that unresolved submission.

### Withhold the signed handoff

Run this assertion in Bash. Exit 1 is expected only after C has signed and restarted. After C's slot expires, B must reject approval as an ineligible signer. The test then observes the unpaid recipient, empty transaction pool and zero wallet submissions for at least 30 seconds. C must remain pending. The final diagnostic appears only after audits, isolation checks and cleanup succeed.

```bash
set -eu
log=$(mktemp)
trap 'rm -f "$log"' EXIT
result=0
bash tests/regtest/run.sh hybrid --negative-control >"$log" 2>&1 || result=$?
cat "$log"
test "$result" -eq 1
grep -Fq 'C signed and restarted with pending handoff' "$log"
grep -Fq 'expired slot, B denied, 30s unpaid, submit_multisig calls=0' "$log"
test "$(tail -n 1 "$log")" = 'timeout: handoff withheld'
```

### Recorded hybrid runs

On Linux arm64 containers with Docker 29.8.2 and the pinned versions above, the following runs each used fresh wallets. Times exclude the image build. The hashes belong to the disposable regtest chains. Each positive run confirmed exactly one 2 XMR receipt, checked the fee and change and reached epoch 2 on all three clients. The signer passed every launch trace with zero unexpected connection attempts. The host verified container cleanup in all three cases.

| Case | Elapsed | Audit entries A / B / C | Confirmed transaction or diagnostic |
| --- | ---: | --- | --- |
| Withheld handoff | 330.0 s | 4 / 3 / 5 | `timeout: handoff withheld` (exit 1) |
| File and QR replay, first run | 333.8 s | 6 / 5 / 6 | `820ed3a31a4aaf440c0bafefdc7e287b3085d7fb49058c1bef2a713ecf6cdd67` |
| File and QR replay, second run | 293.5 s | 6 / 5 / 6 | `355c8eafdeace36f40475d938f189fc3b36ea390023d6f7f351023735a9e5e0f` |
