# Release readiness

See the [roadmap](../ROADMAP.md) for the planned release sequence.

This is a proposed checklist for a stable release. Record the commit, supported
platforms, wallet version and evidence for each item before marking it complete.

## 1. Establish the wallet safety boundary

The [RPC driver](../crates/conclave-wallet/src/rpc_driver.rs) enables
`enable_multisig_experimental`. The [pinned Monero wallet](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet_rpc_server.cpp#L73)
warns of possible loss of funds. A stable coordinator interface alone cannot
resolve that risk.

- [ ] Document the supported wallet versions, networks and signer thresholds.
  Keep the experimental warning for every affected wallet backend.
- [ ] Require explicit consent before mainnet setup across the CLI and web UI.
  Test that a fresh installation cannot accidentally initiate mainnet setup.
- [ ] Before recommending real funds, verify upstream support for the selected
  multisig implementation and review its integration independently. Removing
  the RPC flag alone is insufficient.

## 2. Demonstrate recovery

- [ ] Document backup contents, protection and restoration on a clean device.
  Test loss of one signer in a 2-of-3 vault and verify a subsequent payment
  with the surviving quorum on an isolated chain.
- [ ] Rehearse interruption during signing and broadcast. For each
  `HaltedPendingRecovery` case, document how to determine the outcome or
  when to stay halted. Verify no duplicate signing or submission after restart.
- [ ] Test stale backups, an unavailable relay and migration to new endpoints.
  Publish the limits of recovery when fewer than the required signers remain.

## 3. Qualify a release candidate

- [ ] Automate locked Rust tests, the web build and tests, and the
  [regtest scenarios](regtest.md). Include offline signing, repeated payments,
  interrupted operations and negative controls. Account for ignored tests and
  helper processes separately.
- [ ] Run the supported configurations on separate devices with disposable
  wallets. Record setup, transfer, recovery and upgrade results.
- [ ] Commission an independent review of wallet integration, signing state,
  message handling, local storage and the web console. Publish scope, findings,
  fixes and retest results. Resolve critical and high-severity findings.
- [ ] Publish a security reporting and patch policy. Verify the
  [reproducible build](release.md) independently, sign release checksums and
  provide upgrade and rollback instructions that preserve signing state.

Document the coordinator release status separately from the wallet backend
status. Cloud subscriptions and billing are independent of these checks.
