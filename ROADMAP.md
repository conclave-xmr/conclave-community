# Conclave Community roadmap

**Current priority — v0.2 recovery and reliability.** These milestones describe
planned work. Use the [release readiness checklist](docs/readiness.md) to
record evidence for each release candidate.

Conclave uses experimental Monero multisig. Use disposable test funds only.
Coordinator stability and wallet safety are tracked separately.

## v0.2 — Recovery and reliability

- [ ] Document and test encrypted backup and restoration on a clean device.
- [ ] Complete a payment after losing one device in a 2-of-3 test vault.
- [ ] Interrupt signing and broadcast, then verify that restarting cannot
      cause a duplicate signature or submission. Document how to handle
      each `HaltedPendingRecovery` outcome, including when to stay halted.
- [ ] Test upgrades with existing vaults, stale backups and relay changes.
- [ ] Require explicit mainnet confirmation in the CLI and web console.

## v0.3 — Automated testing and releases

- [ ] Run Rust and web tests in GitHub Actions on pushes and pull requests.
- [ ] Automate [isolated regtests](docs/regtest.md) with pinned Monero binaries.
- [ ] Check dependencies and independently reproduce the [release builds](docs/release.md).
- [ ] Publish signed checksums and verification instructions for release artifacts.

## v0.4 — Public beta

- [ ] Recruit testers for prolonged trials on separate devices using test funds.
- [ ] Publish setup, recovery and troubleshooting guides. Have testers follow
      them through a full vault setup, payment and recovery exercise.
- [ ] Document private vulnerability reporting, triage and patch procedures.

## v0.9 — Release candidate

- [ ] Freeze public interfaces and storage formats for the candidate.
- [ ] Commission an independent security review of the candidate commit.
- [ ] Resolve critical and high-severity findings, obtain independent retests
      and publish the review scope, results and remaining risks.

## v1.0 — Stable coordinator

- [ ] Complete the readiness checklist and publish supported platforms,
      Monero versions, networks and signing thresholds.
- [ ] Publish maintenance, upgrade and rollback policies.
- [ ] Report wallet backend safety separately. Keep the experimental warning
      for affected versions. Require upstream support and independent review
      of the integration before recommending real funds.
