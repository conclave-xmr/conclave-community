# Contributing

Start with the [architecture](specs/01-architecture.md) and
[safety invariants](specs/00-overview.md). Explain the behavior change and add
a regression test. Run `cargo test --workspace --locked` and follow the
[web build instructions](README.md) for console changes.

Use disposable fixtures. Keep real wallet data, endpoints tied to individuals,
tokens and local paths out of commits and issue reports. For security issues,
use GitHub's private vulnerability reporting on this repository.

Contributions are accepted under MIT OR Apache-2.0, at the recipient's option.
Only submit work you have permission to license on these terms.
