# `conclave-relay` — Self-Hosted Private Mailbox Relay

`conclave-relay` is an optional, standalone Nostr mailbox relay for Conclave groups. It stores and forwards opaque NIP-59 Gift Wrap events (`kind: 1059`) on behalf of offline or asynchronous signers without ever decrypting or inspecting event payloads.

## Protocol & Policy

- **Supported NIPs:** `[1, 11, 40, 59]`
  - **NIP-01:** `EVENT`, `REQ` (requiring `#p` recipient filters, optional `kinds`, `since`, `until`, `ids`, `authors`, `limit`), `CLOSE`, `EOSE`, `OK`, `NOTICE`, `CLOSED`.
  - **NIP-11:** Served on the same TCP listener for `GET /` with `Accept: application/nostr+json`, returning `Content-Type: application/nostr+json` including `limitation.max_message_length` and `supported_nips`.
  - **NIP-40:** Rejects already-expired events on ingest and periodically prunes expired records in the background.
  - **NIP-59:** Accepts only `kind: 1059` events with a valid id/signature and exactly one valid secp256k1 `#p` recipient pubkey.
- **Connection Protections:** Enforces maximum WebSocket message/frame size (including fragmented messages) and bounded per-connection outbound queues (closing lagging slow readers cleanly).

## CLI Usage

```sh
conclave-relay --data-dir /var/lib/conclave-relay
```

| Flag | Default | Description |
|---|---|---|
| `--listen <ADDR>` | `127.0.0.1:7448` | TCP bind address (loopback by default). |
| `--data-dir <PATH>` | *(required)* | Directory for `state.redb` (enforced `0700` dir, `0600` db file on Unix). |
| `--max-bytes <BYTES>` | `536870912` (512 MiB) | Maximum storage budget before FIFO arrival-order eviction and compaction. |
| `--max-message-bytes <BYTES>` | `8388608` (8 MiB) | Maximum WebSocket message/frame length and NIP-11 `max_message_length`. |

### Local Loopback Verification

Verify NIP-11 discovery locally:

```sh
curl -sS -H 'Accept: application/nostr+json' http://127.0.0.1:7448/
```

For isolated local development/testing only (with `network.tor.mode = "disabled"` in test environments), clients can point directly at `ws://127.0.0.1:7448`.

## Quotas & Retention

- **Storage budget (`--max-bytes`):** `state.redb` enforces bounded disk usage by evicting the oldest arriving events (FIFO) and compacting when needed.
- **Large envelopes (`--max-message-bytes`):** Default `8 MiB` accommodates large multi-input Monero `multisig_txset` envelopes natively; setting a smaller `--max-message-bytes` causes `conclave-transport` clients to automatically chunk sealed frames based on NIP-11 discovery.
- **Expiration:** Background NIP-40 pruning sweeps run every `60 s` to remove expired envelopes.

## Optional Tor v3 `.onion` Hidden Service

Keep `conclave-relay` bound strictly to loopback (`127.0.0.1:7448`) and expose it through a Tor v3 Hidden Service in `torrc`:

```text
HiddenServiceDir /var/lib/tor/conclave-relay/
HiddenServiceVersion 3
HiddenServicePort 80 127.0.0.1:7448
```

After restarting Tor, read the generated `.onion` hostname from `/var/lib/tor/conclave-relay/hostname` and configure Conclave clients with:

```toml
[network.tor]
mode = "required"
socks5_proxy = "socks5h://127.0.0.1:9050"

[transport.nostr]
relays = ["ws://<your-onion-address>.onion"]
min_write_quorum = 1
```
