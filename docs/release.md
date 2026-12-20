# Local Linux releases

Run these commands from the repository root with Docker BuildKit, Buildx,
Compose v2, a POSIX shell and shasum. Enable linux/amd64 emulation on ARM.
Builds need network access for base images, Alpine packages, npm, crates.io,
the Monero signing key and the upstream archive. No host Rust or Node
installation is required.

```sh
docker compose -f release/compose.yaml --profile client --profile onion config -q
release/verify.sh
```

Verification exports two independent builds with layer reuse disabled. Each
build uses the Rust and npm lockfiles, fixed source timestamps and remapped
paths. It rejects ELF interpreters and dynamic library dependencies, starts
each program and compares SHA-256 for each pair. This claim covers the three
Linux amd64 musl executables from identical inputs. Image metadata and the
upstream wallet executable are outside the comparison. The wallet stage
verifies the regtest signed hash list with binaryFate's pinned key and checks
the x64 archive before extraction. The client uses Debian for the glibc loader required by upstream wallet RPC. If an Alpine package revision disappears,
review and update its pin before rebuilding.

Runtime checks use disposable project volumes, local commands and loopback
only. They start the relay, check the Tor configuration without starting
the service and probe the relay from the shared network namespace. They
require no Monero chain, public relay, onion connection or registry upload.
Verification replaces local image tags and removes its own test volumes.

## Build and inspect locally

```sh
docker buildx build --platform linux/amd64 -f release/Dockerfile \
  --target artifacts --output type=local,dest=./target/linux-amd64 .
docker compose -f release/compose.yaml --profile client --profile onion build
docker compose -f release/compose.yaml run --rm client --help
docker compose -f release/compose.yaml run --rm --entrypoint cv client ui --help
docker compose -f release/compose.yaml up -d relay
docker compose -f release/compose.yaml down
```

The client and relay tags are `ghcr.io/conclave-xmr/conclave:local` and
`ghcr.io/conclave-xmr/conclave-relay:local`. Both client binaries embed
the console. The client defaults to help. For wallet use configure your own
reachable monerod, SOCKS5 proxy and relays as in
[the example](../config/config.example.toml). Container loopback is private.
The relay's Tor service provides no client SOCKS port. Keep the UI and
wallet RPC on loopback.

Each service runs as UID/GID 10001 with all capabilities dropped and a
read-only root. Separate named volumes mount at `/data` (0700), also HOME
and TMPDIR. Store client settings in `/data/.config/conclave` and state in
`/data/.local/share/conclave`. The relay stores `/data/state.redb`. Tor
uses `/data/tor` and keeps the v3 keys and hostname in `/data/onion`.
Protect volume backups and avoid `down -v` on persistent deployments.
Existing bind mounts need matching ownership and mode.

The optional `onion` profile shares the relay's network namespace and maps
hidden service port 7448 to 127.0.0.1:7448. No host ports are published.
**Starting that profile would create a live onion service.** Leave it off
for local testing. Building the image alone does not start Tor.
