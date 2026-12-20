#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test -f release/Dockerfile || { echo 'missing release/Dockerfile' >&2; exit 1; }
tmp=$(mktemp -d)
project=releasecheck$$
compose() { docker compose --profile client --profile onion -p "$project" -f release/compose.yaml "$@"; }
cleanup() {
    compose down -v || :
    rm -rf "$tmp"
}
trap cleanup EXIT
compose config -q
for build in first second; do
    docker buildx build --platform linux/amd64 --no-cache -f release/Dockerfile \
        --target artifacts --output "type=local,dest=$tmp/$build" .
done
for bin in conclave cv conclave-relay; do
    (cd "$tmp/first" && shasum -a 256 "$bin") > "$tmp/hash"
    cat "$tmp/hash" >> "$tmp/SHA256SUMS"
    cat "$tmp/hash"
    (cd "$tmp/second" && shasum -a 256 -c "$tmp/hash")
done
compose build client relay tor
run() { compose run --no-deps --rm -T --entrypoint sh "$1" -ec "$2"; }
for service in client relay; do
    case "$service" in
        client) set -- conclave cv ;;
        relay) set -- conclave-relay ;;
    esac
    compose run --pull never --no-deps --rm -T -w /usr/local/bin --entrypoint sha256sum "$service" "$@" >> "$tmp/images"
done
diff -u "$tmp/SHA256SUMS" "$tmp/images"
run client 'conclave --help && cv --help && monero-wallet-rpc --version'
run relay 'conclave-relay --help'
compose up -d --no-deps relay
run tor 'tor --verify-config -f /etc/tor/torrc'
# Substitutions below must run inside the service containers.
# shellcheck disable=SC2016
for service in client relay tor; do
    run "$service" 'test "$(id -u)" != 0
        test "$(stat -c %u:%a /data)" = "$(id -u):700"
        grep -Eq "^CapEff:[[:space:]]+0+$" /proc/self/status
        grep -q " / [^ ]* ro," /proc/mounts
        echo saved >/data/probe'
    run "$service" 'test "$(cat /data/probe)" = saved'
done
# shellcheck disable=SC2016
run tor 'for i in $(seq 1 30); do
    if nc -w 1 127.0.0.1 7448 </dev/null; then exit 0; fi
    sleep 1
done
exit 1'
compose stop relay
run relay 'test -s /data/state.redb'
