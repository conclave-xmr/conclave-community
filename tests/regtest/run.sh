#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
if [[ ${1-} == --inside ]]; then
    shift
    case "${1-}" in
        online|offline|online-adapter|offline-adapter) exec python3 -u tests/regtest/offline_probe.py "$1" ;;
        hybrid-online|hybrid-offline) exec python3 -u tests/regtest/hybrid.py "$@" ;;
        fixture) exec python3 tests/regtest/test_fixture.py ;;
        wallet-setup) exec python3 tests/regtest/wallet.py setup ;;
        wallet-spend) exec python3 tests/regtest/wallet.py spend ;;
        two-spends) shift; exec python3 -u tests/regtest/two_spends.py "$@" ;;
        *) echo 'Unknown fixture' >&2; exit 2 ;;
    esac
fi
[[ $# == 1 && ( $1 == fixture || $1 == wallet-setup || $1 == wallet-spend || $1 == two-spends || $1 == offline-probe || $1 == offline-adapter || $1 == hybrid ) ||
   $# == 2 && ( $1 == two-spends || $1 == hybrid ) && $2 == --negative-control ]] || { echo 'Usage: run.sh <fixture|wallet-setup|wallet-spend|offline-probe|offline-adapter|hybrid|two-spends [--negative-control]>' >&2; exit 2; }
command -v docker >/dev/null || { echo 'Docker is required' >&2; exit 1; }
docker build -f tests/regtest/Dockerfile -t conclave-regtest .
if [[ $1 == offline-probe || $1 == offline-adapter || $1 == hybrid ]]; then
    python3 -B tests/regtest/test_isolated.py host
    if [[ $1 == hybrid ]]; then python3 -B tests/regtest/test_meter.py; fi
    exec python3 -B tests/regtest/isolated.py "$@"
fi
exec docker run --rm --network none --tmpfs /run/conclave:mode=0700,uid=1000,gid=1000 conclave-regtest "$@"
