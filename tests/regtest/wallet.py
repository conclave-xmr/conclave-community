"""Regtest wallet integration driver executed inside the networkless Docker fixture."""

from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

import fixture


REPO_ROOT = Path(__file__).resolve().parents[2]


def find_test_binary(prefix: str) -> Path | None:
    deps_dir = REPO_ROOT / "target" / "debug" / "deps"
    if not deps_dir.is_dir():
        return None
    candidates = [
        p
        for p in deps_dir.iterdir()
        if p.name.startswith(f"{prefix}-")
        and "." not in p.name
        and p.is_file()
        and os.access(p, os.X_OK)
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def run_rust_test(binary_prefix: str, target_test: str, test_name: str, env: dict[str, str]) -> None:
    binary = find_test_binary(binary_prefix)
    if binary is not None:
        cmd = [str(binary), "--ignored", "--exact", "--nocapture", test_name]
    else:
        cmd = [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "-p",
            "conclave-wallet",
            "--test",
            target_test,
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            test_name,
        ]
    subprocess.run(cmd, cwd=REPO_ROOT, env=env, check=True, timeout=180)


def write_regtest_wallet_wrapper(directory: Path) -> Path:
    wrapper = directory / "monero-wallet-rpc"
    target = fixture.BIN / "monero-wallet-rpc"
    wrapper.write_text(f'#!/bin/sh\nexec "{target}" --allow-mismatched-daemon-version "$@"\n')
    wrapper.chmod(0o700)
    return wrapper


def run_wallet_case(binary_prefix: str, target_test: str, test_name: str) -> None:
    with (
        tempfile.TemporaryDirectory() as directory,
        tempfile.TemporaryDirectory(dir="/tmp") as exec_dir,
    ):
        root = Path(directory)
        chain = fixture.start_chain(root / "chain")
        try:
            wrapper = write_regtest_wallet_wrapper(Path(exec_dir))
            env = os.environ.copy()
            env["MONERO_WALLET_RPC_BIN"] = str(wrapper)
            env["MONEROD_RPC_URL"] = f"http://127.0.0.1:{fixture.RPC_PORT}"
            run_rust_test(binary_prefix, target_test, test_name, env)
        finally:
            chain.stop()


def main(argv: list[str]) -> int:
    if argv == ["setup"]:
        run_wallet_case("setup", "setup", "wallet_setup_regtest")
        return 0
    if argv == ["spend"]:
        run_wallet_case("spend", "spend", "wallet_spend_regtest")
        return 0
    print("Usage: wallet.py <setup|spend>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    raise SystemExit(main(sys.argv[1:]))
