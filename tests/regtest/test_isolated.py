"""Real unsuccessful connection controls. No wallet data is used here."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import fixture


def child():
    for host, port in [("127.0.0.1", 18103), ("192.0.2.1", 80),
                       ("127.0.0.1", 18081), ("127.0.0.1", 53)]:
        subprocess.run([sys.executable, __file__, host, str(port)], check=True, timeout=5)


def controls():
    blocked, allowed, binds = fixture.trace([sys.executable, __file__], 30)
    if sorted(blocked) != ["connect", "connect", "sendto"] or allowed != 1 or binds:
        raise RuntimeError("connection detection failed")
    for frame in (b'{"password":"forbidden"}\n', b'["prepare","../wallet"]\n',
                  b'["prepare","bad","extra"]\n', b'["sync","abc"]\n', b"[]",
                  b"x" * fixture.MAX_LINE + b"\n"):
        try:
            fixture.message(frame, "prepare", "kex")
        except ValueError:
            continue
        raise RuntimeError("unapproved message passed")
    try:
        fixture.trace_report([])
    except RuntimeError:
        return
    raise RuntimeError("missing trace accepted")



def control_client(args):
    """Exercise the host subprocess boundary without a live Docker daemon."""
    case = os.environ["PROBE_CONTROL"]
    if args[0] == "run":
        print("unauthorized-stderr-marker", file=sys.stderr, flush=True)
        Path(args[-1]).write_text(str(os.getpid()))
        if case == "stderr":
            return 1
        if args[-1] == "offline":
            deadline = time.monotonic() + 2
            while not Path("online").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            os.kill(os.getppid(), signal.SIGTERM)
        # Keep a client alive after the first removal attempt. Ensure test
        # failures cannot leak this child or keep a pipe open indefinitely.
        signal.alarm(8)
        time.sleep(10)
    elif args[0] == "rm":
        count = len(list(Path().glob("attempt-*")))
        Path("attempt-" + str(count)).touch()
        if case == "interrupted" and count == 0:
            return 1
        if count:
            Path("removed").touch()
    elif args[0] == "ps":
        if case == "stderr":
            return 0
        for role in ("online", "offline"):
            try:
                os.kill(int(Path(role).read_text()), 0)
            except ProcessLookupError:
                continue
            return 1
        if not Path("removed").exists():
            print("late-container")
        else:
            Path("checked").touch()
    return 0


class HostControls(unittest.TestCase):
    def exercise(self, case):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            driver = Path(__file__).resolve().with_name("isolated.py")
            client = root / "docker"
            client.write_text("#!/bin/sh\nexec \"$PROBE_PYTHON\" -B \"$PROBE_TEST\" client \"$@\"\n")
            client.chmod(0o700)
            env = dict(os.environ, PATH=directory, PROBE_CONTROL=case,
                       PROBE_PYTHON=sys.executable, PROBE_TEST=str(Path(__file__).resolve()))
            result = subprocess.run([sys.executable, "-B", driver, "offline-probe"], env=env,
                                    capture_output=True, timeout=15, cwd=root)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(any((root / role).exists() for role in ("online", "offline")),
                            "control process did not write its marker")
            return result.stdout + result.stderr, (root / "checked").exists()

    def test_worker_stderr_is_private(self):
        output, _ = self.exercise("stderr")
        self.assertNotIn(b"unauthorized-stderr-marker", output)

    def test_failed_removal_reaps_clients_and_rechecks_late_container(self):
        _, checked = self.exercise("interrupted")
        self.assertTrue(checked, "containers not rechecked after clients stopped")


if __name__ == "__main__":
    if sys.argv[1:] == ["host"]:
        unittest.main(argv=[__file__], verbosity=2)
    elif sys.argv[1:2] == ["client"]:
        raise SystemExit(control_client(sys.argv[2:]))
    elif len(sys.argv) == 1:
        child()
    else:
        destination = (sys.argv[1], int(sys.argv[2]))
        if destination[1] == 53:
            with socket.socket(type=socket.SOCK_DGRAM) as sock:
                sock.sendto(b"", destination)
        else:
            with socket.socket() as sock:
                sock.settimeout(1)
                if not sock.connect_ex(destination):
                    raise RuntimeError("unexpected route")
