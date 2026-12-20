import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import fixture

# Public test address from upstream v0.18.5.5 tests/functional_tests/multisig.py.
ADDRESS = "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm"


class FixtureTests(unittest.TestCase):
    def test_binary_versions(self):
        fixture.verify_binaries()
        expected = (fixture.BIN / "MONERO_VERSION").read_text().strip()
        for binary in ("monerod", "monero-wallet-rpc"):
            output = subprocess.check_output(
                [fixture.BIN / binary, "--version"], text=True, timeout=10
            )
            self.assertIn(f"({expected}-release)", output)
            print(f"{binary} {expected}")

    def test_fixture_is_private(self):
        self.assertEqual(os.getuid(), 1000)
        self.assertEqual([name for _, name in socket.if_nameindex()], ["lo"])
        roots = set()
        for _ in range(2):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                roots.add(root)
                chain = fixture.start_chain(root)
                try:
                    nodes = [p for p in Path("/proc").glob("[0-9]*/comm")
                             if p.read_text().strip() == "monerod"]
                    self.assertEqual(len(nodes), 1)
                    args = nodes[0].with_name("cmdline").read_bytes().split(b"\0")
                    self.assertIn(b"--offline", args)
                    self.assertIn(bytes(root), args)
                    self.assertEqual(chain.height(), 1)
                    self.assertEqual(chain.mine(ADDRESS, 3), 4)
                    for table in ("tcp", "tcp6"):
                        for line in (Path("/proc/net") / table).read_text().splitlines()[1:]:
                            fields = line.split()
                            if fields[3] == "0A":  # LISTEN
                                self.assertIn(fields[1].split(":")[0],
                                              ("0100007F", "00000000000000000000000001000000"))
                finally:
                    chain.stop()
                self.assertFalse(nodes[0].exists())
        self.assertEqual(len(roots), 2)
        print("Two clean offline starts, height 1 -> 4 on loopback only")

    def test_invalid_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "monerod").write_bytes(b"modified")
            (root / "SHA256SUMS").write_text("0" * 64 + "  monerod\n")
            with patch.object(fixture, "BIN", root), patch("subprocess.Popen") as spawn:
                with self.assertRaisesRegex(ValueError, "invalid digest for monerod"):
                    fixture.start_chain(root)
                spawn.assert_not_called()


if __name__ == "__main__":
    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    unittest.main(verbosity=2)
