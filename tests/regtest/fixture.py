"""Private regtest node for process tests within the networkless container."""

from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time


BIN = Path("/usr/local/bin")
RPC_PORT = 18081


def verify_digest(path: Path, expected: str) -> None:
    with path.open("rb") as binary:
        digest = sha256()
        while chunk := binary.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"invalid digest for {path.name}")


def verify_binaries() -> None:
    checksums = {}
    for line in (BIN / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        checksums[name] = digest
    for name in ("monerod", "monero-wallet-rpc", "monero-wallet-cli"):
        verify_digest(BIN / name, checksums[name])


class Chain:
    def __init__(self, process: subprocess.Popen):
        self.process = process

    def rpc(self, method: str, **params) -> dict:
        connection = HTTPConnection("127.0.0.1", RPC_PORT, timeout=10)
        try:
            body = json.dumps(dict(jsonrpc="2.0", id="0", method=method, params=params))
            connection.request("POST", "/json_rpc", body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            reply = json.load(response)
            if response.status != 200 or "error" in reply or "result" not in reply:
                raise RuntimeError(f"daemon RPC failed for {method}")
            return reply["result"]
        finally:
            connection.close()

    def height(self) -> int:
        return self.rpc("get_block_count")["count"]

    def mine(self, address: str, blocks: int) -> int:
        if blocks <= 0:
            raise ValueError("expected a positive block count")
        before = self.height()
        self.rpc("generateblocks", wallet_address=address, amount_of_blocks=blocks)
        after = self.height()
        if after != before + blocks:
            raise RuntimeError("unexpected chain height after mining")
        return after

    def stop(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def start_chain(root: Path) -> Chain:
    verify_binaries()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    process = subprocess.Popen([
        BIN / "monerod", "--data-dir", root, "--regtest", "--offline",
        "--fixed-difficulty", "1", "--non-interactive", "--no-igd",
        "--disable-dns-checkpoints", "--check-updates", "disabled",
        "--rpc-ssl", "disabled", "--rpc-bind-ip", "127.0.0.1",
        "--rpc-bind-port", str(RPC_PORT), "--p2p-bind-ip", "127.0.0.1",
        "--no-zmq", "--log-file", root / "monerod.log",
    ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    chain = Chain(process)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"monerod exited with status {process.returncode}")
            try:
                if chain.height() > 0:
                    return chain
            except (OSError, HTTPException):
                pass
            time.sleep(0.1)
        raise TimeoutError("monerod readiness timeout")
    except BaseException:
        chain.stop()
        raise


# The host validates both directions. No general RPC relay or file paths.
MAX_LINE = 8 * 1024 * 1024
C_PORT = 18103
FLOW = [
    ("prepare", "kex kex", "kex"), ("make", "kex kex", "kex"),
    ("exchange", "kex kex", "kex"), ("address", "address", "address"),
    ("outputs", "outputs digest", "digest"), ("sync", "info info", "info"),
    ("images", "digest", "digest"), ("proposal", "tx address amount", "tx digest"),
]
MAGIC = {"outputs": b"Monero output export\x04", "info": b"Monero multisig export\x01",
         "tx": b"Monero multisig unsigned tx set\x01"}
BASE58 = "[1-9A-HJ-NP-Za-km-z]"


def valid(kind, value):
    if kind == "amount":
        return type(value) is int and 0 < value <= 50_000_000_000
    if not isinstance(value, str):
        return False
    if kind == "address":
        return re.fullmatch("4" + BASE58 + "{94}", value)
    if kind == "digest":
        return re.fullmatch("[a-f0-9]{64}", value)
    if kind == "kex":
        return re.fullmatch("MultisigxV2R[1n]" + BASE58 + "{64,4096}", value)
    return (kind in MAGIC and value.startswith(MAGIC[kind].hex())
            and len(value) % 2 == 0 and re.fullmatch("[a-f0-9]+", value))


def message(data, stage, schema):
    if len(data) > MAX_LINE or not data.endswith(b"\n"):
        raise ValueError("incomplete or oversized frame")
    frame = json.loads(data)
    fields = schema.split()
    if (type(frame) is not list or len(frame) != 1 + len(fields)
            or frame[0] != stage or data != encode(*frame)
            or not all(valid(kind, value) for kind, value in zip(fields, frame[1:]))):
        raise ValueError("unexpected frame")
    return frame[1:]


def encode(*frame):
    return json.dumps(frame, separators=(",", ":")).encode() + b"\n"


def trace_report(paths, port_file=None, launches=4):
    # -ff separates threads, avoiding interleaved or unfinished syscall lines.
    # -s 0 suppresses all payload strings. Never echo the trace, even on error.
    ports = [C_PORT]
    if port_file is not None:
        ports = [int(p) for p in port_file.read_text().splitlines()]
        if len(ports) != launches or any(not 32768 <= p <= 65535 for p in ports):
            raise RuntimeError("invalid signer endpoints")
    def endpoint(port):
        return (f'{{sa_family=AF_INET, sin_port=htons({port}), '
                'sin_addr=inet_addr("127.0.0.1")}')
    blocked = []
    allocated = 0
    connections = binds = 0
    children = set()
    if not paths:
        raise RuntimeError("missing traces")
    for path in paths:
        lines = path.read_text().splitlines()
        if not lines or lines[-1] != "+++ exited with 0 +++":
            raise RuntimeError("incomplete trace")
        for line in lines[:-1]:
            if line.startswith(("clone(", "clone3(", "fork(", "vfork(")):
                child = re.search(r" = ([1-9][0-9]*)$", line)
                if child:
                    children.add(child[1])
                elif " = -1 " not in line:
                    raise RuntimeError("ambiguous fork")
            elif line.startswith("socket("):
                if not re.match(r"socket\(AF_(INET6?|UNIX), SOCK_(STREAM|DGRAM)", line):
                    blocked.append("socket")
            elif line.startswith(("bind(", "connect(")):
                # The Rust supervisor reserves one ephemeral loopback port
                # per launch. Connect is allowed only to its recorded endpoints.
                if port_file is not None and line.startswith("bind(") and endpoint(0) in line:
                    allocated += 1
                elif not any(endpoint(port) in line for port in ports):
                    blocked.append("connect" if line.startswith("connect(") else "bind")
                elif line.startswith("connect("):
                    connections += 1
                else:
                    binds += 1
            elif line.startswith("sendto("):
                # Null destination writes only to a previously connected socket.
                if not re.search(r", NULL, 0\)\s+=", line):
                    blocked.append("sendto")
            elif line.startswith("sendmsg("):
                if "msg_name=NULL" not in line:
                    blocked.append("sendmsg")
            elif line.startswith(("--- SIG", "restart_syscall(")):
                continue
            else:
                # sendmmsg, io_uring and any unparsed syscall are never allowed.
                blocked.append("other")
    if port_file is not None and allocated != len(ports):
        raise RuntimeError("unexpected signer allocations")
    if not children <= {path.suffix[1:] for path in paths}:
        raise RuntimeError("missing descendant trace")
    return blocked, connections, binds


def trace(command, timeout, port_file=None, launches=4, **kwargs):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        calls = "socket,connect,bind,sendto,sendmsg,sendmmsg,io_uring_setup,clone,clone3,fork,vfork"
        result = subprocess.run(["strace", "-ff", "-q", "-s", "0", "-e", "trace=" + calls,
                                 "-o", root / "events", *command], timeout=timeout, **kwargs)
        if result.returncode:
            raise RuntimeError("traced worker failed")
        return trace_report(list(root.glob("events.*")), port_file, launches)
