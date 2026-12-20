"""Two networkless Docker workers. Only invite and CVMSG files cross the gap."""
from base64 import b64decode, b64encode
from contextlib import ExitStack
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

import fixture
import test_isolated
from two_spends import (BIN, XMR, Client, ExternalWallet, Failure, check, confirmed,
                        event, launch, listening, post, wait)
from wallet import find_test_binary

# All communication is synchronous. The host owns the order and compares
# commitments before allowing funding, proposal construction and approval.
def read(pipe):
    line = pipe.readline(12 * 1024 * 1024 + 1)
    check(line.endswith(b"\n"), "missing worker response")
    return json.loads(line)


def send(pipe, *fields):
    pipe.write(fixture.encode(*fields))
    pipe.flush()


def digest(*values):
    return sha256(fixture.encode(*values)).hexdigest()


def bundle(value):
    data = b64decode(value, validate=True)
    check(data.startswith(b"CVMSG\x01") and 76 < len(data) <= fixture.MAX_LINE,
          "expected bounded binary CVMSG")
    return data


def request(worker, stage, value=None):
    send(worker.stdin, stage, value)
    response = read(worker.stdout)
    if response[0] == "failed":
        # Never print worker text or secrets, even on errors.
        lines = [n for n in response[1] if type(n) is int and 0 < n <= 9999]
        print(f"{stage} failed at fixture lines {lines[:8]}", flush=True)
        raise Failure("worker failed")
    check(response[0] == stage, "unexpected stage")
    return response[1:]


def exchange(online, offline, stage, data):
    for _ in range(20):
        for worker in (online, offline):
            commitment, data = request(worker, stage, data)
            if data is not None:
                bundle(data)
            if worker is online:
                expected = commitment
        if commitment and expected:
            check(fixture.valid("digest", commitment) and commitment == expected,
                  "worker disagreement")
            return data
        time.sleep(0.4)
    raise Failure("exchange stalled")


def run(online, offline, negative):
    event(f"Monero v0.18.5.5, negative control {negative}")
    invite, = request(online, "init")
    check(re.fullmatch("cv1[a-z0-9]{6,4096}", invite), "expected invitation")
    data, = request(offline, "join", invite)
    bundle(data)
    event("isolated signer joined")
    data = exchange(online, offline, "setup", data)
    event("unanimous DKG, address and six-word SAS")
    data = exchange(online, offline, "fund", data)
    event("10 XMR funded, attested output imported and synchronized")
    exchange(online, offline, "propose", data)
    event("verified 2 XMR payment, selected A+C")
    end, handoff = request(offline, "approve")
    check(type(end) is int and abs(end / 1000 - time.time()) < 180, "invalid signing window")
    event("C signed and restarted with pending handoff")
    if negative:
        check(handoff is None, "unexpected handoff")
        # End is exclusive and already excludes the final 10 s guard.
        time.sleep(max(0, end / 1000 + 11 - time.time()))
        request(online, "withhold")
        event("expired slot, B denied, 30s unpaid, submit_multisig calls=0")
    else:
        bundle(handoff)
        data, = request(online, "submit", handoff)
        bundle(data)
        request(offline, "complete", data)
        event("file submission, A restart, QR duplicate and C completion")
    audits = []
    expected = None
    for worker in (online, offline):
        txid, counts = request(worker, "audit")
        check(all(type(n) is int and 0 < n < 100000 for n in counts), "audit counts")
        audits.extend(counts)
        if negative:
            check(txid is None, "unexpected payment")
        else:
            check(fixture.valid("digest", txid) and (expected is None or txid == expected),
                  "payment hash mismatch")
            expected = txid
        check(not worker.stdout.read(1) and worker.wait(timeout=30) == 0, "worker cleanup")
    check(len(audits) == 3, "missing audit")
    event(f"valid audits A/B/C={audits}, signer trace and isolation controls passed")
    if not negative:
        event(f"confirmed {expected} fee and change verified, submit_multisig calls=1, epoch 2")


def wrapper(directory, offline=False):
    path = directory / "monero-wallet-rpc"
    # Record just the listener chosen by the supervisor. Do not capture argv.
    if offline:
        body = '''prev=
for arg in "$@"; do
    if [ "$prev" = --rpc-bind-port ]; then echo "$arg" >> "$PORTS"; fi
    prev="$arg"
done
exec /usr/local/bin/monero-wallet-rpc "$@"'''
    else:
        body = f'exec python3 "{Path(__file__).resolve()}" meter "$@"'
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o700)
    (directory / "monero-wallet-cli").symlink_to(fixture.BIN / "monero-wallet-cli")
    return path


def meter(args):
    """A/B only. Count authenticated calls without retaining any RPC data."""
    index = args.index("--rpc-bind-port") + 1
    port = int(args[index])
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        upstream = sock.getsockname()[1]
    args[index] = str(upstream)
    with subprocess.Popen([fixture.BIN / "monero-wallet-rpc",
                           "--allow-mismatched-daemon-version", *args]) as child:
        signal.signal(signal.SIGTERM, lambda *_: child.terminate())
        wait("wallet startup", lambda: listening(child, upstream), 20)
        with meter_server(port, upstream, Path.home()) as server:
            server.timeout = 0.1
            while child.poll() is None:
                server.handle_request()
        raise SystemExit(child.returncode)


def meter_server(port, upstream, home):
    hop_by_hop = {
        "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
        "te", "trailers", "transfer-encoding", "upgrade", "content-length",
    }

    class QuietServer(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass

    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        # Bind each Digest challenge and retry to the same upstream connection.
        def handle(self):
            self.rpc = HTTPConnection("127.0.0.1", upstream, timeout=60)
            try:
                super().handle()
            finally:
                self.rpc.close()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            method = json.loads(body)["method"]
            req_headers = {
                key: val for key, val in self.headers.items()
                if key.lower() not in hop_by_hop and key.lower() != "host"
            }
            req_headers["Host"] = f"127.0.0.1:{upstream}"
            req_headers["Content-Length"] = str(len(body))
            # An accepted request can outlive its TCP connection and this
            # proxy. Keep one marker per attempt across wallet restarts.
            if method == "submit_multisig":
                attempt = home / f"submit-{secrets.token_hex(16)}.pending"
                attempt.touch(mode=0o600, exist_ok=False)
            self.rpc.request("POST", self.path, body, req_headers)
            response = self.rpc.getresponse()
            rbody = response.read()
            if method == "submit_multisig":
                if response.status == 401 and response.getheader("WWW-Authenticate"):
                    attempt.unlink()
                elif response.status == 200 and "result" in json.loads(rbody):
                    attempt.rename(attempt.with_suffix(".confirmed"))
                # Any exception or other response leaves the gate unresolved.
            elif method == "get_version" and response.status == 200:
                (home / "meter-ready").touch(mode=0o600)
            reason = response.reason or ""
            head = [f"HTTP/1.1 {response.status} {reason}"]
            for key, val in response.getheaders():
                if key.lower() not in hop_by_hop:
                    head.append(f"{key}: {val}")
            head.append(f"Content-Length: {len(rbody)}")
            if self.headers.get("Connection", "").lower() == "close":
                self.close_connection = True
                head.append("Connection: close")
            self.wfile.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + rbody)
            self.wfile.flush()

    return QuietServer(("127.0.0.1", port), Proxy)


def submissions(client):
    check((client.home / "meter-ready").is_file(), "wallet meter not ready")
    attempts = list(client.home.glob("submit-*"))
    check(all(path.suffix == ".confirmed" for path in attempts), "unresolved submission")
    return len(attempts)


class Cold(Client):
    """Every command opens, advances as applicable, and closes the offline root."""
    def __init__(self, home, binary):
        self.home = home
        self.name = "C"
        self.env = dict(os.environ, HOME=str(home))
        password = home / "password"
        password.write_text(secrets.token_hex() + "\n")
        self.args = ["--offline", "--data-dir", home / "data", "--monero-wallet-rpc-bin",
                     binary, "--passphrase-file", password]

    def cli(self, command, *args, stdin=""):
        # Check every process tree before releasing even one file, including
        # all restarts. A port from a past invocation is never allowed.
        ports = self.home / "ports"
        ports.write_text("")
        with tempfile.TemporaryFile() as output:
            blocked, connections, binds = fixture.trace(
                [BIN / "cv", *self.args, "--json", command, *args], 40, ports, launches=1,
                input=stdin.encode(), stdout=output, stderr=subprocess.DEVNULL,
                env=dict(self.env, PORTS=str(ports)))
            check(not blocked and connections >= binds == 1, "signer trace")
            output.seek(0)
            return json.load(output)


def export(client, state):
    peers = state["airgap"]["peers"]
    source = state["airgap"]["view_source"]
    args = []
    if len(peers) > 1:
        seat = next(m["index"] for m in state["roster_members"] if m["alias"] == "A")
        check(source is None or source == seat, "wrong source")
        peers = [p for p in peers if p["seat"] == seat]
        args = ["--peer", str(seat)]
    if not peers or not peers[0]["pending"]:
        return None
    path = client.home / "out.cvmsg"
    client.cli("export", "--out", path, *args)
    check(path.stat().st_mode & 0o777 == 0o600, "unsafe export mode")
    data = path.read_bytes()
    path.unlink()
    return b64encode(data).decode()


def receive(client, data, filename="in.cvmsg"):
    if data is not None:
        path = client.home / filename
        with path.open("xb") as output:
            output.write(bundle(data))
        result = client.cli("import", path)
        check(not result["rejected"], "unexpected rejection")
        if filename != "handoff.cvmsg":
            path.unlink()
        return result


def seats(state):
    return {m["alias"]: m["index"] for m in state["roster_members"]}


def ready(stage, state):
    if state["phase"]["phase"] != "active":
        return None
    info = state["airgap"]
    roster = seats(state)
    check(set(roster) == set("ABC") and len(set(roster.values())) == 3
          and roster[state["local_alias"]] == state["local_index"]
          and roster["A"] == info["view_source"] and not info["single_source_warning"]
          and (state["threshold_m"], state["total_n"]) == (2, 3), "roster")
    if stage == "setup":
        check(len(state["sas_words"].split("-")) == 6
              and fixture.valid("address", state["primary_address"]), "address and SAS")
        return digest(state["vault_id"], state["roster_hash"], state["sas_words"],
                      state["primary_address"])
    if stage == "fund":
        if not info["view_usable"] or state["synced_peers_count"] != 2:
            return None
        check(info["view_epoch"] == info["view_sequence"] == 1
              and state["phase"]["substate"]["substate"] == "ready"
              and not info["output_sync_halt"], "fresh output consensus")
        return info["view_digest"]
    proposal = state["active_proposal"]
    if not proposal:
        return None
    check({m["seat"] for m in info["selected_signers"]} == {roster["A"], roster["C"]}
          and proposal["baton_signers"] == [roster["A"]], "selected signers")
    return proposal["proposal_id"]


def inspect(state, client):
    view = client.cli("inspect", state["active_proposal"]["proposal_id"])
    roster = seats(state)
    fee = view["fee"]
    check(view["verified_locally"] and view["epoch"] == 1 and view["unlock_time"] == 0
          and view["amount_in"] == 10 * XMR and 0 < fee <= 50_000_000_000
          and view["change_amount"] == 8 * XMR - fee
          and view["change_address"] == state["primary_address"]
          and view["baton_signers"] == [roster["A"]]
          and set(view["eligible_signers"]) == {roster["A"], roster["C"]},
          "payment inspection")
    return view, digest(view["proposal_id"], view["verified_intent_hash"], view["recipients"],
                        view["change_address"], view["change_amount"], fee)


def audit(client, negative):
    report = client.cli("audit")
    entries = report["entries"]
    check(report["chain_valid"] and not report["recovery"], "audit chain")
    for kind, name in (("proposal_created", "A"), ("signed_baton_step", "C")):
        check(sum(e["kind"] == kind for e in entries) == int(client.name == name),
              "unexpected signature")
    payments = [e["summary"] for e in entries if e["kind"] == "tx_submitted"]
    check(len(payments) == int(not negative), "submission count")
    if negative:
        return None, len(entries)
    check(payments[0].startswith("epoch 1 "), "submission epoch")
    return re.search(r"\(([0-9a-f]{64})\)$", payments[0])[1], len(entries)


def approve(c, view, negative):
    window = view["airgap"]["next_signing_window"]
    check(window is not None, "missing signing window")
    # Approve during the guard between two slots. This forces the next
    # explicit status (a separate process) to perform the signing tick.
    end = window["end_exclusive_ms"]
    check(window["start_ms"] + 40_000 == end, "expected fallback slot")
    time.sleep(max(0, end / 1000 + 1 - time.time()))
    approved = c.cli("approve", view["proposal_id"])
    next_slot = approved["airgap"]["next_signing_window"]
    check(approved["active_proposal"]["local_approved"]
          and not approved["airgap"]["pending_handoff"]
          and next_slot["start_ms"] == end + 20_000, "approval outside guard")
    time.sleep(max(0, next_slot["start_ms"] / 1000 + 1 - time.time()))
    # Explicit status pumps one tick, including on a reopened root.
    check(c.status()["airgap"]["pending_handoff"], "signature incomplete")
    state = c.status()
    check(state["airgap"]["pending_handoff"] and state["phase"]["epoch"] == 1,
          "pending handoff lost on restart")
    data = export(c, state)
    check(data is not None, "missing handoff")
    return next_slot["end_exclusive_ms"], None if negative else data


def offline(root, binary, negative):
    c = Cold(root, binary)
    while True:
        stage, data = read(sys.stdin.buffer)
        if stage == "join":
            c.cli("join", "--alias", "C", "--airgap", "-", stdin=data + "\n")
            send(sys.stdout.buffer, stage, export(c, c.status()))
        elif stage in ("setup", "fund", "propose"):
            receive(c, data)
            state = c.status()
            check(state["transport_status"] == "offline", "C online")
            value = ready(stage, state)
            if stage == "propose" and value:
                view, value = inspect(state, c)
            send(sys.stdout.buffer, stage, value, export(c, state))
        elif stage == "approve":
            send(sys.stdout.buffer, stage, *approve(c, view, negative))
        elif stage == "complete" and not negative:
            receive(c, data)
            send(sys.stdout.buffer, stage)
        elif stage == "audit":
            state = c.status()
            check(state["airgap"]["pending_handoff"] == negative
                  and state["phase"]["epoch"] == (1 if negative else 2), "C epoch")
            txid, count = audit(c, negative)
            send(sys.stdout.buffer, stage, txid, [count])
            return
        else:
            raise Failure("invalid stage")


def withheld(a, b, recipient, pid):
    check(b.status()["active_proposal"]["proposal_id"] == pid, "observer not ready")
    result = subprocess.run([BIN / "cv", *b.args, "--json", "approve", pid],
                            capture_output=True, timeout=30, env=b.env)
    check(result.returncode == 4 and "not an eligible signer" in
          json.loads(result.stderr)["error"]["message"], "B approval not denied")
    start = time.monotonic()
    while True:
        check(all(submissions(p) == 0 and p.status()["phase"]["epoch"] == 1 for p in (a, b))
              and not b.status()["active_proposal"]["local_approved"], "unexpected approval")
        recipient.rpc("refresh")
        check(recipient.rpc("get_balance")["balance"] == 0 and
              not post(fixture.RPC_PORT, "/get_transaction_pool", {}).get("transactions"),
              "unexpected payment")
        if time.monotonic() - start >= 30:
            return
        time.sleep(1)


def submit(a, b, data, chain, miner, recipient, view):
    result = receive(a, data, "handoff.cvmsg")
    check(result["applied"] > 0, "handoff not applied")
    wait("submission", lambda: a.status()["phase"].get("epoch") == 2)
    a.stop()
    a.start()
    test = find_test_binary("airgap_qr")
    result = subprocess.run([test, "--ignored", "--exact", "handoff_camera"],
                            capture_output=True, cwd=a.home, timeout=90)
    check(result.returncode == 0 and b"1 passed" in result.stdout, "QR reconstruction")
    # The private tmpfs is noexec. Keep all frame bytes there and place
    # only the synthetic camera executable in a separate private directory.
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        camera = Path(directory) / "ffmpeg"
        (camera.parent / "frames").symlink_to(a.home / "frames")
        camera.write_text('#!/bin/sh\nexec /bin/cat "${0%/*}/frames"\n')
        camera.chmod(0o700)
        a.env["PATH"] = directory
        result = a.cli("import", "--qr-scan")
    check(result["duplicate"] > 0 and not result["applied"] and not result["rejected"]
          and not result["deferred"], "QR not duplicate")
    wait("epoch 2", lambda: all(p.status()["phase"].get("epoch") == 2 for p in (a, b)))
    chain.mine(miner.address, 12)
    check(recipient.unlocked() == 2 * XMR, "recipient balance")
    receipt, = recipient.rpc("get_transfers", **{"in": True})["in"]
    txid = receipt["txid"]
    check(receipt["amount"] == 2 * XMR and confirmed(txid, 2) == view["fee"], "receipt")
    wait("change", lambda: all(p.status()["unlocked_balance_piconero"] == view["change_amount"]
                               for p in (a, b)))
    return txid


def online(stack, root, binary, negative):
    chain = fixture.start_chain(root / "chain")
    stack.callback(chain.stop)
    relay = launch(stack, BIN / "conclave-relay", "--data-dir", root / "relay")
    wait("relay", lambda: listening(relay, 7448), 20)
    miner, recipient = [ExternalWallet(stack, root / str(i), 18100 + i) for i in range(2)]
    chain.mine(miner.address, 90)
    check(miner.unlocked() > 11 * XMR, "miner funds")
    a, b = [Client(stack, root / name, binary, False) for name in "AB"]
    funded = proposed = False
    txid = None
    while True:
        stage, data = read(sys.stdin.buffer)
        if stage == "init":
            invite = a.cli("init", "--threshold", "2", "--total", "3", "--alias", "A")
            b.cli("join", "--alias", "B", "-", stdin=invite["invite_token"] + "\n")
            send(sys.stdout.buffer, stage, invite["invite_token"])
        elif stage in ("setup", "fund", "propose"):
            receive(a, data)
            if stage == "fund" and not funded:
                address = a.status()["primary_address"]
                funding = miner.rpc("transfer", destinations=[dict(address=address, amount=10 * XMR)])
                chain.mine(miner.address, 12)
                confirmed(funding["tx_hash"], 2)
                wait("funded", lambda: all(p.status()["unlocked_balance_piconero"] == 10 * XMR
                                           for p in (a, b)))
                funded = True
            if stage == "propose" and not proposed:
                a.cli("propose", "--to", recipient.address, "--amount", "2", "--signer",
                      str(seats(a.status())["C"]))
                proposed = True
            states = [p.status() for p in (a, b)]
            values = [ready(stage, s) for s in states]
            value = values[0] if all(values) else None
            if value:
                check(value == values[1], "A and B disagree")
                if stage == "propose":
                    view, value = inspect(states[0], a)
                    check(view["recipients"] == [[recipient.address, 2 * XMR]], "recipient")
            send(sys.stdout.buffer, stage, value, export(a, states[0]))
        elif stage == "withhold" and negative:
            withheld(a, b, recipient, view["proposal_id"])
            send(sys.stdout.buffer, stage)
        elif stage == "submit" and not negative:
            txid = submit(a, b, data, chain, miner, recipient, view)
            send(sys.stdout.buffer, stage, export(a, a.status()))
        elif stage == "audit":
            counts = []
            for client in (a, b):
                payment, count = audit(client, negative)
                check(payment == txid, "audit hash")
                counts.append(count)
                client.stop()
            check(submissions(a) == int(not negative) and submissions(b) == 0, "RPC count")
            send(sys.stdout.buffer, stage, txid, counts)
            return
        else:
            raise Failure("invalid stage")


def main(role, negative):
    check([p.name for p in Path("/sys/class/net").iterdir()] == ["lo"], "interface")
    check((fixture.BIN / "MONERO_VERSION").read_text().strip() == "v0.18.5.5", "version")
    fixture.verify_binaries()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        exe = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
        if role == "hybrid-online":
            online(stack, root, wrapper(exe), negative)
        elif role == "hybrid-offline":
            test_isolated.controls()
            offline(root, wrapper(exe, True), negative)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "meter":
        meter(sys.argv[2:])
    else:
        try:
            main(sys.argv[1], sys.argv[2:] == ["--negative-control"])
        except Exception as exc:
            trace = exc.__traceback__
            lines = []
            while trace:
                if trace.tb_frame.f_code.co_filename == __file__:
                    lines.append(trace.tb_lineno)
                trace = trace.tb_next
            send(sys.stdout.buffer, "failed", lines)
            raise SystemExit(1)
