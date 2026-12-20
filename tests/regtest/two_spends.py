"""Two real payments via three isolated clients. Run only in the regtest container."""

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

import fixture
from wallet import write_regtest_wallet_wrapper

XMR = 10**12
START = time.monotonic()
BIN = Path("target/debug").resolve()


class Failure(Exception):
    """Messages contain only fixture constants and public test transaction IDs."""


def check(condition, message):
    if not condition:
        raise Failure(message)


def event(message):
    print(f"+{time.monotonic() - START:.1f}s {message}", flush=True)


def wait(label, probe, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.5)
    raise Failure(f"timeout: {label}")


def launch(stack, *args, **kwargs):
    child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, **kwargs)

    def stop():
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise Failure("child failed to shut down")
        check(child.returncode == 0, f"{Path(args[0]).name} exited {child.returncode}")

    stack.callback(stop)
    return child


def listening(process, port):
    check(process.poll() is None, "service exited during startup")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except ConnectionRefusedError:
        return False


def post(port, path, body):
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
        reply = conn.getresponse()
        check(reply.status == 200, "RPC HTTP error")
        return json.load(reply)
    finally:
        conn.close()


class ExternalWallet:
    """Disposable miner or recipient. Only reachable on the container loopback."""

    def __init__(self, stack, root, port):
        self.port = port
        root.mkdir(mode=0o700)
        child = launch(stack, fixture.BIN / "monero-wallet-rpc", "--wallet-dir", root,
                       "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", str(port),
                       "--daemon-address", f"127.0.0.1:{fixture.RPC_PORT}", "--trusted-daemon",
                       "--allow-mismatched-daemon-version", "--disable-rpc-login",
                       "--rpc-ssl", "disabled", "--log-file", root / "rpc.log")
        wait("fixture wallet startup", lambda: listening(child, port), 20)
        self.rpc("create_wallet", filename="wallet", password=secrets.token_hex(), language="English")
        self.address = self.rpc("get_address")["address"]

    def rpc(self, method, **params):
        reply = post(self.port, "/json_rpc", dict(jsonrpc="2.0", id="0", method=method, params=params))
        check("result" in reply, f"fixture wallet RPC failed: {method}")
        return reply["result"]

    def unlocked(self):
        self.rpc("refresh")
        return self.rpc("get_balance")["unlocked_balance"]


class Client:
    def __init__(self, stack, home, wrapper, negative):
        self.name = home.name
        self.home = home
        home.mkdir(mode=0o700)
        self.data = home / "data"
        config = home / "config.toml"
        config.write_text(f"""[network.tor]
mode = "disabled"
[transport.nostr]
relays = ["ws://127.0.0.1:7448"]
min_write_quorum = 1
[wallet]
monero_wallet_rpc_bin = "{wrapper}"
daemon_address = "http://127.0.0.1:{fixture.RPC_PORT}"
""" + ("[coordinator]\nauto_sync_post_spend = false\n" if negative else ""))
        self.password = home / "password"
        self.password.write_text(secrets.token_hex() + "\n")
        self.args = ["--config", config, "--data-dir", self.data]
        self.env = dict(os.environ, HOME=str(home))
        self.stack = stack
        self.start()

    def start(self):
        self.process = launch(self.stack, BIN / "conclave", *self.args, "--passphrase-file",
                              self.password, "daemon", "--foreground", env=self.env)

        def ready():
            check(self.process.poll() is None, f"{self.name} failed to start")
            return (self.data / "daemon.sock").is_socket()

        wait("daemon socket", ready, 30)
        self.cli("list")

    def stop(self):
        self.process.terminate()
        check(self.process.wait(timeout=15) == 0 and not (self.data / "daemon.sock").exists(),
              "daemon did not stop cleanly")

    def cli(self, command, *args, stdin=""):
        result = subprocess.run([BIN / "cv", *self.args, "--json", command, *args],
                                input=stdin, text=True, capture_output=True, timeout=30, env=self.env)
        check(result.returncode == 0, f"{self.name} {command} failed ({result.returncode})")
        return json.loads(result.stdout)

    def status(self):
        s = self.cli("status", "--verify-roster")
        check(s["phase"]["phase"] != "faulted", f"{self.name} faulted phase")
        check(not s["last_wallet_error"] and not s["last_transport_error"],
              f"{self.name} reported wallet or transport error")
        check(not s["quarantined_proposals"], f"{self.name} quarantined proposal")
        if s["halted_pending_recovery"]:
            kinds = [entry["kind"] for entry in self.cli("audit")["entries"]]
            stage = "submission" if "signed_baton_step" in kinds else "signing"
            raise Failure(f"{self.name} recovery halt during {stage}")
        return s


def confirmed(txid, outputs):
    reply = post(fixture.RPC_PORT, "/get_transactions",
                 dict(txs_hashes=[txid], decode_as_json=True))
    tx, = reply["txs"]
    check(tx["tx_hash"] == txid and not tx["in_pool"] and tx["block_height"] > 0,
          "unconfirmed transaction")
    data = json.loads(tx["as_json"])
    check(len(data["vout"]) == outputs, "unexpected output count")
    return data["rct_signatures"]["txnFee"]


def verify_audits(clients, history):
    for client in clients:
        audit = client.cli("audit")
        check(audit["chain_valid"], "invalid audit chain")
        entries = audit["entries"]
        for kind, role in (("proposal_created", 0), ("signed_baton_step", 1)):
            actual = [e["summary"] for e in entries if e["kind"] == kind]
            expected = [i for i, spend in enumerate(history, 1) if spend[role] is client]
            check(len(actual) == len(expected) and all(
                line.startswith(f"epoch {epoch} ") for epoch, line in zip(expected, actual)
            ), f"{client.name} unexpected or duplicate signature")
        submitted = [e["summary"] for e in entries if e["kind"] == "tx_submitted"]
        check(len(submitted) == len(history) and all(
            line.startswith(f"epoch {i} ") and line.endswith(f"({spend[2]})")
            for i, (line, spend) in enumerate(zip(submitted, history), 1)
        ), "submission audit mismatch")


def two_spends(root, wrapper, negative):
    with ExitStack() as stack:
        chain = fixture.start_chain(root / "chain")
        stack.callback(chain.stop)
        relay = launch(stack, BIN / "conclave-relay", "--data-dir", root / "relay")
        wait("relay startup", lambda: listening(relay, 7448), 20)
        miner, first, second = [ExternalWallet(stack, root / str(i), 18100 + i) for i in range(3)]
        event("offline chain and external wallets ready")
        chain.mine(miner.address, 90)
        check(miner.unlocked() > 11 * XMR, "miner funds unavailable")
        clients = [Client(stack, root / name, wrapper, negative) for name in "ABC"]
        a, b, c = clients
        invite = a.cli("init", "--threshold", "2", "--total", "3", "--alias", "A")
        for peer in (b, c):
            peer.cli("join", "--alias", peer.name, "-", stdin=invite["invite_token"] + "\n")
        event("three clients joined")

        def snapshots():
            return [peer.status() for peer in clients]

        def active():
            states = snapshots()
            return all(s["phase"]["phase"] == "active" for s in states) and states

        states = wait("vault activation", active)
        address = states[0]["primary_address"]
        sas = states[0]["sas_words"]
        check(address and sas and all(
            s["vault_id"] == invite["vault_id"] and s["primary_address"] == address
            and s["sas_words"] == sas and (s["threshold_m"], s["total_n"]) == (2, 3)
            and s["auto_sync_post_spend"] == (not negative) for s in states
        ), "vault consensus or sync policy mismatch")
        indices = {peer: s["local_index"] for peer, s in zip(clients, states)}
        check(len(set(indices.values())) == 3, "duplicate signer identity")
        balance = 10 * XMR
        funding = miner.rpc("transfer", destinations=[dict(address=address, amount=balance)])
        chain.mine(miner.address, 12)
        confirmed(funding["tx_hash"], 2)
        event("unanimous address and SAS, one funding payment")

        def funded(epoch):
            return all(s["phase"].get("epoch") == epoch and s["unlocked_balance_piconero"] == balance
                       and s["balance_piconero"] == balance for s in snapshots())

        def synced():
            states = snapshots()
            if negative and states[0]["phase"].get("epoch") == 2:
                check(all(s["phase"]["substate"]["substate"] == "syncing"
                          and s["synced_peers_count"] == 0 for s in states),
                      "unexpected sync progress in negative control")
            return all(s["phase"]["substate"]["substate"] == "ready"
                       and s["synced_peers_count"] == 2 and not s["pending_outbox_len"]
                       for s in states)

        wait("initial unlocked funds", lambda: funded(1))
        wait("initial sync", synced)
        history = []
        for epoch, (sender, signer, recipient, amount) in enumerate(
                [(a, b, first, 2), (c, a, second, 1)], 1):
            if epoch == 1:
                b.stop()
            sender.cli("propose", "--to", recipient.address, "--amount", str(amount))
            wait("relay acknowledgement", lambda: sender.status()["pending_outbox_len"] == 0)
            if epoch == 1:
                b.start()
            proposal = wait("proposal catchup", lambda: signer.status()["active_proposal"])
            view = signer.cli("inspect", proposal["proposal_id"])
            fee = view["fee"]
            check(view["verified_locally"] and view["epoch"] == epoch
                  and view["recipients"] == [[recipient.address, amount * XMR]]
                  and view["amount_in"] == balance and view["change_address"] == address
                  and view["baton_signers"] == [indices[sender]] and view["unlock_time"] == 0
                  and 0 < fee <= 50_000_000_000, "inspection mismatch")
            balance -= amount * XMR + fee
            check(view["change_amount"] == balance, "unexpected change")
            signer.cli("approve", proposal["proposal_id"])
            event(f"epoch {epoch} approved by {signer.name}")
            wait("epoch advance", lambda: all(s["phase"].get("epoch") == epoch + 1
                                              for s in snapshots()), 300)
            chain.mine(miner.address, 12)
            check(recipient.unlocked() == amount * XMR, "recipient balance mismatch")
            receipt, = recipient.rpc("get_transfers", **{"in": True})["in"]
            txid = receipt["txid"]
            check(receipt["amount"] == amount * XMR and confirmed(txid, 2) == fee
                  and all(txid != h[2] for h in history), "receipt or fee mismatch")
            history.append((sender, signer, txid))
            wait("unlocked change", lambda: funded(epoch + 1))
            verify_audits(clients, history)
            event(f"{sender.name}+{signer.name} confirmed {txid} fee {fee} epoch {epoch+1} audits OK")
            if epoch == 1:
                wait("fresh change synchronization", synced, 25 if negative else 90)
                check(not negative, "negative control unexpectedly synchronized")
        for client in clients:
            client.stop()


def interrupt(signum, frame):
    raise Failure("deadline or termination signal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--negative-control", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(900)
    try:
        check([name for _, name in socket.if_nameindex()] == ["lo"], "requires isolated network")
        version = (fixture.BIN / "MONERO_VERSION").read_text().strip()
        event(f"Monero {version}, negative control {args.negative_control}")
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory(dir="/tmp") as exe:
            two_spends(Path(home), write_regtest_wallet_wrapper(Path(exe)), args.negative_control)
        event("clean shutdown")
    except Exception as exc:
        if isinstance(exc, Failure):
            event(str(exc))
        else:
            # Do not print traceback source lines, arguments or RPC responses.
            trace = exc.__traceback__
            while trace.tb_next:
                trace = trace.tb_next
            event(f"{type(exc).__name__} at {trace.tb_frame.f_code.co_name}:{trace.tb_lineno}")
        sys.exit(1)
