"""Real wallets only. Stdout is reserved for the strictly typed courier channel."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from http.client import HTTPConnection
from urllib.request import (HTTPDigestAuthHandler, HTTPPasswordMgrWithDefaultRealm,
                            Request, parse_http_list, parse_keqv_list)

import fixture
import test_isolated
from wallet import find_test_binary, write_regtest_wallet_wrapper
from two_spends import BIN, XMR, Failure, check, confirmed, launch, listening, wait


class Rejected(Failure):
    pass


class HashMismatch(Failure):
    pass


def note(text):
    print(text, file=sys.stderr, flush=True)


def flip(value):
    return value[:-1] + format(int(value[-1], 16) ^ 1, "x")


class Wallet:
    def __init__(self, stack, root, port):
        self.root = root
        root.mkdir(mode=0o700)
        self.port = port
        self.url = f"http://127.0.0.1:{port}/json_rpc"
        self.password = secrets.token_hex()
        self.submissions = 0
        self.process = ExitStack()
        stack.callback(self.process.close)
        self.start("create_wallet")

    def start(self, method):
        args = (["--offline", "--untrusted-daemon"] if self.port == fixture.C_PORT else
                ["--daemon-address", f"127.0.0.1:{fixture.RPC_PORT}", "--trusted-daemon"])
        child = launch(self.process, fixture.BIN / "monero-wallet-rpc",
                       "--wallet-dir", self.root, "--rpc-bind-ip", "127.0.0.1",
                       "--rpc-bind-port", str(self.port), "--rpc-ssl", "disabled",
                       "--log-file", "/dev/null", "--allow-mismatched-daemon-version",
                       *args, cwd=self.root)
        wait("wallet startup", lambda: listening(child, self.port), 20)
        login = self.root / f"monero-wallet-rpc.{self.port}.login"
        check(not login.stat().st_mode & 0o077, "login exposure")
        login.chmod(0o600)
        auth = HTTPDigestAuthHandler(HTTPPasswordMgrWithDefaultRealm())
        auth.add_password(None, self.url, *login.read_text().split(":", 1))
        self.auth = auth
        self.rpc("auto_refresh", enable=False)
        options = {"language": "English"} if method == "create_wallet" else {}
        self.rpc(method, filename="vault", password=self.password, **options)

    def rpc(self, method, **params):
        if method == "submit_multisig":
            self.submissions += 1
        body = json.dumps(dict(jsonrpc="2.0", id="0", method=method, params=params)).encode()
        request = Request(self.url, body, {"Content-Type": "application/json"})
        # Monero binds the Digest challenge to this connection. An opener
        # that retries over a new socket receives a stale nonce response.
        conn = HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            # Never send an operation or its data in the unauthenticated request.
            conn.request("POST", "/json_rpc", b"{}", request.headers)
            challenge = conn.getresponse()
            challenge.read()
            check(challenge.status == 401, "authentication required")
            header = challenge.headers.get_all("WWW-Authenticate")[0]
            params = parse_keqv_list(parse_http_list(header.split(" ", 1)[1]))
            check(params["algorithm"].upper() == "MD5", "challenge")
            params["algorithm"] = "MD5"
            request.headers["Authorization"] = "Digest " + self.auth.get_authorization(request, params)
            conn.request("POST", "/json_rpc", body, request.headers)
            response = conn.getresponse()
            check(response.status == 200, "digest failure")
            reply = json.load(response)
        finally:
            conn.close()
        if "error" in reply:
            raise Rejected(f"{method} rejected")
        return reply["result"]

    def reopen(self):
        self.rpc("close_wallet")
        self.process.close()
        self.start("open_wallet")

    def address(self):
        return self.rpc("get_address")["address"]

    def derive_hash(self, blob):
        # describe_transfer omits the txid. The verified CLI derives the filename
        # from get_transaction_hash(ptx.tx) without broadcasting the signed set.
        self.rpc("close_wallet")
        self.process.close()
        try:
            with tempfile.TemporaryDirectory(dir=self.root) as directory:
                root = Path(directory)
                (root / "signed").write_bytes(bytes.fromhex(blob))
                # v0.18.5.5 prompts for open, input filename, unlock and loaded tx.
                subprocess.run([
                    fixture.BIN / "monero-wallet-cli", "--offline",
                    "--wallet-file", self.root / "vault",
                    "--log-file", "/dev/null", "export_raw_multisig_tx", "signed",
                ], input=f"{self.password}\nyes\n{self.password}\nyes\n".encode(), stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, cwd=root, timeout=30, check=True)
                raw, = root.glob("raw_multisig_monero_tx_*")
                digest = raw.name.split("_")[-1]
                check(raw.stat().st_size > 0 and fixture.valid("digest", digest), "raw export")
                return digest
        finally:
            self.start("open_wallet")


class Adapter:
    """Drive the Rust backend using a private intra-container test pipe."""
    password = None  # The Rust test owns its generated wallet password.

    def __init__(self, stack, root):
        root.mkdir(mode=0o700)
        self.submissions = 0
        env = dict(os.environ, ADAPTER_ROLE=root.name)
        if root.name == "A":
            binary_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
            env["ADAPTER_RPC"] = str(write_regtest_wallet_wrapper(binary_dir))
            (binary_dir / "monero-wallet-cli").symlink_to(fixture.BIN / "monero-wallet-cli")
        binary = find_test_binary("offline")
        check(binary is not None, "missing adapter")
        self.child = subprocess.Popen([binary, "--ignored", "--exact", "offline_adapter"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, cwd=root, env=env)
        stack.callback(self.close)

    def close(self):
        try:
            self.child.communicate(input=fixture.encode("stop", {}), timeout=15)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait(timeout=5)
            raise
        check(self.child.returncode == 0, "adapter exit")

    def rpc(self, method, **params):
        if method == "submit_multisig":
            self.submissions += 1
        self.child.stdin.write(fixture.encode(method, params))
        self.child.stdin.flush()
        while True:
            line = self.child.stdout.readline(fixture.MAX_LINE + 1)
            check(line.endswith(b"\n") and len(line) <= fixture.MAX_LINE, "adapter reply")
            if line.startswith(b"ADAPTER "):
                result = json.loads(line[8:])
                if result is None:
                    raise Rejected("adapter rejected transaction")
                return result

    def address(self):
        return self.rpc("get_address")["address"]

    def reopen(self):
        self.rpc("reopen")

    def derive_hash(self, blob):
        return self.rpc("derive_hash", tx_data_hex=blob)


def exchange(stage, wallets, values):
    online = len(wallets) == 2
    if online:
        send(stage, *values)
    others = receive(stage)
    if not online:
        send(stage, *values)
    return [values[:i] + values[i + 1:] + others for i in range(len(values))]


def send(stage, *values):
    sys.stdout.buffer.write(fixture.encode(stage, *values))
    sys.stdout.flush()


def receive(stage):
    tag, *values = json.loads(sys.stdin.buffer.readline(fixture.MAX_LINE + 1))
    check(tag == stage, "wrong stage")
    return values


def setup(wallets):
    info = [w.rpc("prepare_multisig", enable_multisig_experimental=True)["multisig_info"]
            for w in wallets]
    for stage in ("prepare", "make", "exchange"):
        peers = exchange(stage, wallets, info)
        method = "make_multisig" if stage == "prepare" else "exchange_multisig_keys"
        options = {"threshold": 2} if stage == "prepare" else {}
        info = [w.rpc(method, multisig_info=other, password=w.password, **options)["multisig_info"]
                for w, other in zip(wallets, peers)]
    address = wallets[0].address()
    for w in wallets:
        check(w.rpc("is_multisig") == dict(multisig=True, ready=True, threshold=2, total=3)
              and w.address() == address, "2-of-3 agreement")
    if len(wallets) == 1:
        wallets[0].reopen()
        check(wallets[0].address() == address, "reopened address")
    if len(wallets) == 2:
        send("address", address)
    check(receive("address") == [address], "wallet consensus")
    if len(wallets) == 1:
        send("address", address)
    return address


def output(wallet):
    row, = wallet.rpc("incoming_transfers", transfer_type="all")["transfers"]
    check(row["amount"] == 10 * XMR and not row["spent"] and not row["frozen"], "output")
    # The compact output export omits the funding txid and block height.
    stable = [row[key] for key in ("pubkey", "global_index", "amount", "subaddr_index")]
    check(fixture.valid("digest", row["pubkey"]) and int(row["pubkey"], 16), "public key")
    return sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest(), row["key_image"]


def sync(wallets, expected):
    info = [w.rpc("export_multisig_info")["info"] for w in wallets]
    for w, other in zip(wallets, exchange("sync", wallets, info)):
        result = w.rpc("import_multisig_info", info=other, refresh_after_import=False)
        check(result["n_outputs"] == 1, "multisig output count")
        if len(wallets) == 2:
            w.rpc("refresh")  # online only, restore detached chain state
        digest, image = output(w)
        check(digest == expected and fixture.valid("digest", image) and int(image, 16), "key image")
        if len(wallets) == 1:
            w.reopen()
            check(output(w) == (digest, image), "reopened image")
    check(all(output(w)[1] == image for w in wallets), "online images")
    proof = sha256(image.encode()).hexdigest()
    if len(wallets) == 2:
        send("images", proof)
    check(receive("images") == [proof], "composite image")
    if len(wallets) == 1:
        send("images", proof)


def describe(wallet, data, recipient, address):
    desc, = wallet.rpc("describe_transfer", multisig_txset=data)["desc"]
    fee = desc["fee"]
    check(desc["recipients"] == [dict(address=recipient, amount=2 * XMR)]
          and desc["amount_in"] == 10 * XMR and desc["unlock_time"] == 0
          and desc["change_address"] == address and 0 < fee <= 50_000_000_000
          and desc["change_amount"] == 8 * XMR - fee, "intent")
    return fee


def submit(wallet, data, txid, recipient, address, fee):
    def verified(blob, claimed):
        check(describe(wallet, blob, recipient, address) == fee, "fee")
        if wallet.derive_hash(blob) != claimed:
            raise HashMismatch()
        return wallet.rpc("submit_multisig", tx_data_hex=blob)["tx_hash_list"]

    for blob, claimed, expected in [(flip(data), txid, Rejected), (data, flip(txid), HashMismatch)]:
        try:
            verified(blob, claimed)
        except expected:
            check(wallet.submissions == 0, "negative control submitted")
            note(f"negative {expected.__name__} submit_multisig calls=0")
        else:
            raise Failure("negative control accepted")
    check(verified(data, txid) == [txid] and wallet.submissions == 1, "submission")
    note("verified submit_multisig calls=1")


def online(stack, root, adapter=False):
    chain = fixture.start_chain(root / "chain")
    stack.callback(chain.stop)
    relay = launch(stack, BIN / "conclave-relay", "--data-dir", root / "relay")
    wait("relay startup", lambda: listening(relay, 7448), 20)
    a, b, miner, recipient = [Adapter(stack, root / name) if adapter and name == "A" else
                              Wallet(stack, root / name, port) for name, port in
                              [("A", 18101), ("B", 18102), ("miner", 18104), ("recipient", 18105)]]
    wallets = [a, b]
    address = setup(wallets)
    miner_address = miner.address()
    chain.mine(miner_address, 90)
    miner.rpc("refresh")
    funding = miner.rpc("transfer", destinations=[dict(address=address, amount=10 * XMR)])
    chain.mine(miner_address, 12)
    confirmed(funding["tx_hash"], 2)
    for w in wallets:
        w.rpc("refresh")
    digest = output(a)[0]
    check(digest == output(b)[0], "funding disagreement")
    data = a.rpc("export_outputs", all=True, start=0, count=1)["outputs_data_hex"]
    send("outputs", data, digest)
    check(receive("outputs") == [digest], "imported output")
    sync(wallets, digest)
    target = recipient.address()
    tx = a.rpc("transfer", destinations=[dict(address=target, amount=2 * XMR)], do_not_relay=True)
    blob = tx["multisig_txset"]
    fee = describe(a, blob, target, address)
    send("proposal", blob, target, fee)
    signed, txid = receive("proposal")
    submit(a, signed, txid, target, address, fee)
    chain.mine(miner_address, 12)
    recipient.rpc("refresh")
    receipt, = recipient.rpc("get_transfers", **{"in": True})["in"]
    check(receipt["txid"] == txid and receipt["amount"] == 2 * XMR and confirmed(txid, 2) == fee,
          "independent receipt")


def signer(stack, root, adapter=False):
    c = Adapter(stack, root / "C") if adapter else Wallet(stack, root / "C", fixture.C_PORT)
    address = setup([c])
    blob, digest = receive("outputs")
    check(c.rpc("import_outputs", outputs_data_hex=blob)["num_imported"] == 1, "output count")
    check(output(c)[0] == digest, "output mismatch")
    c.reopen()
    check(output(c)[0] == digest, "reopened output")
    send("outputs", digest)
    sync([c], digest)
    proposal, target, fee = receive("proposal")
    check(describe(c, proposal, target, address) == fee, "signer fee")
    signed = c.rpc("sign_multisig", tx_data_hex=proposal)
    txid, = signed["tx_hash_list"]
    send("proposal", signed["tx_data_hex"], txid)


def main(role):
    check([p.name for p in Path("/sys/class/net").iterdir()] == ["lo"], "unexpected interface")
    adapter = role.endswith("-adapter")
    role = role.removesuffix("-adapter")
    if role == "offline":
        test_isolated.controls()
        note("isolation controls passed")
        with tempfile.TemporaryDirectory() as directory:
            ports = Path(directory) / "ports" if adapter else None
            if adapter:
                os.environ["ADAPTER_PORTS"] = str(ports)
            worker = "signer-adapter" if adapter else "signer"
            blocked, connections, binds = fixture.trace([sys.executable, "-u", __file__, worker], 895, ports)
        check(not blocked and connections >= 4 and binds == 4,
              f"signer network audit blocked={len(blocked)} binds={binds}")
        note("signer trace passed")
        return
    check((fixture.BIN / "MONERO_VERSION").read_text().strip() == "v0.18.5.5", "version")
    fixture.verify_binaries()
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        {"online": online, "signer": signer}[role](stack, Path(directory), adapter)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as exc:
        category = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        note(f"{sys.argv[1]} failed ({category})")
        raise SystemExit(1)
