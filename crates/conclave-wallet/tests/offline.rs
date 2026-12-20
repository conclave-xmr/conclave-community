#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use conclave_core::types::Network;
use conclave_wallet::{
    backend::{WalletBackend, WalletError},
    supervisor::{OfflineConfig, RpcWallet, WalletConfig},
};
use zeroize::Zeroizing;

// A real loopback child. Refuse every authenticated operation whose Digest
// proof does not match the per-launch config. Record names and endpoints only.
const RPC: &str = r#"#!/usr/bin/env python3
import sys, json, hashlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import parse_http_list, parse_keqv_list

def arg(key): return sys.argv[sys.argv.index(key)+1]
def md5(text): return hashlib.md5(text.encode()).hexdigest()
root = Path(arg('--wallet-dir'))
def record(name):
    with (root / 'calls').open('a') as out: print(name, file=out)
host, port = arg('--rpc-bind-ip'), int(arg('--rpc-bind-port'))
assert host == '127.0.0.1' and 'private-pass' not in sys.argv
offline = '--offline' in sys.argv
if offline:
    assert '--untrusted-daemon' in sys.argv and '--trusted-daemon' not in sys.argv
    assert not any(a.startswith('--daemon') for a in sys.argv)
else:
    assert arg('--daemon-address') == '127.0.0.1:18081'
record(('offline ' if offline else 'online ') + host + ':' + str(port))
conf = Path(arg('--config-file'))
assert conf.stat().st_mode & 0o777 == 0o600
user, password = conf.read_text().strip().split('=')[1].split(':')
magic = b'Monero output export\x04sample'.hex()

class Rpc(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        auth = self.headers.get('Authorization')
        if not auth:
            self.send_response(401)
            self.send_header('WWW-Authenticate','Digest realm="wallet", nonce="n", qop="auth", algorithm=MD5')
            self.end_headers()
            return
        fields = parse_keqv_list(parse_http_list(auth.split(' ', 1)[1]))
        ha1, ha2 = md5(user+':wallet:'+password), md5('POST:/json_rpc')
        assert fields['response'] == md5(':'.join([ha1, 'n', fields['nc'], fields['cnonce'], 'auth', ha2]))
        m, p = req['method'], req['params']
        record(m)
        result = {}
        if m == 'auto_refresh': assert p == {'enable':False}
        if m in ['create_wallet', 'open_wallet']:
            assert p['password'] == 'private-pass'
            for suffix in ['', '.keys']: (root / (p['filename']+suffix)).touch()
        if m == 'prepare_multisig':
            assert p['enable_multisig_experimental']
            result = {'multisig_info':'prepared'}
        if m == 'make_multisig': result = {'multisig_info':'round2'}
        if m == 'exchange_multisig_keys':
            (root / 'ready').touch()
            result = {'address':'vault'}
        if m == 'is_multisig':
            result = dict(multisig=True, threshold=2, total=3, ready=(root/'ready').exists())
        if m == 'get_address': result = {'address':'vault'}
        if m == 'export_outputs':
            assert p['all'] and p['start'] == 0 and p['count'] > 0
            result = {'outputs_data_hex': magic}
        if m == 'import_outputs':
            assert p['outputs_data_hex'] == magic
            result = {'num_imported':1}
        if m == 'incoming_transfers':
            assert p['transfer_type'] == 'all'
            result = {'transfers':[dict(amount=500, global_index=17, pubkey='ab'*32,
                tx_hash=('00' if offline else '12')*32, block_height=0 if offline else 50,
                subaddr_index=dict(major=0,minor=1), spent=False, frozen=False, key_image='cd'*32)]}
        if m == 'export_multisig_info': result = {'info':'sync'}
        if m == 'import_multisig_info':
            assert p['refresh_after_import'] is False
            result = {'n_outputs':1}
        if m == 'sign_multisig': result = {'tx_data_hex':'abcd', 'tx_hash_list':['ef'*32]}
        reply = json.dumps(dict(jsonrpc='2.0', id=req['id'], result=result)).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)
        if m == 'stop_wallet': self.server.running = False

server = HTTPServer((host,port),Rpc)
server.running = True
while server.running: server.handle_request()
"#;

const CLI: &str = r#"#!/usr/bin/env python3
import sys
from pathlib import Path
def arg(key): return Path(sys.argv[sys.argv.index(key)+1])
assert '--offline' in sys.argv and 'private-pass' not in sys.argv
assert sys.argv[-2] == 'export_raw_multisig_tx'
wallet, signed = arg('--wallet-file'), Path(sys.argv[-1])
assert wallet.exists() and (wallet.parent / 'calls').read_text().endswith('stop_wallet\n')
assert Path.cwd().stat().st_mode & 0o777 == 0o700
assert signed.stat().st_mode & 0o777 == 0o600
prompts = sys.stdin.read()
if signed.read_bytes() == b'\xde\xad':
    import os, time
    parent = os.getppid()
    (wallet.parent / 'export-started').touch()
    for _ in range(500):
        if os.getppid() != parent: break
        time.sleep(0.01)
    sys.exit(1)
assert '--password-file' not in sys.argv
assert prompts == 'private-pass\nyes\nprivate-pass\nyes\n'
raw = Path('raw_multisig_monero_tx_' + 'ef'*32)
data = signed.read_bytes()
if data == b'\xab\xcd': raw.write_bytes(b'tx')
if data == b'\xab': raw.touch()
if data == b'\xcd':
    raw.write_bytes(b'tx')
    Path('raw_multisig_monero_tx_' + 'dd'*32).write_bytes(b'other')
"#;

fn configuration(root: &Path) -> OfflineConfig {
    for (name, script) in [("monero-wallet-rpc", RPC), ("monero-wallet-cli", CLI)] {
        let path = root.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    OfflineConfig {
        binary_path: root.join("monero-wallet-rpc"),
        wallet_dir: root.join("offline"),
        network: Network::Mainnet,
        timeout: Duration::from_secs(4),
    }
}

fn password() -> Zeroizing<String> {
    Zeroizing::new("private-pass".to_owned())
}

#[tokio::test]
async fn offline_lifecycle() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = configuration(temp.path());
    let mut expected = String::new();
    for method in ["create_wallet", "open_wallet"] {
        let mut w = RpcWallet::start_offline(cfg.clone(), password())
            .await
            .unwrap();
        let addr = w.endpoint_url().socket_addrs(|| None).unwrap()[0];
        assert!(addr.ip().is_loopback());
        w.create_or_open_vault_wallet(&[0; 32]).await.unwrap();
        w.shutdown().await.unwrap();
        expected.push_str(&format!(
            "offline {addr}\nauto_refresh\n{method}\nstop_wallet\n"
        ));
        assert_eq!(
            fs::read_to_string(cfg.wallet_dir.join("calls")).unwrap(),
            expected
        );
        assert!(fs::read_dir(&cfg.wallet_dir).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".rpc-auth")
        }));
    }
}

#[tokio::test]
async fn make_multisig_reenables_after_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = configuration(temp.path());
    let mut first = RpcWallet::start_offline(cfg.clone(), password())
        .await
        .unwrap();
    first.create_or_open_vault_wallet(&[0; 32]).await.unwrap();
    assert_eq!(first.prepare_multisig().await.unwrap(), "prepared");
    first.shutdown().await.unwrap();

    let mut reopened = RpcWallet::start_offline(cfg.clone(), password())
        .await
        .unwrap();
    reopened
        .create_or_open_vault_wallet(&[0; 32])
        .await
        .unwrap();
    let peers = ["first".to_string(), "second".to_string()];
    assert!(
        !reopened
            .make_multisig(2, &peers)
            .await
            .unwrap()
            .status
            .ready
    );
    reopened.shutdown().await.unwrap();

    let mut exchange = RpcWallet::start_offline(cfg.clone(), password())
        .await
        .unwrap();
    exchange
        .create_or_open_vault_wallet(&[0; 32])
        .await
        .unwrap();
    assert!(
        exchange
            .exchange_multisig_keys(&peers)
            .await
            .unwrap()
            .status
            .ready
    );
    exchange.shutdown().await.unwrap();

    let calls: Vec<String> = fs::read_to_string(cfg.wallet_dir.join("calls"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let open_pos = calls.iter().position(|c| c == "open_wallet").unwrap();
    assert_eq!(
        &calls[open_pos..open_pos + 5],
        &[
            "open_wallet",
            "prepare_multisig",
            "make_multisig",
            "is_multisig",
            "stop_wallet",
        ]
    );
    assert_eq!(
        calls
            .iter()
            .filter(|name| *name == "prepare_multisig")
            .count(),
        2
    );
}

async fn online_wallet(root: &Path, cfg: &OfflineConfig) -> RpcWallet {
    RpcWallet::start(
        WalletConfig {
            wallet_dir: root.join("online"),
            binary_path: cfg.binary_path.clone(),
            timeout: cfg.timeout,
            network: cfg.network,
            trusted_daemon: false,
            daemon_url: "http://127.0.0.1:18081".parse().unwrap(),
        },
        password(),
    )
    .await
    .unwrap()
}

// Run the wallet owner in its own process so that a forced stop bypasses
// every Rust destructor, including the temporary export directory guard.
#[tokio::test]
#[ignore = "started by interrupted_export"]
async fn interrupted_export_worker() {
    let root = std::path::PathBuf::from(std::env::var_os("EXPORT_TEST_ROOT").unwrap());
    let mut wallet = online_wallet(&root, &configuration(&root)).await;
    wallet.create_or_open_vault_wallet(&[0; 32]).await.unwrap();
    let _ = wallet.signed_tx_hash("dead").await;
    panic!("export was not interrupted");
}

#[tokio::test]
async fn interrupted_export() {
    fn check_files(path: &Path) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                check_files(&path);
            } else {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !bytes
                        .windows(password().len())
                        .any(|w| w == password().as_bytes()),
                    "wallet password persisted during export"
                );
            }
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("online");
    let mut owner = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "interrupted_export_worker"])
        .env("EXPORT_TEST_ROOT", temp.path())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !root.join("export-started").exists() {
            assert!(owner.try_wait().unwrap().is_none(), "export did not start");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    owner.kill().await.unwrap();
    assert!(
        fs::read_dir(&root)
            .unwrap()
            .any(|e| e.unwrap().path().join("signed").is_file())
    );
    check_files(&root);
}

#[tokio::test]
async fn offline_operations() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = configuration(temp.path());
    let mut c = RpcWallet::start_offline(cfg.clone(), password())
        .await
        .unwrap();
    let mut a = online_wallet(temp.path(), &cfg).await;
    for wallet in [&c, &a] {
        wallet.create_or_open_vault_wallet(&[0; 32]).await.unwrap();
    }
    assert_eq!(c.prepare_multisig().await.unwrap(), "prepared");
    let peers = ["first".to_string(), "second".to_string()];
    assert!(!c.make_multisig(2, &peers).await.unwrap().status.ready);
    assert!(c.exchange_multisig_keys(&peers).await.unwrap().status.ready);
    let blob = a.export_outputs().await.unwrap();
    assert_eq!(blob, b"Monero output export\x04sample");
    assert!(
        c.import_outputs(b"Monero output export\x05sample")
            .await
            .is_err()
    );
    let fingerprint = c.import_outputs(&blob).await.unwrap();
    assert_eq!(fingerprint, a.hybrid_output_fingerprint().await.unwrap());
    assert_ne!(fingerprint, a.output_fingerprint().await.unwrap());
    assert_eq!(c.export_sync_info().await.unwrap(), "sync");
    assert_eq!(c.import_sync_info(&peers).await.unwrap(), 1);
    assert_eq!(fingerprint, c.hybrid_output_fingerprint().await.unwrap());
    assert_eq!(c.hybrid_output_view().await.unwrap(), (fingerprint, 1));
    for err in [
        c.refresh().await.unwrap_err(),
        c.construct_multisig_tx(&[("dest".into(), 5)], &[])
            .await
            .unwrap_err(),
        c.sweep("dest").await.unwrap_err(),
        c.submit_multisig_tx("abcd").await.unwrap_err(),
        c.export_outputs().await.unwrap_err(),
        a.import_outputs(&blob).await.unwrap_err(),
        c.signed_tx_hash("abcd").await.unwrap_err(),
    ] {
        assert!(matches!(err, WalletError::Unsupported(_)));
    }
    let (set, hashes) = c.sign_multisig_tx("1234").await.unwrap();
    for bad in ["", "invalid", "ab", "cd", "0000"] {
        assert!(a.signed_tx_hash(bad).await.is_err());
        assert_eq!(a.primary_address().await.unwrap(), "vault");
    }
    assert_eq!(
        hex::encode(a.signed_tx_hash(&set).await.unwrap()),
        hashes[0]
    );
    assert_eq!(a.primary_address().await.unwrap(), "vault");
    c.shutdown().await.unwrap();
    a.shutdown().await.unwrap();
    for name in ["online", "offline"] {
        let calls = fs::read_to_string(temp.path().join(name).join("calls")).unwrap();
        for forbidden in [
            "refresh",
            "get_height",
            "submit_multisig",
            "transfer",
            "sweep_all",
        ] {
            assert!(!calls.lines().any(|line| line == forbidden));
        }
        assert_eq!(
            calls.matches("import_outputs\n").count(),
            usize::from(name == "offline")
        );
    }
}

// Only the Docker worker invokes this adapter. Its private stdin/stdout pipes
// stay inside one container. Python checks the same invariants as offline-probe
// and forwards only the bounded stage-specific messages through the host.
#[tokio::test]
#[ignore = "uses verified Monero binaries in the isolated regtest container"]
async fn offline_adapter() {
    use rand::{RngCore, rngs::OsRng};
    use serde_json::{Value, json};
    use std::io::{BufRead, Read, Write};

    let mut secret = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(secret.as_mut());
    let password = Zeroizing::new(hex::encode(secret.as_ref()));
    let root = std::env::current_dir().unwrap();
    let offline = std::env::var("ADAPTER_ROLE").unwrap() == "C";
    let launch = || async {
        let wallet_dir = root.join("wallet");
        let timeout = Duration::from_secs(30);
        let network = Network::Mainnet;
        let w = if offline {
            RpcWallet::start_offline(
                OfflineConfig {
                    binary_path: "/usr/local/bin/monero-wallet-rpc".into(),
                    wallet_dir,
                    network,
                    timeout,
                },
                password.clone(),
            )
            .await
        } else {
            RpcWallet::start(
                WalletConfig {
                    binary_path: std::env::var_os("ADAPTER_RPC").unwrap().into(),
                    wallet_dir,
                    network,
                    timeout,
                    daemon_url: "http://127.0.0.1:18081".parse().unwrap(),
                    trusted_daemon: true,
                },
                password.clone(),
            )
            .await
        }
        .unwrap();
        w.create_or_open_vault_wallet(&[1; 32]).await.unwrap();
        if offline {
            let mut ports = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(std::env::var_os("ADAPTER_PORTS").unwrap())
                .unwrap();
            writeln!(ports, "{}", w.endpoint_url().port().unwrap()).unwrap();
        }
        w
    };
    let mut wallet = launch().await;
    let mut imported = None;
    loop {
        let mut line = String::new();
        let mut input = std::io::stdin().lock().take(8 * 1024 * 1024);
        input.read_line(&mut line).unwrap();
        assert!(line.ends_with('\n'));
        drop(input);
        let (method, p): (String, Value) = serde_json::from_str(&line).unwrap();
        let strings = |key: &str| serde_json::from_value::<Vec<String>>(p[key].clone()).unwrap();
        let tx = || p["tx_data_hex"].as_str().unwrap();
        let reply = match method.as_str() {
            "stop" => {
                wallet.shutdown().await.unwrap();
                break;
            }
            "reopen" => {
                wallet.shutdown().await.unwrap();
                wallet = launch().await;
                if let Some(fp) = imported {
                    assert!(wallet.hybrid_output_fingerprint().await.unwrap() == fp);
                }
                json!({})
            }
            "prepare_multisig" => json!({"multisig_info":wallet.prepare_multisig().await.unwrap()}),
            "make_multisig" | "exchange_multisig_keys" => {
                let peers = strings("multisig_info");
                let step = if method == "make_multisig" {
                    wallet.make_multisig(2, &peers).await
                } else {
                    wallet.exchange_multisig_keys(&peers).await
                }
                .unwrap();
                json!({"multisig_info":step.next_multisig_info})
            }
            "is_multisig" => {
                let s = wallet.multisig_status().await.unwrap();
                json!({"multisig":s.is_multisig,"ready":s.ready,"threshold":s.threshold,"total":s.total})
            }
            "get_address" => json!({"address":wallet.primary_address().await.unwrap()}),
            "refresh" => {
                wallet.refresh().await.unwrap();
                json!({})
            }
            "export_outputs" => {
                json!({"outputs_data_hex":hex::encode(wallet.export_outputs().await.unwrap())})
            }
            "import_outputs" => {
                let data = hex::decode(p["outputs_data_hex"].as_str().unwrap()).unwrap();
                imported = Some(wallet.import_outputs(&data).await.unwrap());
                json!({"num_imported":wallet.local_outputs().await.unwrap().len()})
            }
            "incoming_transfers" => {
                let rows = wallet.local_outputs().await.unwrap();
                assert_eq!(rows.len(), 1);
                let t = &rows[0];
                json!({"transfers":[{"pubkey":hex::encode(t.public_key),"global_index":t.global_index,
                    "amount":t.amount,"subaddr_index":{"major":t.major,"minor":t.minor},
                    "key_image":t.key_image,"spent":t.spent,"frozen":t.frozen}]})
            }
            "export_multisig_info" => json!({"info":wallet.export_sync_info().await.unwrap()}),
            "import_multisig_info" => {
                json!({"n_outputs":wallet.import_sync_info(&strings("info")).await.unwrap()})
            }
            "transfer" => {
                let d = &p["destinations"][0];
                let dest = (
                    d["address"].as_str().unwrap().to_owned(),
                    d["amount"].as_u64().unwrap(),
                );
                json!({"multisig_txset":wallet.construct_multisig_tx(&[dest], &[]).await.unwrap()})
            }
            "describe_transfer" => match wallet
                .describe_multisig_tx(p["multisig_txset"].as_str().unwrap())
                .await
            {
                Err(WalletError::Rpc { .. }) => json!(null),
                other => {
                    let s = other.unwrap();
                    assert_eq!(s.recipients.len(), 1);
                    json!({"desc":[{"fee":s.fee,"amount_in":s.amount_in,"unlock_time":s.unlock_time,
                        "change_address":s.change_address,"change_amount":s.change_amount,
                        "recipients":[{"address":s.recipients[0].0,"amount":s.recipients[0].1}]}]})
                }
            },
            "sign_multisig" => {
                let (data, hashes) = wallet.sign_multisig_tx(tx()).await.unwrap();
                json!({"tx_data_hex":data, "tx_hash_list":hashes})
            }
            "derive_hash" => json!(hex::encode(wallet.signed_tx_hash(tx()).await.unwrap())),
            "submit_multisig" => {
                json!({"tx_hash_list":wallet.submit_multisig_tx(tx()).await.unwrap()})
            }
            _ => panic!("unexpected adapter operation"),
        };
        let mut out = std::io::stdout().lock();
        writeln!(out, "\nADAPTER {reply}").unwrap();
        out.flush().unwrap();
    }
}
