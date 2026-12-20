#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use conclave_core::types::Network;
use conclave_wallet::backend::{KexStepOutput, MultisigStatus, WalletError};
use conclave_wallet::setup::verify_unanimous_addresses;
use conclave_wallet::supervisor::{RpcWallet, WalletConfig};
use md5::{Digest, Md5};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;
use zeroize::Zeroizing;

fn md5_hex(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn parse_digest_auth(header: &str) -> Option<BTreeMap<String, String>> {
    let rest = header.strip_prefix("Digest ")?;
    let mut map = BTreeMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            out
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_string()
        };
        map.insert(key, val);
    }
    Some(map)
}

fn verify_digest_header(
    header: &str,
    expected_user: &str,
    expected_pass: &str,
    expected_realm: &str,
    expected_nonce: &str,
    expected_nc: &str,
) -> Option<()> {
    let params = parse_digest_auth(header)?;
    if params.get("username")?.as_str() != expected_user
        || params.get("realm")?.as_str() != expected_realm
        || params.get("nonce")?.as_str() != expected_nonce
        || params.get("nc")?.as_str() != expected_nc
        || params.get("qop")?.as_str() != "auth"
    {
        return None;
    }
    let uri = params.get("uri")?;
    let cnonce = params.get("cnonce")?;
    if cnonce.is_empty() {
        return None;
    }
    let ha1 = md5_hex(&format!("{expected_user}:{expected_realm}:{expected_pass}"));
    let ha2 = md5_hex(&format!("POST:{uri}"));
    let expected_resp = md5_hex(&format!(
        "{ha1}:{expected_nonce}:{expected_nc}:{cnonce}:auth:{ha2}"
    ));
    (params.get("response")?.as_str() == expected_resp).then_some(())
}

struct HttpRequest {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let _req_line = lines.next()?;
    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().ok()?;
            }
            headers.insert(key, val);
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Some(HttpRequest {
        headers,
        body: buf[header_end..header_end + content_length].to_vec(),
    })
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SimTransfer {
    amount: u64,
    spent: bool,
    global_index: u64,
    tx_hash: String,
    subaddr_index: SimSubaddr,
    key_image: String,
    pubkey: String,
    block_height: u64,
    frozen: bool,
    unlocked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SimSubaddr {
    major: u32,
    minor: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SimChainFeed {
    height: u64,
    blocks_fetched: u64,
    received_money: bool,
    reverse_transfer_order: bool,
    balance_override: Option<(u64, u64)>,
    transfers: Vec<SimTransfer>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SimWalletFile {
    password_hash: String,
    address: String,
    multisig: bool,
    ready: bool,
    threshold: u16,
    total: u16,
    round: u8,
    participant_id: String,
    r1_material: String,
    group_seed: Vec<String>,
}

fn write_fake_wrapper(dir: &Path, state_dir: &Path, mode: &str, node_id: &str) -> PathBuf {
    fs::create_dir_all(state_dir).unwrap();
    let test_exe = std::env::current_exe().unwrap();
    let script = dir.join(format!("fake-wallet-{node_id}.sh"));
    let content = format!(
        "#!/bin/sh\n\
         ARGS_FILE=\"{state}/args-$$.txt\"\n\
         : > \"$ARGS_FILE\"\n\
         for a in \"$@\"; do\n\
           printf '%s\\n' \"$a\" >> \"$ARGS_FILE\"\n\
         done\n\
         export CONCLAVE_SETUP_ARGS_FILE=\"$ARGS_FILE\"\n\
         export CONCLAVE_SETUP_STATE_DIR=\"{state}\"\n\
         export CONCLAVE_SETUP_MODE=\"{mode}\"\n\
         export CONCLAVE_SETUP_NODE_ID=\"{node_id}\"\n\
         exec \"{exe}\" --exact fake_setup_rpc_entrypoint --ignored >/dev/null 2>&1\n",
        state = state_dir.display(),
        mode = mode,
        node_id = node_id,
        exe = test_exe.display(),
    );
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    script
}

fn base_config(binary_path: PathBuf, wallet_dir: PathBuf) -> WalletConfig {
    WalletConfig {
        binary_path,
        wallet_dir,
        network: Network::Mainnet,
        daemon_url: Url::parse("http://127.0.0.1:18081").unwrap(),
        trusted_daemon: true,
        timeout: Duration::from_secs(5),
    }
}

fn derive_vault_addr(seeds: &[String], threshold: u16, total: u16) -> String {
    let mut sorted = seeds.to_vec();
    sorted.sort();
    let digest = md5_hex(&format!("{threshold}:{total}:{}", sorted.join("|")));
    format!("4Vault{digest}")
}

fn assert_status(
    status: &MultisigStatus,
    is_multisig: bool,
    kex_is_done: bool,
    ready: bool,
    threshold: u16,
    total: u16,
) {
    assert_eq!(status.is_multisig, is_multisig);
    assert_eq!(status.kex_is_done, kex_is_done);
    assert_eq!(status.ready, ready);
    assert_eq!(status.threshold, threshold);
    assert_eq!(status.total, total);
}

async fn run_simulated_dkg(
    threshold: u16,
    total: u16,
    mode: &str,
) -> (Vec<TempDir>, Vec<RpcWallet>, Vec<String>) {
    let mut dirs = Vec::new();
    let mut wallets = Vec::new();
    let vault_id = [0x42u8; 32];

    for idx in 0..total {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let node_id = format!("n{idx}");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, mode, &node_id);
        let cfg = base_config(bin, wallet_dir);
        let pw = Zeroizing::new(format!("wallet-secret-{idx}"));
        let wallet = RpcWallet::start(cfg, pw).await.unwrap();
        wallet.create_or_open_vault_wallet(&vault_id).await.unwrap();
        let initial = wallet.multisig_status().await.unwrap();
        assert_status(&initial, false, false, false, 0, 0);
        dirs.push(tmp);
        wallets.push(wallet);
    }

    // Round 1: prepare_multisig
    let mut round_blobs = Vec::with_capacity(usize::from(total));
    for w in &wallets {
        round_blobs.push(w.prepare_multisig().await.unwrap());
    }

    // Round 2: make_multisig with peer-only blobs
    let mut next_blobs = Vec::with_capacity(usize::from(total));
    for (i, w) in wallets.iter().enumerate() {
        let peers: Vec<String> = round_blobs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, b)| b.clone())
            .collect();
        let step: KexStepOutput = w.make_multisig(threshold, &peers).await.unwrap();
        assert_status(&step.status, true, false, false, threshold, total);
        assert_eq!(step.address, None);
        next_blobs.push(step.next_multisig_info.expect("round 2 requires next info"));
    }
    round_blobs = next_blobs;

    // Rounds 3 ..= (total - threshold + 3): exchange_multisig_keys
    let exchange_rounds = usize::from(total - threshold) + 1;
    let mut final_addresses = Vec::new();
    for r in 0..exchange_rounds {
        let is_final = r + 1 == exchange_rounds;
        let mut next = Vec::with_capacity(usize::from(total));
        for (i, w) in wallets.iter().enumerate() {
            let peers: Vec<String> = round_blobs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, b)| b.clone())
                .collect();
            let step = w.exchange_multisig_keys(&peers).await.unwrap();
            if is_final {
                assert_status(&step.status, true, true, true, threshold, total);
                // Terminal exchange data MUST be suppressed even when RPC returns non-empty multisig_info.
                assert_eq!(step.next_multisig_info, None);
                let step_addr = step.address.expect("ready step must include address");
                let queried = w.primary_address().await.unwrap();
                assert_eq!(step_addr, queried);
                if i == 0 {
                    final_addresses.clear();
                }
                final_addresses.push(queried);
            } else {
                assert_status(&step.status, true, false, false, threshold, total);
                assert_eq!(step.address, None);
                next.push(step.next_multisig_info.expect("non-final needs next info"));
            }
        }
        round_blobs = next;
    }

    (dirs, wallets, final_addresses)
}

#[tokio::test]
async fn setup_rounds() {
    // 1. Valid 2/2, 2/3, and 3/5 setup rounds converge cleanly with unanimous attestation.
    for (m, n) in [(2u16, 2u16), (2, 3), (3, 5)] {
        let (_dirs, mut wallets, addresses) = run_simulated_dkg(m, n, "normal").await;
        let refs: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let agreed = verify_unanimous_addresses(&refs).unwrap();
        assert!(!agreed.is_empty());
        for w in &mut wallets {
            w.shutdown().await.unwrap();
        }
    }

    // 2. Unanimous attestation rejects divergent primary addresses across peers.
    {
        let err = verify_unanimous_addresses(&["4AddrA", "4AddrA", "4AddrB"]).unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidResponse(_) | WalletError::InvalidState(_)
        ));
    }

    // 3. Unsupported thresholds and malformed peer inputs are rejected prior to RPC mutation.
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, "normal", "thresh");
        let mut wallet =
            RpcWallet::start(base_config(bin, wallet_dir), Zeroizing::new("pw".into()))
                .await
                .unwrap();
        wallet
            .create_or_open_vault_wallet(&[0x11; 32])
            .await
            .unwrap();
        let _ = wallet.prepare_multisig().await.unwrap();

        // threshold == 0
        assert!(
            wallet
                .make_multisig(0, &["p1".into(), "p2".into()])
                .await
                .is_err()
        );
        // threshold > total (3-of-2)
        assert!(wallet.make_multisig(3, &["p1".into()]).await.is_err());
        // total < 2 (empty peer_infos -> 1-of-1)
        assert!(wallet.make_multisig(1, &[]).await.is_err());
        // total > 16 (2-of-17)
        let sixteen: Vec<String> = (0..16).map(|i| format!("p{i}")).collect();
        assert!(wallet.make_multisig(2, &sixteen).await.is_err());
        // empty peer blob
        assert!(
            wallet
                .make_multisig(2, &["p1".into(), "   ".into()])
                .await
                .is_err()
        );
        wallet.shutdown().await.unwrap();
    }

    // 4. Status mismatch cases: wrong threshold/total or mismatched get_address on ready.
    for bad_mode in [
        "status_mismatch_make",
        "status_mismatch_exchange",
        "address_mismatch",
    ] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, bad_mode, "bad");
        let mut wallet =
            RpcWallet::start(base_config(bin, wallet_dir), Zeroizing::new("pw".into()))
                .await
                .unwrap();
        wallet
            .create_or_open_vault_wallet(&[0x22; 32])
            .await
            .unwrap();
        let _ = wallet.prepare_multisig().await.unwrap();

        if bad_mode == "status_mismatch_make" {
            let err = wallet.make_multisig(2, &["p1".into()]).await.unwrap_err();
            assert!(matches!(err, WalletError::InvalidResponse(_)));
        } else {
            let _ = wallet.make_multisig(2, &["p1".into()]).await.unwrap();
            let err = wallet
                .exchange_multisig_keys(&["p1_r2".into()])
                .await
                .unwrap_err();
            assert!(matches!(err, WalletError::InvalidResponse(_)));
        }
        wallet.shutdown().await.unwrap();
    }

    // 5. Exhausted rounds: 2-of-2 fails to converge at max_kex_rounds (3); next exchange rejects.
    {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, "exhaust_rounds", "exhaust");
        let mut wallet =
            RpcWallet::start(base_config(bin, wallet_dir), Zeroizing::new("pw".into()))
                .await
                .unwrap();
        wallet
            .create_or_open_vault_wallet(&[0x33; 32])
            .await
            .unwrap();
        let _ = wallet.prepare_multisig().await.unwrap();
        let r2 = wallet.make_multisig(2, &["p1".into()]).await.unwrap();
        assert!(!r2.status.ready);
        // Round 3 == max_kex_rounds(2, 2): still returns Ok(ready=false) so FSM can fault cleanly.
        let r3 = wallet
            .exchange_multisig_keys(&["p1_r2".into()])
            .await
            .unwrap();
        assert!(!r3.status.ready);
        // Round 4 exceeds max_kex_rounds(2, 2): must be rejected by RpcWallet.
        let err = wallet
            .exchange_multisig_keys(&["p1_r3".into()])
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidState(_)));
        wallet.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn setup_reopen() {
    let vault_id = [0x55u8; 32];
    let pw = Zeroizing::new("strong-vault-password".to_string());

    // 1. Create wallet once on confirmed absence, run 2/2 DKG, shut down, reopen with right password.
    let (dirs, mut wallets, addrs) = run_simulated_dkg(2, 2, "normal").await;
    let expected_addr = addrs[0].clone();
    let dir0_state = dirs[0].path().join("state");
    let dir0_wallet = dirs[0].path().join("wallet");
    for w in &mut wallets {
        w.shutdown().await.unwrap();
    }

    let wallet_file = dir0_wallet.join("vault_wallet");
    let keys_file = dir0_wallet.join("vault_wallet.keys");
    assert!(wallet_file.is_file());
    assert!(keys_file.is_file());
    assert_eq!(
        fs::metadata(&wallet_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&keys_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved_wallet_bytes = fs::read(&wallet_file).unwrap();
    let saved_keys_bytes = fs::read(&keys_file).unwrap();

    // Wrong password must fail and NEVER call create_wallet or overwrite disk files.
    {
        let bin = write_fake_wrapper(dirs[0].path(), &dir0_state, "normal", "n0-wrong");
        let mut wrong = RpcWallet::start(
            base_config(bin, dir0_wallet.clone()),
            Zeroizing::new("wrong-password".to_string()),
        )
        .await
        .unwrap();
        let err = wrong
            .create_or_open_vault_wallet(&vault_id)
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::Rpc { .. }));
        assert_eq!(fs::read(&wallet_file).unwrap(), saved_wallet_bytes);
        assert_eq!(fs::read(&keys_file).unwrap(), saved_keys_bytes);
        let creates: usize = fs::read_to_string(dir0_state.join("create_count.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(creates, 1, "must never recreate over existing wallet");
        wrong.shutdown().await.unwrap();
    }

    // Reopen with correct password preserves address, encryption, and multisig readiness.
    {
        let bin = write_fake_wrapper(dirs[0].path(), &dir0_state, "normal", "n0-reopen");
        let pw0 = Zeroizing::new("wallet-secret-0".to_string());
        let mut reopened = RpcWallet::start(base_config(bin, dir0_wallet.clone()), pw0)
            .await
            .unwrap();
        reopened
            .create_or_open_vault_wallet(&vault_id)
            .await
            .unwrap();
        let status = reopened.multisig_status().await.unwrap();
        assert_status(&status, true, true, true, 2, 2);
        assert_eq!(reopened.primary_address().await.unwrap(), expected_addr);

        // Binding a different vault_id on an already-bound wallet must fail.
        let err = reopened
            .create_or_open_vault_wallet(&[0x99u8; 32])
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidState(_)));

        let creates: usize = fs::read_to_string(dir0_state.join("create_count.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            creates, 1,
            "reopen must call open_wallet, not create_wallet"
        );
        reopened.shutdown().await.unwrap();
    }

    // 2. Unreadable / partial / symlinked wallet files must NEVER trigger create_wallet.
    for case in ["keys_only", "corrupt_wallet", "symlink_wallet"] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        fs::create_dir_all(&wallet_dir).unwrap();
        fs::set_permissions(&wallet_dir, fs::Permissions::from_mode(0o700)).unwrap();

        match case {
            "keys_only" => {
                fs::write(wallet_dir.join("vault_wallet.keys"), b"partial-keys-blob").unwrap();
            }
            "corrupt_wallet" => {
                fs::write(wallet_dir.join("vault_wallet"), b"not-a-valid-wallet").unwrap();
                fs::write(wallet_dir.join("vault_wallet.keys"), b"not-valid-keys").unwrap();
            }
            "symlink_wallet" => {
                let target = tmp.path().join("outside");
                fs::write(&target, b"decoy").unwrap();
                symlink(&target, wallet_dir.join("vault_wallet")).unwrap();
            }
            _ => unreachable!(),
        }

        let bin = write_fake_wrapper(tmp.path(), &state_dir, "normal", case);
        let mut wallet = RpcWallet::start(base_config(bin, wallet_dir.clone()), pw.clone())
            .await
            .unwrap();
        let err = wallet
            .create_or_open_vault_wallet(&vault_id)
            .await
            .unwrap_err();
        assert!(
            matches!(err, WalletError::Rpc { .. } | WalletError::InvalidState(_)),
            "case {case} must fail without creating over unreadable wallet, got {err:?}"
        );
        assert!(
            !state_dir.join("create_count.txt").exists(),
            "case {case} must never invoke create_wallet"
        );
        wallet.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn setup_sync() {
    let (dirs, mut wallets, _addrs) = run_simulated_dkg(2, 3, "normal").await;
    let w0 = &wallets[0];
    let state0 = dirs[0].path().join("state");

    // 1. Repeated exports succeed and return non-empty hex.
    let exp0_a = w0.export_sync_info().await.unwrap();
    let exp0_b = w0.export_sync_info().await.unwrap();
    assert!(!exp0_a.is_empty());
    assert!(!exp0_b.is_empty());
    let exp1 = wallets[1].export_sync_info().await.unwrap();
    let exp2 = wallets[2].export_sync_info().await.unwrap();

    // 2. Empty or whitespace import_sync_info payloads are rejected.
    assert!(matches!(
        w0.import_sync_info(&[]).await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        w0.import_sync_info(&[exp1.clone(), "  ".into()]).await,
        Err(WalletError::InvalidState(_))
    ));

    // 3. Initial empty output_fingerprint is deterministic and height/balance start at 0.
    let fp_empty_a = w0.output_fingerprint().await.unwrap();
    let fp_empty_b = w0.output_fingerprint().await.unwrap();
    assert_eq!(fp_empty_a, fp_empty_b);
    assert_eq!(w0.balance().await.unwrap(), (0, 0));

    // 4. Inject two outputs at height 10, refresh, import peer sync info, check unlocked balance.
    let out1 = SimTransfer {
        amount: 2_000_000_000_000,
        spent: false,
        global_index: 101,
        tx_hash: "aa".repeat(32),
        subaddr_index: SimSubaddr { major: 0, minor: 0 },
        key_image: "".to_string(),
        pubkey: "11".repeat(32),
        block_height: 10,
        frozen: false,
        unlocked: false,
    };
    let out2 = SimTransfer {
        amount: 3_000_000_000_000,
        spent: false,
        global_index: 102,
        tx_hash: "bb".repeat(32),
        subaddr_index: SimSubaddr { major: 0, minor: 0 },
        key_image: "".to_string(),
        pubkey: "22".repeat(32),
        block_height: 10,
        frozen: false,
        unlocked: false,
    };
    let mut feed = SimChainFeed {
        height: 10,
        blocks_fetched: 10,
        received_money: true,
        reverse_transfer_order: false,
        balance_override: None,
        transfers: vec![out1.clone(), out2.clone()],
    };
    fs::write(
        state0.join("chain_feed.json"),
        serde_json::to_vec(&feed).unwrap(),
    )
    .unwrap();

    assert_eq!(w0.refresh().await.unwrap(), 10);
    let fp_two = w0.output_fingerprint().await.unwrap();
    assert_ne!(fp_two, fp_empty_a);

    // Importing peer sync info must pass refresh_after_import=true and refresh afterward.
    let imported = w0
        .import_sync_info(&[exp1.clone(), exp2.clone()])
        .await
        .unwrap();
    assert_eq!(imported, 2);
    let (bal, unlocked) = w0.balance().await.unwrap();
    assert_eq!(bal, 5_000_000_000_000);
    assert!(unlocked > 0);
    assert_eq!(unlocked, 5_000_000_000_000);

    // 5. Output fingerprint ignores RPC order AND mutable fields (spent, key_image, frozen, unlocked).
    feed.reverse_transfer_order = true;
    feed.transfers[0].spent = true;
    feed.transfers[0].key_image = "cc".repeat(32);
    feed.transfers[0].frozen = true;
    feed.transfers[0].unlocked = true;
    feed.transfers[1].key_image = "dd".repeat(32);
    fs::write(
        state0.join("chain_feed.json"),
        serde_json::to_vec(&feed).unwrap(),
    )
    .unwrap();
    assert_eq!(w0.refresh().await.unwrap(), 10);
    let fp_reordered_mutated = w0.output_fingerprint().await.unwrap();
    assert_eq!(
        fp_reordered_mutated, fp_two,
        "output_fingerprint must ignore transfer order, key_image, spent, frozen, unlocked"
    );

    // 6. A new output arriving at UNCHANGED height 10 must change output_fingerprint.
    feed.transfers.push(SimTransfer {
        amount: 500_000_000_000,
        spent: false,
        global_index: 103,
        tx_hash: "ee".repeat(32),
        subaddr_index: SimSubaddr { major: 0, minor: 0 },
        key_image: String::new(),
        pubkey: "33".repeat(32),
        block_height: 10,
        frozen: false,
        unlocked: true,
    });
    fs::write(
        state0.join("chain_feed.json"),
        serde_json::to_vec(&feed).unwrap(),
    )
    .unwrap();
    assert_eq!(w0.refresh().await.unwrap(), 10);
    let fp_same_height_new_output = w0.output_fingerprint().await.unwrap();
    assert_ne!(
        fp_same_height_new_output, fp_two,
        "new output at unchanged block height must change output_fingerprint"
    );

    // 7. Corrupted balance (unlocked > balance) is rejected.
    feed.balance_override = Some((100, 200));
    fs::write(
        state0.join("chain_feed.json"),
        serde_json::to_vec(&feed).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        w0.balance().await,
        Err(WalletError::InvalidResponse(_))
    ));

    for w in &mut wallets {
        w.shutdown().await.unwrap();
    }
}

fn find_monero_wallet_rpc_bin() -> PathBuf {
    let candidates = [
        std::env::var("MONERO_WALLET_RPC_BIN")
            .ok()
            .map(PathBuf::from),
        Some(PathBuf::from("/usr/local/bin/monero-wallet-rpc")),
        Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.conclave-dev/monero/v0.18.5.5/monero-wallet-rpc"),
        ),
        Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../../.conclave-dev/monero/v0.18.5.5/monero-wallet-rpc"),
        ),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .expect("pinned monero-wallet-rpc binary not found")
}

fn random_hex_password() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw.as_mut());
    Zeroizing::new(hex::encode(raw.as_ref()))
}

#[tokio::test]
#[ignore]
async fn wallet_setup_regtest() {
    let bin = find_monero_wallet_rpc_bin();
    let daemon_url_str =
        std::env::var("MONEROD_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:18081".to_string());
    let daemon_url = Url::parse(&daemon_url_str).unwrap();
    let vault_id = [0xABu8; 32];

    let roots: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let wallet_dirs: Vec<PathBuf> = roots.iter().map(|d| d.path().join("wallet")).collect();
    assert_eq!(
        wallet_dirs
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
    let passwords: Vec<Zeroizing<String>> = (0..3).map(|_| random_hex_password()).collect();

    let mut wallets = Vec::with_capacity(3);
    for i in 0..3 {
        let cfg = WalletConfig {
            binary_path: bin.clone(),
            wallet_dir: wallet_dirs[i].clone(),
            network: Network::Mainnet,
            daemon_url: daemon_url.clone(),
            trusted_daemon: true,
            timeout: Duration::from_secs(30),
        };
        let w = RpcWallet::start(cfg, passwords[i].clone()).await.unwrap();
        w.create_or_open_vault_wallet(&vault_id).await.unwrap();
        let st = w.multisig_status().await.unwrap();
        assert_status(&st, false, false, false, 0, 0);
        wallets.push(w);
    }

    // Round 1: prepare_multisig
    let mut blobs = Vec::with_capacity(3);
    for w in &wallets {
        blobs.push(w.prepare_multisig().await.unwrap());
    }

    // Round 2: make_multisig (2-of-3)
    let mut r2_blobs = Vec::with_capacity(3);
    for (i, w) in wallets.iter().enumerate() {
        let peers: Vec<String> = blobs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| s.clone())
            .collect();
        let out = w.make_multisig(2, &peers).await.unwrap();
        assert_status(&out.status, true, false, false, 2, 3);
        r2_blobs.push(out.next_multisig_info.unwrap());
    }

    // Round 3: first exchange_multisig_keys -> not ready yet
    let mut r3_blobs = Vec::with_capacity(3);
    for (i, w) in wallets.iter().enumerate() {
        let peers: Vec<String> = r2_blobs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| s.clone())
            .collect();
        let out = w.exchange_multisig_keys(&peers).await.unwrap();
        assert_status(&out.status, true, false, false, 2, 3);
        r3_blobs.push(out.next_multisig_info.unwrap());
    }

    // Round 4: final exchange_multisig_keys -> ready, terminal info discarded, addresses agree
    let mut addresses = Vec::with_capacity(3);
    for (i, w) in wallets.iter().enumerate() {
        let peers: Vec<String> = r3_blobs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| s.clone())
            .collect();
        let out = w.exchange_multisig_keys(&peers).await.unwrap();
        assert_status(&out.status, true, true, true, 2, 3);
        assert_eq!(out.next_multisig_info, None);
        let addr = out.address.unwrap();
        assert_eq!(addr, w.primary_address().await.unwrap());
        addresses.push(addr);
    }
    let addr_refs: Vec<&str> = addresses.iter().map(String::as_str).collect();
    let vault_addr = verify_unanimous_addresses(&addr_refs).unwrap().to_string();

    for w in &mut wallets {
        w.shutdown().await.unwrap();
    }
    drop(wallets);

    // Verify wrong password fails reopen without recreating.
    {
        let before_keys = fs::read(wallet_dirs[0].join("vault_wallet.keys")).unwrap();
        let cfg = WalletConfig {
            binary_path: bin.clone(),
            wallet_dir: wallet_dirs[0].clone(),
            network: Network::Mainnet,
            daemon_url: daemon_url.clone(),
            trusted_daemon: true,
            timeout: Duration::from_secs(30),
        };
        let mut wrong = RpcWallet::start(cfg, random_hex_password()).await.unwrap();
        assert!(wrong.create_or_open_vault_wallet(&vault_id).await.is_err());
        assert_eq!(
            fs::read(wallet_dirs[0].join("vault_wallet.keys")).unwrap(),
            before_keys
        );
        wrong.shutdown().await.unwrap();
    }

    // Reopen all three wallets with their real passwords and verify status & address.
    let mut reopened = Vec::with_capacity(3);
    for i in 0..3 {
        let cfg = WalletConfig {
            binary_path: bin.clone(),
            wallet_dir: wallet_dirs[i].clone(),
            network: Network::Mainnet,
            daemon_url: daemon_url.clone(),
            trusted_daemon: true,
            timeout: Duration::from_secs(30),
        };
        let w = RpcWallet::start(cfg, passwords[i].clone()).await.unwrap();
        w.create_or_open_vault_wallet(&vault_id).await.unwrap();
        let st = w.multisig_status().await.unwrap();
        assert_status(&st, true, true, true, 2, 3);
        assert_eq!(w.primary_address().await.unwrap(), vault_addr);
        reopened.push(w);
    }

    // Mine 65 blocks to vault_addr on regtest monerod, refresh, sync partial key images, check balance & fingerprint.
    let daemon_json_rpc = daemon_url.join("json_rpc").unwrap();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let mine_resp = http
        .post(daemon_json_rpc)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": "generateblocks",
            "params": {
                "wallet_address": vault_addr,
                "amount_of_blocks": 65
            }
        }))
        .send()
        .await
        .unwrap();
    assert!(mine_resp.status().is_success());

    let mut sync_exports = Vec::with_capacity(3);
    for w in &reopened {
        let h = w.refresh().await.unwrap();
        assert!(h >= 65);
        sync_exports.push(w.export_sync_info().await.unwrap());
    }

    let mut fps = Vec::with_capacity(3);
    for (i, w) in reopened.iter().enumerate() {
        let peers: Vec<String> = sync_exports
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| s.clone())
            .collect();
        let n_out = w.import_sync_info(&peers).await.unwrap();
        assert!(n_out > 0);
        let (bal, unlocked) = w.balance().await.unwrap();
        assert!(bal > 0);
        assert!(unlocked > 0, "expected unlocked balance after 65 blocks");
        fps.push(w.output_fingerprint().await.unwrap());
    }
    assert_eq!(fps[0], fps[1]);
    assert_eq!(fps[1], fps[2]);

    for w in &mut reopened {
        w.shutdown().await.unwrap();
    }
    println!("wallet_setup_regtest OK: vault_addr={vault_addr}");
}

#[test]
#[ignore]
fn fake_setup_rpc_entrypoint() {
    let Ok(args_file) = std::env::var("CONCLAVE_SETUP_ARGS_FILE") else {
        return;
    };
    let state_dir = PathBuf::from(std::env::var("CONCLAVE_SETUP_STATE_DIR").unwrap());
    let mode = std::env::var("CONCLAVE_SETUP_MODE").unwrap();
    let node_id = std::env::var("CONCLAVE_SETUP_NODE_ID").unwrap();
    let args: Vec<String> = fs::read_to_string(args_file)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();

    let find_flag = |name: &str| -> String {
        let idx = args.iter().position(|a| a == name).unwrap();
        args[idx + 1].clone()
    };
    let port: u16 = find_flag("--rpc-bind-port").parse().unwrap();
    let wallet_dir = PathBuf::from(find_flag("--wallet-dir"));
    let conf_path = PathBuf::from(find_flag("--config-file"));
    let conf_body = fs::read_to_string(&conf_path).unwrap();
    let login = conf_body
        .lines()
        .find_map(|l| l.strip_prefix("rpc-login="))
        .unwrap()
        .to_string();
    let (user, rpc_secret) = login.split_once(':').unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let mut nonce_seq = 0usize;
        let mut nonces: HashMap<String, u32> = HashMap::new();
        let mut open_wallet: Option<SimWalletFile> = None;

        loop {
            tokio::select! {
                _ = sigterm.recv() => break,
                accepted = listener.accept() => {
                    let Ok((mut s, _)) = accepted else { break; };
                    let Some(req) = read_http_request(&mut s).await else { continue; };
                    let auth_ok = req.headers.get("authorization").and_then(|auth| {
                        let params = parse_digest_auth(auth)?;
                        let req_nonce = params.get("nonce")?.clone();
                        let last_nc = nonces.get_mut(&req_nonce)?;
                        let next_nc = *last_nc + 1;
                        let expected_nc = format!("{next_nc:08x}");
                        verify_digest_header(auth, user, rpc_secret, "monero-rpc", &req_nonce, &expected_nc)?;
                        *last_nc = next_nc;
                        Some(())
                    });
                    if auth_ok.is_none() {
                        nonce_seq += 1;
                        let fresh_nonce = format!("setup-nonce-{nonce_seq}");
                        nonces.insert(fresh_nonce.clone(), 0);
                        let challenge = format!(
                            "Digest realm=\"monero-rpc\", nonce=\"{fresh_nonce}\", qop=\"auth\", algorithm=MD5"
                        );
                        write_http_response(
                            &mut s,
                            "401 Unauthorized",
                            &[("WWW-Authenticate", challenge.as_str())],
                            b"",
                        )
                        .await;
                        continue;
                    }

                    let rpc: Value = serde_json::from_slice(&req.body).unwrap();
                    let method = rpc["method"].as_str().unwrap_or("");
                    let params = &rpc["params"];
                    let id = rpc["id"].clone();

                    let send_ok = |result: Value| {
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": result,
                        })).unwrap()
                    };
                    let send_err = |code: i64, message: &str| {
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": code, "message": message },
                        })).unwrap()
                    };

                    let mut should_exit = false;
                    let body = match method {
                        "get_version" => send_ok(json!({ "version": 196618 })),
                        "create_wallet" => {
                            let create_count_path = state_dir.join("create_count.txt");
                            let prev: usize = fs::read_to_string(&create_count_path)
                                .ok()
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            fs::write(&create_count_path, (prev + 1).to_string()).unwrap();

                            let filename = params["filename"].as_str().unwrap();
                            let pw = params["password"].as_str().unwrap();
                            let w = SimWalletFile {
                                password_hash: md5_hex(pw),
                                address: format!("4Init{node_id}"),
                                multisig: false,
                                ready: false,
                                threshold: 0,
                                total: 0,
                                round: 0,
                                participant_id: node_id.clone(),
                                r1_material: format!("R1-{node_id}"),
                                group_seed: Vec::new(),
                            };
                            let encoded = serde_json::to_vec(&w).unwrap();
                            let wpath = wallet_dir.join(filename);
                            let kpath = wallet_dir.join(format!("{filename}.keys"));
                            fs::write(&wpath, &encoded).unwrap();
                            fs::write(&kpath, &encoded).unwrap();
                            fs::set_permissions(&wpath, fs::Permissions::from_mode(0o600)).unwrap();
                            fs::set_permissions(&kpath, fs::Permissions::from_mode(0o600)).unwrap();
                            open_wallet = Some(w);
                            send_ok(json!({}))
                        }
                        "open_wallet" => {
                            let filename = params["filename"].as_str().unwrap();
                            let pw = params["password"].as_str().unwrap();
                            let wpath = wallet_dir.join(filename);
                            let kpath = wallet_dir.join(format!("{filename}.keys"));
                            match (fs::read(&wpath), fs::read(&kpath)) {
                                (Ok(wb), Ok(kb)) if wb == kb => {
                                    match serde_json::from_slice::<SimWalletFile>(&kb) {
                                        Ok(w) if w.password_hash == md5_hex(pw) => {
                                            open_wallet = Some(w);
                                            send_ok(json!({}))
                                        }
                                        Ok(_) => send_err(-1, "Failed to open wallet : invalid password"),
                                        Err(_) => send_err(-1, "Failed to open wallet : corrupt file"),
                                    }
                                }
                                _ => send_err(-1, "Failed to open wallet : unreadable wallet"),
                            }
                        }
                        "is_multisig" => {
                            if let Some(ref w) = open_wallet {
                                if mode == "status_mismatch_make" && w.round == 2 {
                                    send_ok(json!({
                                        "multisig": true,
                                        "ready": false,
                                        "threshold": w.threshold + 1,
                                        "total": w.total
                                    }))
                                } else if mode == "status_mismatch_exchange" && w.round >= 3 {
                                    send_ok(json!({
                                        "multisig": true,
                                        "ready": true,
                                        "threshold": w.threshold,
                                        "total": w.total + 1
                                    }))
                                } else {
                                    send_ok(json!({
                                        "multisig": w.multisig,
                                        "ready": w.ready,
                                        "threshold": w.threshold,
                                        "total": w.total
                                    }))
                                }
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "prepare_multisig" => {
                            if params.get("enable_multisig_experimental").and_then(|v| v.as_bool()) != Some(true) {
                                send_err(-1, "enable_multisig_experimental must be true")
                            } else if let Some(ref mut w) = open_wallet {
                                w.round = 1;
                                send_ok(json!({ "multisig_info": format!("MultisigV1:{}", w.r1_material) }))
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "make_multisig" => {
                            let threshold = params["threshold"].as_u64().unwrap() as u16;
                            let infos: Vec<String> = params["multisig_info"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|v| v.as_str().unwrap().to_string())
                                .collect();
                            let pw = params["password"].as_str().unwrap();
                            if let Some(ref mut w) = open_wallet {
                                if w.password_hash != md5_hex(pw) {
                                    send_err(-1, "invalid password")
                                } else {
                                    let total = (infos.len() + 1) as u16;
                                    w.multisig = true;
                                    w.threshold = threshold;
                                    w.total = total;
                                    w.round = 2;
                                    w.ready = false;
                                    let mut seeds = vec![format!("MultisigV1:{}", w.r1_material)];
                                    seeds.extend(infos);
                                    w.group_seed = seeds;
                                    w.address = format!("4Prov{}", w.participant_id);
                                    let encoded = serde_json::to_vec(w).unwrap();
                                    fs::write(wallet_dir.join("vault_wallet"), &encoded).unwrap();
                                    fs::write(wallet_dir.join("vault_wallet.keys"), &encoded).unwrap();
                                    send_ok(json!({
                                        "address": w.address,
                                        "multisig_info": format!("MultisigxV2R2:{}", w.participant_id)
                                    }))
                                }
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "exchange_multisig_keys" => {
                            let force = params.get("force_update_use_with_caution").and_then(|v| v.as_bool());
                            let pw = params["password"].as_str().unwrap();
                            if force != Some(false) {
                                send_err(-1, "force_update_use_with_caution must be false")
                            } else if let Some(ref mut w) = open_wallet {
                                if w.password_hash != md5_hex(pw) {
                                    send_err(-1, "invalid password")
                                } else {
                                    w.round = w.round.saturating_add(1);
                                    let target_round = (w.total - w.threshold) as u8 + 3;
                                    if mode != "exhaust_rounds" && w.round >= target_round {
                                        w.ready = true;
                                        w.address = derive_vault_addr(&w.group_seed, w.threshold, w.total);
                                    }
                                    let encoded = serde_json::to_vec(w).unwrap();
                                    fs::write(wallet_dir.join("vault_wallet"), &encoded).unwrap();
                                    fs::write(wallet_dir.join("vault_wallet.keys"), &encoded).unwrap();
                                    // Real Monero v0.18.5.5 still returns non-empty multisig_info on final exchange!
                                    send_ok(json!({
                                        "address": if w.ready { w.address.clone() } else { String::new() },
                                        "multisig_info": format!("MultisigxV2R{}:{}", w.round, w.participant_id)
                                    }))
                                }
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "get_address" => {
                            if let Some(ref w) = open_wallet {
                                let reported = if mode == "address_mismatch" && w.ready {
                                    "4MismatchedAddress".to_string()
                                } else {
                                    w.address.clone()
                                };
                                send_ok(json!({
                                    "address": reported,
                                    "addresses": [{
                                        "address": reported,
                                        "label": "Primary account",
                                        "address_index": 0,
                                        "used": false
                                    }]
                                }))
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "refresh" => {
                            let feed: SimChainFeed = fs::read(state_dir.join("chain_feed.json"))
                                .ok()
                                .and_then(|b| serde_json::from_slice(&b).ok())
                                .unwrap_or_default();
                            send_ok(json!({
                                "blocks_fetched": feed.blocks_fetched,
                                "received_money": feed.received_money
                            }))
                        }
                        "get_height" => {
                            let feed: SimChainFeed = fs::read(state_dir.join("chain_feed.json"))
                                .ok()
                                .and_then(|b| serde_json::from_slice(&b).ok())
                                .unwrap_or_default();
                            send_ok(json!({ "height": feed.height }))
                        }
                        "get_balance" => {
                            let feed: SimChainFeed = fs::read(state_dir.join("chain_feed.json"))
                                .ok()
                                .and_then(|b| serde_json::from_slice(&b).ok())
                                .unwrap_or_default();
                            let (bal, unl) = if let Some(ov) = feed.balance_override {
                                ov
                            } else {
                                let sum: u64 = feed.transfers.iter().map(|t| t.amount).sum();
                                let unl: u64 = feed
                                    .transfers
                                    .iter()
                                    .filter(|t| !t.spent && (!t.key_image.is_empty() || t.unlocked))
                                    .map(|t| t.amount)
                                    .sum();
                                (sum, unl)
                            };
                            send_ok(json!({
                                "balance": bal,
                                "unlocked_balance": unl,
                                "multisig_import_needed": false,
                                "per_subaddress": [],
                                "blocks_to_unlock": 0,
                                "time_to_unlock": 0
                            }))
                        }
                        "export_multisig_info" => {
                            send_ok(json!({ "info": hex::encode(format!("sync:{node_id}")) }))
                        }
                        "import_multisig_info" => {
                            if params.get("refresh_after_import").and_then(|v| v.as_bool()) != Some(true) {
                                send_err(-1, "refresh_after_import must be true")
                            } else {
                                let feed_path = state_dir.join("chain_feed.json");
                                let mut feed: SimChainFeed = fs::read(&feed_path)
                                    .ok()
                                    .and_then(|b| serde_json::from_slice(&b).ok())
                                    .unwrap_or_default();
                                for t in &mut feed.transfers {
                                    t.unlocked = true;
                                }
                                let n = feed.transfers.len() as u64;
                                fs::write(&feed_path, serde_json::to_vec(&feed).unwrap()).unwrap();
                                send_ok(json!({ "n_outputs": n }))
                            }
                        }
                        "incoming_transfers" => {
                            if params.get("transfer_type").and_then(|v| v.as_str()) != Some("all")
                                || params.get("account_index").and_then(|v| v.as_u64()) != Some(0)
                            {
                                send_err(-1, "unexpected incoming_transfers params")
                            } else {
                                let feed: SimChainFeed = fs::read(state_dir.join("chain_feed.json"))
                                    .ok()
                                    .and_then(|b| serde_json::from_slice(&b).ok())
                                    .unwrap_or_default();
                                let mut transfers = feed.transfers;
                                if feed.reverse_transfer_order {
                                    transfers.reverse();
                                }
                                send_ok(json!({ "transfers": transfers }))
                            }
                        }
                        "stop_wallet" => {
                            if let Some(ref w) = open_wallet {
                                let encoded = serde_json::to_vec(w).unwrap();
                                let _ = fs::write(wallet_dir.join("vault_wallet"), &encoded);
                                let _ = fs::write(wallet_dir.join("vault_wallet.keys"), &encoded);
                            }
                            should_exit = true;
                            send_ok(json!({}))
                        }
                        _ => send_err(-32601, "Method not found"),
                    };

                    write_http_response(
                        &mut s,
                        "200 OK",
                        &[("Content-Type", "application/json")],
                        &body,
                    )
                    .await;
                    if should_exit {
                        break;
                    }
                }
            }
        }
    });
}
