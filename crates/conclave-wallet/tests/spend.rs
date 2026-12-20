#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use conclave_core::types::{
    CanonicalSpendIntent, MemberIndex, Network, VerifiedTransferSummary,
    compute_verified_intent_hash,
};
use conclave_wallet::backend::{KexStepOutput, SigningTopology, WalletBackend, WalletError};
use conclave_wallet::setup::verify_unanimous_addresses;
use conclave_wallet::spend::parse_description;
use conclave_wallet::supervisor::{RpcWallet, WalletConfig};
use conclave_wallet::verifier::{TransferVerifier, VerificationFailure, VerifierConfig};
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SimSpendBehavior {
    describe_override: Option<Value>,
    transfer_override: Option<Value>,
    sweep_override: Option<Value>,
    sign_omit_tx_hash_list: bool,
    submit_empty_hash_list: bool,
}

fn write_fake_wrapper(dir: &Path, state_dir: &Path, node_id: &str) -> PathBuf {
    fs::create_dir_all(state_dir).unwrap();
    let test_exe = std::env::current_exe().unwrap();
    let script = dir.join(format!("fake-spend-wallet-{node_id}.sh"));
    let content = format!(
        "#!/bin/sh\n\
         ARGS_FILE=\"{state}/args-$$.txt\"\n\
         : > \"$ARGS_FILE\"\n\
         for a in \"$@\"; do\n\
           printf '%s\\n' \"$a\" >> \"$ARGS_FILE\"\n\
         done\n\
         export CONCLAVE_SPEND_ARGS_FILE=\"$ARGS_FILE\"\n\
         export CONCLAVE_SPEND_STATE_DIR=\"{state}\"\n\
         export CONCLAVE_SPEND_NODE_ID=\"{node_id}\"\n\
         exec \"{exe}\" --exact fake_spend_rpc_entrypoint --ignored >/dev/null 2>&1\n",
        state = state_dir.display(),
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

fn read_rpc_log(state_dir: &Path) -> Vec<(String, Value)> {
    let path = state_dir.join("rpc_log.jsonl");
    let raw = fs::read_to_string(path).unwrap_or_default();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            (
                v["method"].as_str().unwrap().to_string(),
                v["params"].clone(),
            )
        })
        .collect()
}

fn write_behavior(state_dir: &Path, behavior: &SimSpendBehavior) {
    fs::write(
        state_dir.join("spend_behavior.json"),
        serde_json::to_vec(behavior).unwrap(),
    )
    .unwrap();
}

fn valid_desc_entry(
    recipients: &[(&str, u64)],
    change_address: &str,
    change_amount: u64,
    fee: u64,
    unlock_time: u64,
) -> Value {
    let recipient_sum: u128 = recipients.iter().map(|(_, amt)| u128::from(*amt)).sum();
    let amount_out = u64::try_from(recipient_sum + u128::from(change_amount)).unwrap();
    let amount_in = amount_out + fee;
    let rec_json: Vec<Value> = recipients
        .iter()
        .map(|(addr, amt)| json!({ "address": addr, "amount": amt }))
        .collect();
    json!({
        "amount_in": amount_in,
        "amount_out": amount_out,
        "ring_size": 16,
        "unlock_time": unlock_time,
        "sources": [{ "amount": amount_in, "global_index": 7, "rct": true, "pubkey": "aa".repeat(32) }],
        "recipients": rec_json,
        "payment_id": "",
        "change_amount": change_amount,
        "change_address": change_address,
        "fee": fee,
        "weight": 1500,
        "dummy_outputs": 0,
        "extra": ""
    })
}

fn build_pinned_intent(
    recipients: Vec<(String, u64)>,
    change_address: &str,
    change_amount: u64,
    fee: u64,
) -> CanonicalSpendIntent {
    let mut eligible_signers = BTreeSet::new();
    eligible_signers.insert(MemberIndex(0));
    eligible_signers.insert(MemberIndex(1));
    CanonicalSpendIntent {
        recipients,
        fee,
        change_address: change_address.to_string(),
        change_amount,
        unlock_time: 0,
        eligible_signers,
        encrypted_memo: Vec::new(),
    }
    .canonicalized()
}

async fn setup_via_backend<W: WalletBackend>(
    wallets: &[&W],
    vault_id: &[u8; 32],
    threshold: u16,
) -> String {
    for w in wallets {
        w.create_or_open_vault_wallet(vault_id).await.unwrap();
        let st = w.multisig_status().await.unwrap();
        assert!(!st.is_multisig && !st.ready);
    }

    let mut r1 = Vec::with_capacity(wallets.len());
    for w in wallets {
        r1.push(w.prepare_multisig().await.unwrap());
    }

    let mut r2 = Vec::with_capacity(wallets.len());
    for (i, w) in wallets.iter().enumerate() {
        let peers: Vec<String> = r1
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| s.clone())
            .collect();
        let out: KexStepOutput = w.make_multisig(threshold, &peers).await.unwrap();
        r2.push(out.next_multisig_info.unwrap());
    }

    let exchange_rounds = (wallets.len() - usize::from(threshold)) + 1;
    let mut blobs = r2;
    let mut addrs = Vec::new();
    for round_idx in 0..exchange_rounds {
        let is_final = round_idx + 1 == exchange_rounds;
        let mut next = Vec::with_capacity(wallets.len());
        for (i, w) in wallets.iter().enumerate() {
            let peers: Vec<String> = blobs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, s)| s.clone())
                .collect();
            let out = w.exchange_multisig_keys(&peers).await.unwrap();
            if is_final {
                assert!(out.status.ready && out.status.kex_is_done);
                assert_eq!(out.next_multisig_info, None);
                addrs.push(out.address.unwrap());
            } else {
                next.push(out.next_multisig_info.unwrap());
            }
        }
        blobs = next;
    }

    let refs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    verify_unanimous_addresses(&refs).unwrap().to_string()
}

#[tokio::test]
async fn spend_describe() {
    let vault_id = [0x12u8; 32];
    let epoch = 4u64;
    let vault_addr =
        "4VaultPrimaryAddress1111111111111111111111111111111111111111111111111111111111111111";
    let dest_a =
        "4DestAlpha111111111111111111111111111111111111111111111111111111111111111111111111111";
    let dest_b =
        "4DestBeta22222222222222222222222222222222222222222222222222222222222222222222222222222";
    let foreign_change =
        "4ForeignAttackerChangeAddress9999999999999999999999999999999999999999999999999999999";

    // 1. Direct parse_description validation: preserves integer values > 2^53 and duplicated destinations.
    let large_amt_a = 10_000_000_000_000_001u64; // > 2^53, would lose precision in f64
    let large_amt_b = 20_000_000_000_000_003u64;
    let change_amt = 500_000_000_007u64;
    let fee = 25_000_003u64;
    let valid_entry = valid_desc_entry(
        &[(dest_a, large_amt_a), (dest_a, large_amt_b)],
        vault_addr,
        change_amt,
        fee,
        0,
    );
    let parsed = parse_description(json!({ "desc": [valid_entry.clone()] })).unwrap();
    assert_eq!(
        parsed.recipients,
        vec![
            (dest_a.to_string(), large_amt_a),
            (dest_a.to_string(), large_amt_b),
        ],
        "parse_description must preserve exact u64 values and duplicated destinations"
    );
    assert_eq!(parsed.change_address, vault_addr);
    assert_eq!(parsed.change_amount, change_amt);
    assert_eq!(parsed.fee, fee);
    assert_eq!(parsed.unlock_time, 0);
    assert_eq!(
        parsed.amount_in,
        large_amt_a + large_amt_b + change_amt + fee
    );
    assert_eq!(parsed.dummy_outputs, 0);
    assert_eq!(parsed.payment_id, "");

    // Zero change with empty change_address is allowed; omitted optional payment_id/dummy_outputs default cleanly.
    let zero_change = json!({
        "desc": [{
            "amount_in": 1_000_000_020u64,
            "amount_out": 1_000_000_000u64,
            "unlock_time": 0,
            "recipients": [{ "address": dest_a, "amount": 1_000_000_000u64 }],
            "change_amount": 0,
            "change_address": "",
            "fee": 20u64
        }]
    });
    let parsed_zero = parse_description(zero_change).unwrap();
    assert_eq!(parsed_zero.change_amount, 0);
    assert_eq!(parsed_zero.change_address, "");
    assert_eq!(parsed_zero.dummy_outputs, 0);
    assert_eq!(parsed_zero.payment_id, "");

    // 2. Reject empty or multi-item `desc` BEFORE selecting an element.
    assert!(matches!(
        parse_description(json!({ "desc": [] })),
        Err(WalletError::Verification(
            VerificationFailure::BatchCountNotOne(0)
        ))
    ));
    assert!(matches!(
        parse_description(json!({ "desc": [valid_entry.clone(), valid_entry.clone()] })),
        Err(WalletError::Verification(
            VerificationFailure::BatchCountNotOne(2)
        ))
    ));
    // Even if item 0 is valid and item 1 is garbage, length != 1 must reject immediately.
    assert!(matches!(
        parse_description(json!({ "desc": [valid_entry.clone(), { "bad": true }] })),
        Err(WalletError::Verification(
            VerificationFailure::BatchCountNotOne(2)
        ))
    ));

    // Reject missing or non-array `desc`.
    assert!(matches!(
        parse_description(json!({})),
        Err(WalletError::InvalidResponse(_))
    ));
    assert!(matches!(
        parse_description(json!({ "desc": {} })),
        Err(WalletError::InvalidResponse(_))
    ));

    // 3. Reject missing critical fields.
    for critical in [
        "amount_in",
        "amount_out",
        "fee",
        "unlock_time",
        "recipients",
        "change_amount",
        "change_address",
    ] {
        let mut obj = valid_entry.clone();
        obj.as_object_mut().unwrap().remove(critical);
        assert!(
            matches!(
                parse_description(json!({ "desc": [obj] })),
                Err(WalletError::InvalidResponse(_))
            ),
            "missing critical field `{critical}` must be rejected"
        );
    }

    // Reject positive change with empty change_address, or empty recipient address, or float/negative/string values.
    {
        let mut bad = valid_entry.clone();
        bad["change_address"] = json!("");
        assert!(parse_description(json!({ "desc": [bad] })).is_err());

        let mut bad_rec = valid_entry.clone();
        bad_rec["recipients"] = json!([{ "address": "", "amount": 100 }]);
        assert!(parse_description(json!({ "desc": [bad_rec] })).is_err());

        let mut float_amt = valid_entry.clone();
        float_amt["fee"] = json!(1.5);
        assert!(parse_description(json!({ "desc": [float_amt] })).is_err());

        let mut neg_amt = valid_entry.clone();
        neg_amt["unlock_time"] = json!(-1);
        assert!(parse_description(json!({ "desc": [neg_amt] })).is_err());

        let mut str_amt = valid_entry.clone();
        str_amt["amount_in"] = json!("100");
        assert!(parse_description(json!({ "desc": [str_amt] })).is_err());

        let mut u32_overflow = valid_entry.clone();
        u32_overflow["dummy_outputs"] = json!(u64::from(u32::MAX) + 1);
        assert!(parse_description(json!({ "desc": [u32_overflow] })).is_err());
    }

    // 4. Reject overflow and conservation mismatches.
    // 4a. amount_out + fee overflows u64 and wraps to equal amount_in.
    let overflow_fee_wrap = json!({
        "desc": [{
            "amount_in": 9u64,
            "amount_out": u64::MAX - 5,
            "unlock_time": 0,
            "recipients": [{ "address": dest_a, "amount": u64::MAX - 5 }],
            "change_amount": 0,
            "change_address": "",
            "fee": 15u64
        }]
    });
    assert!(parse_description(overflow_fee_wrap).is_err());

    // 4b. recipient sum overflows u64 and wraps.
    let overflow_rec_wrap = json!({
        "desc": [{
            "amount_in": 109u64,
            "amount_out": 99u64,
            "unlock_time": 0,
            "recipients": [
                { "address": dest_a, "amount": u64::MAX },
                { "address": dest_b, "amount": 100u64 }
            ],
            "change_amount": 0,
            "change_address": "",
            "fee": 10u64
        }]
    });
    assert!(parse_description(overflow_rec_wrap).is_err());

    // 4c. recipient_sum + change_amount overflows u64.
    let overflow_change_wrap = json!({
        "desc": [{
            "amount_in": 19u64,
            "amount_out": 14u64,
            "unlock_time": 0,
            "recipients": [{ "address": dest_a, "amount": u64::MAX - 10 }],
            "change_amount": 25u64,
            "change_address": vault_addr,
            "fee": 5u64
        }]
    });
    assert!(parse_description(overflow_change_wrap).is_err());

    // 4d. amount_in != amount_out + fee.
    let mut bad_conservation = valid_entry.clone();
    bad_conservation["amount_in"] = json!(valid_entry["amount_in"].as_u64().unwrap() + 1);
    assert!(matches!(
        parse_description(json!({ "desc": [bad_conservation] })),
        Err(WalletError::Verification(
            VerificationFailure::ConservationViolation { .. }
        ))
    ));

    // 4e. recipients + change_amount != amount_out even if amount_in == amount_out + fee.
    let mut bad_out_sum = valid_entry.clone();
    bad_out_sum["recipients"][0]["amount"] = json!(large_amt_a - 1);
    assert!(matches!(
        parse_description(json!({ "desc": [bad_out_sum] })),
        Err(WalletError::Verification(
            VerificationFailure::ConservationViolation { .. }
        ))
    ));

    // 5. Exercise RpcWallet::describe_multisig_tx + TransferVerifier::verify with distinct requested vs described values!
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let wallet_dir = tmp.path().join("wallet");
    let bin = write_fake_wrapper(tmp.path(), &state_dir, "desc");
    let mut wallet = RpcWallet::start(base_config(bin, wallet_dir), Zeroizing::new("pw".into()))
        .await
        .unwrap();
    wallet.create_or_open_vault_wallet(&vault_id).await.unwrap();

    // Pinned requested intent: duplicated dest_a outputs, vault_addr change, unlock 0, normal fee.
    let req_amt1 = 1_000_000_000_000u64;
    let req_amt2 = 2_000_000_000_000u64;
    let req_change = 400_000_000u64;
    let req_fee = 20_000_000u64;
    let req_intent = build_pinned_intent(
        vec![(dest_a.into(), req_amt1), (dest_a.into(), req_amt2)],
        vault_addr,
        req_change,
        req_fee,
    );
    let req_summary = VerifiedTransferSummary {
        recipients: req_intent.recipients.clone(),
        change_address: vault_addr.into(),
        change_amount: req_change,
        fee: req_fee,
        unlock_time: 0,
        amount_in: req_amt1 + req_amt2 + req_change + req_fee,
        dummy_outputs: 0,
        payment_id: String::new(),
    };
    let req_hash = compute_verified_intent_hash(&vault_id, epoch, &req_summary).unwrap();

    // 5a. Honest RPC description passes describe_multisig_tx + TransferVerifier::verify.
    write_behavior(
        &state_dir,
        &SimSpendBehavior {
            describe_override: Some(json!({
                "desc": [valid_desc_entry(
                    &[(dest_a, req_amt2), (dest_a, req_amt1)],
                    vault_addr,
                    req_change,
                    req_fee,
                    0,
                )]
            })),
            ..Default::default()
        },
    );
    let got_ok = wallet.describe_multisig_tx("deadbeef").await.unwrap();
    let verified_hash = TransferVerifier::verify(
        &vault_id,
        epoch,
        vault_addr,
        &req_intent,
        &req_hash,
        &[got_ok],
        &VerifierConfig::default(),
    )
    .unwrap();
    assert_eq!(verified_hash, req_hash);

    // 5b. Altered recipient (coalesced duplicate OR different address) must be rejected against pinned requested intent!
    for bad_recipients in [
        vec![(dest_a, req_amt1 + req_amt2)],
        vec![(dest_a, req_amt1), (dest_b, req_amt2)],
        vec![(dest_a, req_amt1), (dest_a, req_amt2 + 1)],
    ] {
        write_behavior(
            &state_dir,
            &SimSpendBehavior {
                describe_override: Some(json!({
                    "desc": [valid_desc_entry(
                        &bad_recipients,
                        vault_addr,
                        req_change,
                        req_fee,
                        0,
                    )]
                })),
                ..Default::default()
            },
        );
        let summary = wallet.describe_multisig_tx("deadbeef").await.unwrap();
        let err = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_addr,
            &req_intent,
            &req_hash,
            &[summary],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err, VerificationFailure::RecipientMismatch);
    }

    // 5c. Foreign change address (requested vault_addr vs described foreign_change).
    write_behavior(
        &state_dir,
        &SimSpendBehavior {
            describe_override: Some(json!({
                "desc": [valid_desc_entry(
                    &[(dest_a, req_amt1), (dest_a, req_amt2)],
                    foreign_change,
                    req_change,
                    req_fee,
                    0,
                )]
            })),
            ..Default::default()
        },
    );
    let summary_foreign = wallet.describe_multisig_tx("deadbeef").await.unwrap();
    let err_foreign = TransferVerifier::verify(
        &vault_id,
        epoch,
        vault_addr,
        &req_intent,
        &req_hash,
        &[summary_foreign],
        &VerifierConfig::default(),
    )
    .unwrap_err();
    assert_eq!(
        err_foreign,
        VerificationFailure::InvalidChangeAddress {
            expected: vault_addr.into(),
            actual: foreign_change.into(),
        }
    );

    // 5d. Nonzero unlock_time (requested 0 vs described 500_000).
    write_behavior(
        &state_dir,
        &SimSpendBehavior {
            describe_override: Some(json!({
                "desc": [valid_desc_entry(
                    &[(dest_a, req_amt1), (dest_a, req_amt2)],
                    vault_addr,
                    req_change,
                    req_fee,
                    500_000,
                )]
            })),
            ..Default::default()
        },
    );
    let summary_unlock = wallet.describe_multisig_tx("deadbeef").await.unwrap();
    let err_unlock = TransferVerifier::verify(
        &vault_id,
        epoch,
        vault_addr,
        &req_intent,
        &req_hash,
        &[summary_unlock],
        &VerifierConfig::default(),
    )
    .unwrap_err();
    assert_eq!(err_unlock, VerificationFailure::NonZeroUnlockTime(500_000));

    // 5e. Fee above cap: both distinct requested fee vs over-cap described fee, AND matching intent over cap!
    let cap = VerifierConfig::default().max_sane_fee_piconero;
    let over_cap_fee = cap + 1;
    write_behavior(
        &state_dir,
        &SimSpendBehavior {
            describe_override: Some(json!({
                "desc": [valid_desc_entry(
                    &[(dest_a, req_amt1), (dest_a, req_amt2)],
                    vault_addr,
                    req_change,
                    over_cap_fee,
                    0,
                )]
            })),
            ..Default::default()
        },
    );
    let summary_high_fee = wallet.describe_multisig_tx("deadbeef").await.unwrap();
    let err_fee_mismatch = TransferVerifier::verify(
        &vault_id,
        epoch,
        vault_addr,
        &req_intent,
        &req_hash,
        std::slice::from_ref(&summary_high_fee),
        &VerifierConfig::default(),
    )
    .unwrap_err();
    assert_eq!(
        err_fee_mismatch,
        VerificationFailure::FeeMismatch {
            expected: req_fee,
            actual: over_cap_fee,
        }
    );

    let high_fee_intent = build_pinned_intent(
        req_intent.recipients.clone(),
        vault_addr,
        req_change,
        over_cap_fee,
    );
    let high_fee_hash = compute_verified_intent_hash(&vault_id, epoch, &summary_high_fee).unwrap();
    let err_cap = TransferVerifier::verify(
        &vault_id,
        epoch,
        vault_addr,
        &high_fee_intent,
        &high_fee_hash,
        &[summary_high_fee],
        &VerifierConfig::default(),
    )
    .unwrap_err();
    assert_eq!(
        err_cap,
        VerificationFailure::FeeExceedsSanityCap {
            fee: over_cap_fee,
            cap,
        }
    );

    // 5f. RPC returning empty or multi-item desc fails directly in describe_multisig_tx.
    for count in [0usize, 2usize] {
        let items = vec![
            valid_desc_entry(
                &[(dest_a, req_amt1), (dest_a, req_amt2)],
                vault_addr,
                req_change,
                req_fee,
                0,
            );
            count
        ];
        write_behavior(
            &state_dir,
            &SimSpendBehavior {
                describe_override: Some(json!({ "desc": items })),
                ..Default::default()
            },
        );
        let err = wallet.describe_multisig_tx("deadbeef").await.unwrap_err();
        assert!(matches!(
            err,
            WalletError::Verification(VerificationFailure::BatchCountNotOne(n)) if n == count
        ));
    }

    wallet.shutdown().await.unwrap();
}

#[tokio::test]
async fn spend_sequence() {
    let vault_id = [0x34u8; 32];
    let epoch = 1u64;
    let dest_a =
        "4DestAlpha111111111111111111111111111111111111111111111111111111111111111111111111111";

    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut wallets = Vec::new();
    for (idx, tmp) in dirs.iter().enumerate() {
        let state_dir = tmp.path().join("state");
        let wallet_dir = tmp.path().join("wallet");
        let bin = write_fake_wrapper(tmp.path(), &state_dir, &format!("n{idx}"));
        let w = RpcWallet::start(
            base_config(bin, wallet_dir),
            Zeroizing::new(format!("pw-{idx}")),
        )
        .await
        .unwrap();
        assert_eq!(w.signing_topology(), SigningTopology::SequentialBaton);
        wallets.push(w);
    }

    let refs: Vec<&RpcWallet> = wallets.iter().collect();
    let vault_addr = setup_via_backend(&refs, &vault_id, 2).await;

    // Sync outputs via WalletBackend methods.
    let exp0 = wallets[0].export_sync_info().await.unwrap();
    let exp1 = wallets[1].export_sync_info().await.unwrap();
    let exp2 = wallets[2].export_sync_info().await.unwrap();
    assert_eq!(
        wallets[0]
            .import_sync_info(&[exp1.clone(), exp2.clone()])
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        wallets[1]
            .import_sync_info(&[exp0.clone(), exp2])
            .await
            .unwrap(),
        2
    );
    assert_eq!(wallets[0].refresh().await.unwrap(), 65);
    assert!(wallets[0].balance().await.unwrap().1 > 0);

    // 1. Input validation before RPC: empty destinations, empty address, out-of-bounds subtract_fee_from.
    assert!(matches!(
        wallets[0].construct_multisig_tx(&[], &[]).await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        wallets[0]
            .construct_multisig_tx(&[("  ".into(), 100)], &[])
            .await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        wallets[0]
            .construct_multisig_tx(&[(dest_a.into(), 100)], &[1])
            .await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        wallets[0].sweep(" ").await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        wallets[0].describe_multisig_tx("").await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        wallets[0].sign_multisig_tx(" ").await,
        Err(WalletError::InvalidState(_))
    ));
    assert!(matches!(
        wallets[0].submit_multisig_tx("\t").await,
        Err(WalletError::InvalidState(_))
    ));

    // 2. Proposer (w0) constructs tx with duplicated destinations & subtract_fee_from=[0].
    let destinations = vec![
        (dest_a.to_string(), 1_000_000_000_001u64),
        (dest_a.to_string(), 2_000_000_000_002u64),
    ];
    let step1_txset = wallets[0]
        .construct_multisig_tx(&destinations, &[0])
        .await
        .unwrap();
    assert_eq!(step1_txset, "txset_step1_n0");

    // Verify exact JSON parameters for `transfer` and NO relay RPCs.
    let state0 = dirs[0].path().join("state");
    let log0 = read_rpc_log(&state0);
    assert!(
        !log0
            .iter()
            .any(|(m, _)| m == "sign_multisig" || m == "submit_multisig" || m == "relay_tx"),
        "construction must already be step 1 and must never auto-relay or sign twice"
    );
    let (_, transfer_params) = log0
        .iter()
        .rev()
        .find(|(m, _)| m == "transfer")
        .expect("transfer call must be logged");
    assert_eq!(
        *transfer_params,
        json!({
            "destinations": [
                { "address": dest_a, "amount": 1_000_000_000_001u64 },
                { "address": dest_a, "amount": 2_000_000_000_002u64 }
            ],
            "account_index": 0,
            "subtract_fee_from_outputs": [0],
            "unlock_time": 0,
            "get_tx_key": false,
            "do_not_relay": true,
            "get_tx_hex": false,
            "get_tx_metadata": false
        })
    );

    // Proposer pins intent from its local describe_transfer before sharing baton.
    let proposer_summary = wallets[0].describe_multisig_tx(&step1_txset).await.unwrap();
    let expected_intent = build_pinned_intent(
        proposer_summary.recipients.clone(),
        &vault_addr,
        proposer_summary.change_amount,
        proposer_summary.fee,
    );
    let expected_intent_hash =
        compute_verified_intent_hash(&vault_id, epoch, &proposer_summary).unwrap();

    // 3. Co-signer (w1) describes, verifies against pinned intent, signs, and submits!
    let cosigner_summary = wallets[1].describe_multisig_tx(&step1_txset).await.unwrap();
    let verified = TransferVerifier::verify(
        &vault_id,
        epoch,
        &vault_addr,
        &expected_intent,
        &expected_intent_hash,
        &[cosigner_summary],
        &VerifierConfig::default(),
    )
    .unwrap();
    assert_eq!(verified, expected_intent_hash);

    let (signed_hex, sign_hashes) = wallets[1].sign_multisig_tx(&step1_txset).await.unwrap();
    assert_ne!(signed_hex, step1_txset);
    assert_eq!(signed_hex, "txset_step2_n1");
    let expected_txid = md5_hex(&format!("txid:{signed_hex}"));
    assert_eq!(sign_hashes, vec![expected_txid.clone()]);

    let submitted_hashes = wallets[1].submit_multisig_tx(&signed_hex).await.unwrap();
    assert_eq!(submitted_hashes, vec![expected_txid.clone()]);

    let state1 = dirs[1].path().join("state");
    let log1 = read_rpc_log(&state1);
    let spend_methods: Vec<(&str, &Value)> = log1
        .iter()
        .filter(|(m, _)| m == "describe_transfer" || m == "sign_multisig" || m == "submit_multisig")
        .map(|(m, p)| (m.as_str(), p))
        .collect();
    assert_eq!(spend_methods.len(), 3);
    assert_eq!(spend_methods[0].0, "describe_transfer");
    assert_eq!(
        *spend_methods[0].1,
        json!({ "multisig_txset": step1_txset })
    );
    assert_eq!(spend_methods[1].0, "sign_multisig");
    assert_eq!(*spend_methods[1].1, json!({ "tx_data_hex": step1_txset }));
    assert_eq!(spend_methods[2].0, "submit_multisig");
    assert_eq!(*spend_methods[2].1, json!({ "tx_data_hex": signed_hex }));

    // 4. Intermediate signer (3-of-5 style) where Monero omits empty `tx_hash_list` succeeds with vec![].
    let state2 = dirs[2].path().join("state");
    write_behavior(
        &state2,
        &SimSpendBehavior {
            sign_omit_tx_hash_list: true,
            ..Default::default()
        },
    );
    let (partial_hex, partial_hashes) = wallets[2].sign_multisig_tx(&step1_txset).await.unwrap();
    assert_eq!(partial_hex, "txset_step2_n2");
    assert!(partial_hashes.is_empty());

    // 5. Reject unexpected auto-relay fields from transfer/sweep_all and empty hash list from submit_multisig.
    write_behavior(
        &state2,
        &SimSpendBehavior {
            transfer_override: Some(json!({
                "multisig_txset": "txset_ok",
                "tx_hash": "unexpected_relayed_hash"
            })),
            ..Default::default()
        },
    );
    assert!(matches!(
        wallets[2]
            .construct_multisig_tx(&[(dest_a.into(), 100)], &[])
            .await,
        Err(WalletError::InvalidResponse(_))
    ));

    write_behavior(
        &state2,
        &SimSpendBehavior {
            submit_empty_hash_list: true,
            ..Default::default()
        },
    );
    assert!(matches!(
        wallets[2].submit_multisig_tx(&signed_hex).await,
        Err(WalletError::InvalidResponse(_))
    ));

    // 6. RpcWallet::sweep maps `sweep_all` with `do_not_relay=true` and rejects split batches.
    write_behavior(&state0, &SimSpendBehavior::default());
    let sweep_txset = wallets[0].sweep(dest_a).await.unwrap();
    assert_eq!(sweep_txset, "sweep_txset_n0");
    let log0_after = read_rpc_log(&state0);
    let (_, sweep_params) = log0_after
        .iter()
        .rev()
        .find(|(m, _)| m == "sweep_all")
        .expect("sweep_all call must be logged");
    assert_eq!(
        *sweep_params,
        json!({
            "address": dest_a,
            "account_index": 0,
            "outputs": 1,
            "unlock_time": 0,
            "get_tx_keys": false,
            "do_not_relay": true,
            "get_tx_hex": false,
            "get_tx_metadata": false
        })
    );

    write_behavior(
        &state2,
        &SimSpendBehavior {
            sweep_override: Some(json!({
                "multisig_txset": "sweep_split",
                "amount_list": [100, 200],
                "fee_list": [10, 10]
            })),
            ..Default::default()
        },
    );
    assert!(matches!(
        wallets[2].sweep(dest_a).await,
        Err(WalletError::Verification(
            VerificationFailure::BatchCountNotOne(2)
        ))
    ));

    for mut w in wallets {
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
async fn wallet_spend_regtest() {
    let bin = find_monero_wallet_rpc_bin();
    let daemon_url_str =
        std::env::var("MONEROD_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:18081".to_string());
    let daemon_url = Url::parse(&daemon_url_str).unwrap();
    let vault_id = [0xCDu8; 32];
    let epoch = 1u64;

    // 1. Start 3 vault signers + 1 independent recipient wallet + 1 throwaway miner wallet.
    let vault_roots: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let vault_passwords: Vec<Zeroizing<String>> = (0..3).map(|_| random_hex_password()).collect();
    let mut signers = Vec::with_capacity(3);
    for i in 0..3 {
        let cfg = WalletConfig {
            binary_path: bin.clone(),
            wallet_dir: vault_roots[i].path().join("wallet"),
            network: Network::Mainnet,
            daemon_url: daemon_url.clone(),
            trusted_daemon: true,
            timeout: Duration::from_secs(30),
        };
        let w = RpcWallet::start(cfg, vault_passwords[i].clone())
            .await
            .unwrap();
        signers.push(w);
    }

    let recipient_root = TempDir::new().unwrap();
    let recipient_wallet = RpcWallet::start(
        WalletConfig {
            binary_path: bin.clone(),
            wallet_dir: recipient_root.path().join("wallet"),
            network: Network::Mainnet,
            daemon_url: daemon_url.clone(),
            trusted_daemon: true,
            timeout: Duration::from_secs(30),
        },
        random_hex_password(),
    )
    .await
    .unwrap();
    recipient_wallet
        .create_or_open_vault_wallet(&[0xEE; 32])
        .await
        .unwrap();
    let recipient_addr = recipient_wallet.primary_address().await.unwrap();

    let miner_root = TempDir::new().unwrap();
    let miner_wallet = RpcWallet::start(
        WalletConfig {
            binary_path: bin,
            wallet_dir: miner_root.path().join("wallet"),
            network: Network::Mainnet,
            daemon_url: daemon_url.clone(),
            trusted_daemon: true,
            timeout: Duration::from_secs(30),
        },
        random_hex_password(),
    )
    .await
    .unwrap();
    miner_wallet
        .create_or_open_vault_wallet(&[0xFF; 32])
        .await
        .unwrap();
    let miner_addr = miner_wallet.primary_address().await.unwrap();

    // 2. Fresh 2-of-3 DKG across the three vault wallets.
    let signer_refs: Vec<&RpcWallet> = signers.iter().collect();
    let vault_addr = setup_via_backend(&signer_refs, &vault_id, 2).await;

    // 3. Fund vault with 4 blocks and mine 80 more blocks to miner_addr so vault outputs
    // unlock (60-block coinbase maturity) and the chain has >16 unlocked decoy outputs for ring size 16.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let daemon_json_rpc = daemon_url.join("json_rpc").unwrap();
    let mine_vault_res = http
        .post(daemon_json_rpc.clone())
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": "generateblocks",
            "params": {
                "wallet_address": vault_addr,
                "amount_of_blocks": 4
            }
        }))
        .send()
        .await
        .unwrap();
    assert!(mine_vault_res.status().is_success());

    let mine_decoys_res = http
        .post(daemon_json_rpc.clone())
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "1",
            "method": "generateblocks",
            "params": {
                "wallet_address": miner_addr,
                "amount_of_blocks": 80
            }
        }))
        .send()
        .await
        .unwrap();
    assert!(mine_decoys_res.status().is_success());

    let mut sync_exports = Vec::with_capacity(3);
    for w in &signers {
        let h = w.refresh().await.unwrap();
        assert!(h >= 84);
        sync_exports.push(w.export_sync_info().await.unwrap());
    }
    for (i, w) in signers.iter().enumerate() {
        let peers: Vec<String> = sync_exports
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| s.clone())
            .collect();
        let n_out = w.import_sync_info(&peers).await.unwrap();
        assert!(n_out > 0);
    }
    let (initial_bal, initial_unlocked) = signers[0].balance().await.unwrap();
    let expected_send_amount: u64 = 1_000_000_000_000; // 1 XMR
    assert!(
        initial_unlocked > expected_send_amount,
        "insufficient unlocked regtest balance: {initial_unlocked}"
    );

    // 4. Proposer (signers[0]) constructs the multisig tx (step 1 of 2; never signs again).
    let step1_txset = signers[0]
        .construct_multisig_tx(&[(recipient_addr.clone(), expected_send_amount)], &[])
        .await
        .unwrap();
    let proposer_summary = signers[0].describe_multisig_tx(&step1_txset).await.unwrap();
    assert_eq!(
        proposer_summary.recipients,
        vec![(recipient_addr.clone(), expected_send_amount)]
    );
    assert_eq!(proposer_summary.unlock_time, 0);

    let expected_intent = build_pinned_intent(
        proposer_summary.recipients.clone(),
        &vault_addr,
        proposer_summary.change_amount,
        proposer_summary.fee,
    );
    let expected_intent_hash =
        compute_verified_intent_hash(&vault_id, epoch, &proposer_summary).unwrap();

    // 5. One independent co-signer (signers[1]) describes, verifies, signs, and submits.
    let _ = signers[1].refresh().await.unwrap();
    let cosigner_summary = signers[1].describe_multisig_tx(&step1_txset).await.unwrap();
    let verified_hash = TransferVerifier::verify(
        &vault_id,
        epoch,
        &vault_addr,
        &expected_intent,
        &expected_intent_hash,
        &[cosigner_summary],
        &VerifierConfig::default(),
    )
    .unwrap();
    assert_eq!(verified_hash, expected_intent_hash);

    let (signed_txset, sign_hashes) = signers[1].sign_multisig_tx(&step1_txset).await.unwrap();
    assert_ne!(signed_txset, step1_txset);
    assert_eq!(sign_hashes.len(), 1);

    let submitted_hashes = signers[1].submit_multisig_tx(&signed_txset).await.unwrap();
    assert_eq!(submitted_hashes, sign_hashes);
    let tx_hash = &submitted_hashes[0];

    // 6. Mine 12 confirmation blocks to throwaway miner_addr and verify chain confirmation + exact recipient amount.
    let confirm_res = http
        .post(daemon_json_rpc)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "1",
            "method": "generateblocks",
            "params": {
                "wallet_address": miner_addr,
                "amount_of_blocks": 12
            }
        }))
        .send()
        .await
        .unwrap();
    assert!(confirm_res.status().is_success());

    let get_txs_resp: Value = http
        .post(daemon_url.join("get_transactions").unwrap())
        .json(&json!({ "txs_hashes": [tx_hash], "decode_as_json": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tx_entry = &get_txs_resp["txs"][0];
    assert_eq!(tx_entry["tx_hash"].as_str(), Some(tx_hash.as_str()));
    assert_eq!(tx_entry["in_pool"].as_bool(), Some(false));
    let confirmed_height = tx_entry["block_height"].as_u64().unwrap();
    assert!(confirmed_height > 84);

    let rec_height = recipient_wallet.refresh().await.unwrap();
    assert!(rec_height >= confirmed_height + 10);
    let (rec_bal, rec_unlocked) = recipient_wallet.balance().await.unwrap();
    assert_eq!(rec_bal, expected_send_amount);
    assert_eq!(rec_unlocked, expected_send_amount);

    let _ = signers[0].refresh().await.unwrap();
    let (after_bal, _) = signers[0].balance().await.unwrap();
    assert_eq!(
        after_bal,
        initial_bal - expected_send_amount - proposer_summary.fee
    );

    println!(
        "wallet_spend_regtest OK: tx_hash={tx_hash} confirmed_height={confirmed_height} recipient_amount={rec_bal}"
    );

    for mut w in signers {
        w.shutdown().await.unwrap();
    }
    let mut recipient_wallet = recipient_wallet;
    recipient_wallet.shutdown().await.unwrap();
    let mut miner_wallet = miner_wallet;
    miner_wallet.shutdown().await.unwrap();
}

#[test]
#[ignore]
fn fake_spend_rpc_entrypoint() {
    let Ok(args_file) = std::env::var("CONCLAVE_SPEND_ARGS_FILE") else {
        return;
    };
    let state_dir = PathBuf::from(std::env::var("CONCLAVE_SPEND_STATE_DIR").unwrap());
    let node_id = std::env::var("CONCLAVE_SPEND_NODE_ID").unwrap();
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
                        let fresh_nonce = format!("spend-nonce-{nonce_seq}");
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

                    if method != "get_version" {
                        let mut line = serde_json::to_vec(&json!({
                            "method": method,
                            "params": params
                        }))
                        .unwrap();
                        line.push(b'\n');
                        let log_path = state_dir.join("rpc_log.jsonl");
                        let mut f = fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(log_path)
                            .unwrap();
                        std::io::Write::write_all(&mut f, &line).unwrap();
                    }

                    let behavior: SimSpendBehavior = fs::read(state_dir.join("spend_behavior.json"))
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or_default();

                    let send_ok = |result: Value| {
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": result,
                        }))
                        .unwrap()
                    };
                    let send_err = |code: i64, message: &str| {
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": code, "message": message },
                        }))
                        .unwrap()
                    };

                    let mut should_exit = false;
                    let body = match method {
                        "get_version" => send_ok(json!({ "version": 196618 })),
                        "create_wallet" => {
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
                            fs::write(wallet_dir.join(filename), &encoded).unwrap();
                            fs::write(wallet_dir.join(format!("{filename}.keys")), &encoded).unwrap();
                            open_wallet = Some(w);
                            send_ok(json!({}))
                        }
                        "open_wallet" => {
                            let filename = params["filename"].as_str().unwrap();
                            let pw = params["password"].as_str().unwrap();
                            match fs::read(wallet_dir.join(format!("{filename}.keys"))) {
                                Ok(kb) => match serde_json::from_slice::<SimWalletFile>(&kb) {
                                    Ok(w) if w.password_hash == md5_hex(pw) => {
                                        open_wallet = Some(w);
                                        send_ok(json!({}))
                                    }
                                    _ => send_err(-1, "Failed to open wallet"),
                                },
                                Err(_) => send_err(-1, "Failed to open wallet"),
                            }
                        }
                        "is_multisig" => {
                            if let Some(ref w) = open_wallet {
                                send_ok(json!({
                                    "multisig": w.multisig,
                                    "ready": w.ready,
                                    "threshold": w.threshold,
                                    "total": w.total
                                }))
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "prepare_multisig" => {
                            if let Some(ref mut w) = open_wallet {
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
                            if let Some(ref mut w) = open_wallet {
                                w.multisig = true;
                                w.threshold = threshold;
                                w.total = (infos.len() + 1) as u16;
                                w.round = 2;
                                w.ready = false;
                                let mut seeds = vec![format!("MultisigV1:{}", w.r1_material)];
                                seeds.extend(infos);
                                w.group_seed = seeds;
                                w.address = format!("4Prov{}", w.participant_id);
                                send_ok(json!({
                                    "address": w.address,
                                    "multisig_info": format!("MultisigxV2R2:{}", w.participant_id)
                                }))
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "exchange_multisig_keys" => {
                            if let Some(ref mut w) = open_wallet {
                                w.round = w.round.saturating_add(1);
                                let target_round = (w.total - w.threshold) as u8 + 3;
                                if w.round >= target_round {
                                    w.ready = true;
                                    w.address = derive_vault_addr(&w.group_seed, w.threshold, w.total);
                                }
                                send_ok(json!({
                                    "address": if w.ready { w.address.clone() } else { String::new() },
                                    "multisig_info": format!("MultisigxV2R{}:{}", w.round, w.participant_id)
                                }))
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "get_address" => {
                            if let Some(ref w) = open_wallet {
                                send_ok(json!({
                                    "address": w.address,
                                    "addresses": [{ "address": w.address, "address_index": 0 }]
                                }))
                            } else {
                                send_err(-13, "No wallet file")
                            }
                        }
                        "refresh" => send_ok(json!({ "blocks_fetched": 1, "received_money": true })),
                        "get_height" => send_ok(json!({ "height": 65 })),
                        "get_balance" => send_ok(json!({
                            "balance": 10_000_000_000_000u64,
                            "unlocked_balance": 10_000_000_000_000u64
                        })),
                        "export_multisig_info" => {
                            send_ok(json!({ "info": hex::encode(format!("sync:{node_id}")) }))
                        }
                        "import_multisig_info" => send_ok(json!({ "n_outputs": 2 })),
                        "transfer" => {
                            if let Some(ref ov) = behavior.transfer_override {
                                send_ok(ov.clone())
                            } else {
                                send_ok(json!({
                                    "tx_hash": "",
                                    "tx_key": "",
                                    "amount": 3_000_000_000_003u64,
                                    "fee": 20_000_000u64,
                                    "weight": 1500u64,
                                    "tx_blob": "",
                                    "tx_metadata": "",
                                    "multisig_txset": format!("txset_step1_{node_id}"),
                                    "unsigned_txset": ""
                                }))
                            }
                        }
                        "sweep_all" => {
                            if let Some(ref ov) = behavior.sweep_override {
                                send_ok(ov.clone())
                            } else {
                                send_ok(json!({
                                    "tx_hash_list": [],
                                    "amount_list": [9_999_980_000_000u64],
                                    "fee_list": [20_000_000u64],
                                    "multisig_txset": format!("sweep_txset_{node_id}")
                                }))
                            }
                        }
                        "describe_transfer" => {
                            if let Some(ref ov) = behavior.describe_override {
                                send_ok(ov.clone())
                            } else {
                                let vault_addr = open_wallet
                                    .as_ref()
                                    .map(|w| w.address.clone())
                                    .unwrap_or_default();
                                let entry = valid_desc_entry(
                                    &[
                                        ("4DestAlpha111111111111111111111111111111111111111111111111111111111111111111111111111", 1_000_000_000_001),
                                        ("4DestAlpha111111111111111111111111111111111111111111111111111111111111111111111111111", 2_000_000_000_002),
                                    ],
                                    &vault_addr,
                                    500_000_000,
                                    20_000_000,
                                    0,
                                );
                                send_ok(json!({ "desc": [entry] }))
                            }
                        }
                        "sign_multisig" => {
                            let updated = format!("txset_step2_{node_id}");
                            if behavior.sign_omit_tx_hash_list {
                                send_ok(json!({ "tx_data_hex": updated }))
                            } else {
                                let txid = md5_hex(&format!("txid:{updated}"));
                                send_ok(json!({
                                    "tx_data_hex": updated,
                                    "tx_hash_list": [txid]
                                }))
                            }
                        }
                        "submit_multisig" => {
                            if behavior.submit_empty_hash_list {
                                send_ok(json!({}))
                            } else {
                                let tx_hex = params["tx_data_hex"].as_str().unwrap_or("");
                                let txid = md5_hex(&format!("txid:{tx_hex}"));
                                send_ok(json!({ "tx_hash_list": [txid] }))
                            }
                        }
                        "stop_wallet" => {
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
