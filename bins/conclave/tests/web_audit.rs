#![cfg(feature = "web")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
#[allow(dead_code)]
#[path = "support/airgap.rs"]
mod airgap;
#[path = "support/web.rs"]
mod http;
use conclave_core::types::AuditEventKind;
use conclave_store::{
    schema::AUDIT_LOG,
    store::{TransitionBatch, VaultStore},
};
use serde_json::json;

#[tokio::test]
async fn complete_consistent_history_and_faulted_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("a");
    let cfg = airgap::config(&dir);
    let daemon = airgap::start(&cfg).await;
    let client = http::Client::connect(&dir).await;
    let created = client
        .call(
            "/api/vaults/init",
            Some(json!({"alias":"Alice","threshold_m":2,"total_n":2,"airgap_only":true})),
            200,
        )
        .await
        .1;
    let id = created["vault_id"].as_str().unwrap();
    let path = format!("/api/vaults/{id}/audit");
    airgap::stop(daemon).await;
    let root = cfg.unlock_root().unwrap();
    let vault_id = hex::decode(id).unwrap().try_into().unwrap();
    let vault = root.vault_dir(&vault_id);
    let store = VaultStore::open(&vault, vault_id, root.master_key()).unwrap();
    let old = store.read_audit_log().unwrap();
    assert!(!old.is_empty());
    let hashes = vec!["ab".repeat(32); 64];
    store
        .commit_transition(&TransitionBatch {
            audit_events: vec![
                (
                    u64::MAX,
                    AuditEventKind::TxSubmitted {
                        epoch: u64::MAX,
                        proposal_id: [255; 32],
                        tx_hashes: hashes.clone()
                    }
                );
                256
            ],
            ..Default::default()
        })
        .unwrap();
    let many: Vec<_> = (0..17000).map(|i| format!("{i:064x}")).collect();
    store
        .append_audit(
            1000,
            AuditEventKind::TxSubmitted {
                epoch: 2,
                proposal_id: [42; 32],
                tx_hashes: many.clone(),
            },
        )
        .unwrap();
    store
        .append_audit(1001, AuditEventKind::VaultCreated)
        .unwrap();
    let head = hex::encode(store.read_audit_log().unwrap().last().unwrap().entry_blake3);
    drop(store);
    let daemon = airgap::start(&cfg).await;
    client.call(&format!("{path}?after=bad"), None, 400).await;
    let mut next = path.clone();
    let mut count = 0;
    let mut size = 0;
    let mut fragments = String::new();
    loop {
        let page = client.call(&next, None, 200).await.1;
        assert_eq!(page["head"], head);
        assert_eq!(page["chain_valid"], true);
        size += page.to_string().len();
        assert!(page.to_string().len() < 1_048_576);
        if let Some(fragment) = page["fragment"].as_object() {
            assert_eq!(fragment["seq"], (count + 1).to_string());
            assert_eq!(fragment["offset"], fragments.len().to_string());
            fragments.push_str(fragment["text"].as_str().unwrap());
            if fragment["last"] == true {
                let row: serde_json::Value = serde_json::from_str(&fragments).unwrap();
                assert_eq!(row["tx_hashes"], json!(many));
                assert_eq!(row["seq"], (count + 1).to_string());
                count += 1;
            }
        }
        for entry in page["entries"].as_array().unwrap() {
            count += 1;
            assert_eq!(entry["seq"], count.to_string());
            if count == 258 + old.len() {
                assert_eq!(entry["kind"], "vault_created");
            } else if count > old.len() {
                assert_eq!(entry["proposal_id"], "ff".repeat(32));
                assert_eq!(entry["epoch"], u64::MAX.to_string());
                assert_eq!(entry["tx_hashes"], json!(hashes));
            } else {
                assert_eq!(
                    entry["entry_blake3"],
                    hex::encode(old[count - 1].entry_blake3)
                );
            }
        }
        let Some(cursor) = page["next"].as_str() else {
            break;
        };
        if next == path {
            client
                .call(
                    &format!("{path}?after={}", cursor.replace(&head, &"0".repeat(64))),
                    None,
                    409,
                )
                .await;
        }
        next = format!("{path}?after={cursor}");
    }
    assert!(size > 1_048_576);
    assert_eq!(count, 258 + old.len());
    airgap::stop(daemon).await;
    let db = redb::Database::open(vault.join("state.redb")).unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(AUDIT_LOG)
        .unwrap()
        .insert(2, &b"corrupt"[..])
        .unwrap();
    tx.commit().unwrap();
    drop(db);
    let opens = airgap::WALLET_OPENS.load(std::sync::atomic::Ordering::SeqCst);
    assert!(opens > 0);
    let daemon = airgap::start(&cfg).await;
    assert_eq!(
        opens,
        airgap::WALLET_OPENS.load(std::sync::atomic::Ordering::SeqCst)
    );
    let diagnostic = client.call(&path, None, 200).await.1;
    assert_eq!(diagnostic["chain_valid"], false);
    assert_eq!(diagnostic["diagnostic"], "invalid_audit_chain");
    assert_eq!(
        client.call("/api/vaults", None, 200).await.1["vaults"][0]["vault_id"],
        id
    );
    client
        .call(&format!("/api/vaults/{id}/status"), None, 409)
        .await;
    airgap::stop(daemon).await;
}

#[test]
fn frozen_v1_record_verifies_after_reopen() {
    use conclave_store::at_rest::VaultCipher;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = airgap::config(&tmp.path().join("root"));
    let root = cfg.unlock_root().unwrap();
    let id = [42; 32];
    let dir = root.vault_dir(&id);
    drop(VaultStore::open(&dir, id, root.master_key()).unwrap());
    // Frozen v1 canonical CBOR, seq 1, timestamp 1000, VaultCreated, zero predecessor.
    let bytes=hex::decode("a56373657101646b696e646c5661756c74437265617465646c656e7472795f626c616b6533982018ca1879188318c9187e18d018ed18841837183618d8186918f1184c186d18f718381874187c1884181c1874187c18ef18e5182110182618c31882182b18f96c74696d657374616d705f6d731903e871707265765f656e7472795f626c616b653398200000000000000000000000000000000000000000000000000000000000000000").unwrap();
    let encrypted = VaultCipher::for_vault(root.master_key(), &id)
        .encrypt("audit_log", &1u64.to_be_bytes(), &bytes)
        .unwrap();
    let db = redb::Database::open(dir.join("state.redb")).unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(AUDIT_LOG)
        .unwrap()
        .insert(1, encrypted.as_slice())
        .unwrap();
    tx.commit().unwrap();
    drop(db);
    let store = VaultStore::open(&dir, id, root.master_key()).unwrap();
    let head = store
        .visit_audit_chain(|entry| assert_eq!(entry.kind, AuditEventKind::VaultCreated))
        .unwrap();
    assert_eq!(
        hex::encode(head),
        "ca7983c97ed0ed843736d869f14c6df738747c841c747cefe5211026c3822bf9"
    );
}
