#![cfg(feature = "web")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
#[allow(dead_code)]
#[path = "support/airgap.rs"]
mod airgap;
use conclave::{Request, Response, ipc};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt};
#[path = "support/web.rs"]
mod http;
use http::Client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn vault_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("a");
    let other = tmp.path().join("b");
    let da = airgap::start(&airgap::config(&root)).await;
    let db = airgap::start(&airgap::config(&other)).await;
    let a = Client::connect(&root).await;
    let b = Client::connect(&other).await;
    let init = json!({"alias":"Alice","threshold_m":2,"total_n":2,"airgap_only":true});
    for alias in [" ", "a\nb", &"a".repeat(1024)] {
        let mut bad = init.clone();
        bad["alias"] = json!(alias);
        a.call("/api/vaults/init", Some(bad), 400).await;
    }
    let mut bad = init.clone();
    bad["relays"] = json!([]);
    a.call("/api/vaults/init", Some(bad), 400).await;
    a.call("/api/vaults/abcd/status", None, 400).await;
    a.call(
        "/api/vaults/init",
        Some(json!([null, 2, 2, null, "Alice", true])),
        400,
    )
    .await;
    let created = a.call("/api/vaults/init", Some(init), 200).await.1;
    let svg = created["invite_qr_svg"].as_str().unwrap();
    assert!(svg.contains("<svg") && !svg.contains("style="));
    let id = created["vault_id"].as_str().unwrap();
    let joined = b
        .call(
            "/api/vaults/join",
            Some(json!({"alias":"Bob","invite":created["invite"],"airgap":true})),
            200,
        )
        .await
        .1;
    assert_eq!(joined["vault_id"], id);
    assert_eq!(joined["transport_status"], "offline");
    assert_eq!(
        a.call("/api/vaults", None, 200).await.1["vaults"][0]["vault_id"],
        id
    );
    let path = format!("/api/vaults/{id}/status");
    let status = a.call(&path, None, 200).await.1;
    assert_eq!(status["sync_available"], false);
    a.call(&format!("/api/vaults/{id}/sync"), Some(json!({})), 400)
        .await;
    let vault_id = hex::decode(id).unwrap().try_into().unwrap();
    let Response::Status(mut report) = ipc::request(
        &root,
        Request::Status {
            vault_id,
            verify_roster: true,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert_eq!(status["airgap"]["peers"], json!(report.airgap.peers));
    airgap::stop(da).await;
    airgap::stop(db).await;
    let socket = ipc::socket_path(&root);
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600)).unwrap();
    report.balance_piconero = None;
    report.unlocked_balance_piconero = Some(0);
    report.wallet_height = u64::MAX;
    report.phase = ipc::VaultPhaseSummary::Faulted {
        reason: "AddressDivergence { private }".into(),
    };
    report.last_wallet_error = Some("private".into());
    let mut synced = report.clone();
    synced.transport_status = ipc::TransportStatusSummary::Online;
    synced.phase = ipc::VaultPhaseSummary::Active {
        epoch: u64::MAX,
        substate: ipc::EpochSubStateSummary::Ready,
    };
    synced.sas_words = Some("un deux trois quatre cinq six".into());
    synced.roster_hash = Some([1; 32]);
    report.halted_pending_recovery = true;
    report.recovery = Some(ipc::RecoverySummary {
        epoch: u64::MAX,
        operation: "key_exchange".into(),
    });
    let fake = tokio::spawn(async move {
        for (command, response) in [
            (
                Request::Status {
                    vault_id,
                    verify_roster: true,
                },
                Response::Status(report),
            ),
            (
                Request::Sync {
                    vault_id,
                    wait: false,
                },
                Response::Synced(synced),
            ),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = vec![0; stream.read_u32().await.unwrap() as usize];
            stream.read_exact(&mut data).await.unwrap();
            let envelope: ipc::IpcRequestEnvelope = serde_json::from_slice(&data).unwrap();
            assert_eq!(command, envelope.command);
            let bytes = serde_json::to_vec(&ipc::IpcResponseEnvelope {
                version: ipc::IPC_PROTOCOL_VERSION,
                response,
            })
            .unwrap();
            stream
                .write_u32(bytes.len().try_into().unwrap())
                .await
                .unwrap();
            stream.write_all(&bytes).await.unwrap();
        }
    });
    let result = a.call(&path, None, 200).await.1;
    let synced = a
        .call(&format!("/api/vaults/{id}/sync"), Some(json!({})), 200)
        .await
        .1;
    fake.await.unwrap();
    assert_eq!(synced["sync_available"], true);
    assert_eq!(synced["phase"]["epoch"], u64::MAX.to_string());
    assert_eq!(synced["sas_words"], "un deux trois quatre cinq six");
    assert_eq!(synced["roster_hash"], "01".repeat(32));
    assert_eq!(result["recovery"]["epoch"], u64::MAX.to_string());
    assert_eq!(result.get("balance_piconero"), Some(&Value::Null));
    assert_eq!(result["unlocked_balance_piconero"], "0");
    assert_eq!(result["wallet_height"], u64::MAX.to_string());
    assert_eq!(result["phase"]["reason"], "address_divergence");
    assert!(!result.to_string().contains("private"));
}
