#![cfg(feature = "web")]
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
include!("support/spend.rs");
#[path = "support/web.rs"]
mod http;
use conclave::{Request, Response, ipc};
use serde_json::json;

#[tokio::test]
async fn pinned_decision() {
    exercise_spend(false).await;
}

#[tokio::test]
async fn quarantine_and_cancel() {
    exercise_spend(true).await;
}

include!("support/web_nodes.rs");

async fn exercise_spend(quarantine: bool) {
    let (nodes, id, _) = ready_nodes(2, 3).await;
    let a = &nodes[0].2;
    let status = format!("/api/vaults/{id}/status");
    let path = format!("/api/vaults/{id}/proposals");
    let compose = |amt: &str| json!({"destinations":[{"address":MAINNET_DEST_ADDR_1,"amount_xmr":amt}],"memo":"test"});
    a.call(&path, Some(compose("0.0000000000001")), 400).await;
    let mut bad = compose("1");
    bad["signers"] = json!([5]);
    a.call(&path, Some(bad), 400).await;
    if quarantine {
        nodes[2].0.inner.lock().unwrap().tamper_mode = DescribeTamperMode::Change;
    }
    let created = a.call(&path, Some(compose("0.000000000001")), 200).await.1;
    let pid = created["active_proposal"]["proposal_id"].as_str().unwrap();
    let base = format!("{path}/{pid}");
    let mut exercised = false;
    for (w, _, c) in &nodes[1..] {
        let before = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let v = c.call(&status, None, 200).await.1;
                if v["active_proposal"]["proposal_id"] == pid {
                    break v;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        let v = c
            .call(&format!("{base}/inspect"), Some(json!({})), 200)
            .await
            .1;
        assert_eq!(v["recipients"][0]["amount_piconero"], "1");
        assert_eq!(v["memo"], "test");
        assert_eq!(v["unlock_time"], "0");
        let pins = json!({"epoch":v["epoch"],"verified_intent_hash":v["verified_intent_hash"]});
        let approve = format!("{base}/approve");
        for (field, value) in [
            ("epoch", json!("99")),
            ("verified_intent_hash", json!("ff".repeat(32))),
        ] {
            let mut wrong = pins.clone();
            wrong[field] = value;
            c.call(&approve, Some(wrong), 409).await;
        }
        c.call(
            &format!("{path}/{}/approve", "ff".repeat(32)),
            Some(pins.clone()),
            409,
        )
        .await;
        for mode in [DescribeTamperMode::Change, DescribeTamperMode::Unlock] {
            w.inner.lock().unwrap().tamper_mode = mode;
            c.call(&approve, Some(pins.clone()), 422).await;
        }
        w.inner.lock().unwrap().tamper_mode = DescribeTamperMode::None;
        assert_eq!(
            before["active_proposal"],
            c.call(&status, None, 200).await.1["active_proposal"]
        );
        if quarantine {
            let other = &nodes[2].2;
            tokio::time::timeout(Duration::from_secs(10),async{
                while other.call(&status,None,200).await.1["quarantined_proposals"][0]["proposal_id"]!=pid{
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }).await.unwrap();
            other.call(&approve, Some(pins.clone()), 409).await;
            assert!(other.call(&status, None, 200).await.1["active_proposal"].is_null());
            a.call(&format!("{base}/cancel"), Some(json!({})), 200)
                .await;
            tokio::time::timeout(Duration::from_secs(10), async {
                while !c.call(&status, None, 200).await.1["active_proposal"].is_null() {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .unwrap();
            c.call(&approve, Some(pins), 409).await;
            assert!(c.call(&status, None, 200).await.1["active_proposal"].is_null());
            exercised = true;
            break;
        }
        if v["assigned_next"]["seat"] != before["local_index"] {
            let after = c.call(&approve, Some(pins), 200).await.1;
            assert_eq!(after["active_proposal"]["local_approved"], true);
            assert_eq!(
                after["active_proposal"]["baton_signers"],
                v["baton_signers"]
            );
            exercised = true;
            break;
        }
    }
    assert!(exercised);
    for (_, d, _) in nodes {
        d.stop().await;
    }
}

#[tokio::test]
async fn no_legacy_fallback() {
    approval_error(
        "invalid input: invalid IPC request JSON: unknown variant `approve_reviewed`, expected `approve`",
        502,
        "daemon_upgrade_required",
    ).await;
    approval_error("unsupported wallet operation", 400, "invalid_input").await;
}

async fn approval_error(message: &'static str, code: u16, error: &str) {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let c = http::Client::connect(dir.path()).await;
    let path = ipc::socket_path(dir.path());
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = vec![0; s.read_u32().await.unwrap() as usize];
        s.read_exact(&mut b).await.unwrap();
        let e: ipc::IpcRequestEnvelope = serde_json::from_slice(&b).unwrap();
        assert!(matches!(e.command, Request::ApproveReviewed { .. }));
        let b = serde_json::to_vec(&ipc::IpcResponseEnvelope {
            version: ipc::IPC_PROTOCOL_VERSION,
            response: Response::Error(ipc::IpcError::new(
                ipc::ErrorCategory::InvalidInput,
                message,
            )),
        })
        .unwrap();
        s.write_u32(b.len() as u32).await.unwrap();
        s.write_all(&b).await.unwrap();
        drop(s);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), l.accept())
                .await
                .is_err()
        );
    });
    let id = "01".repeat(32);
    let v = c
        .call(
            &format!("/api/vaults/{id}/proposals/{id}/approve"),
            Some(json!({"epoch":"1","verified_intent_hash":id})),
            code,
        )
        .await
        .1;
    assert_eq!(v, json!({"error":error}));
    task.await.unwrap();
}

#[tokio::test]
async fn halted_vault() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    ensure_private_dir(&root).unwrap();
    let cfg = make_test_config(&root, Network::Mainnet);
    let wf = MockWalletFactory {
        wallet: MockWallet::new(MAINNET_VAULT_ADDR.into(), 1, 1, 0),
    };
    let tf = MockTransportFactory::new(MockBus::default());
    let clock = TestClock::new(BASE_NOW_MS);
    let services = conclave::Services::new(
        cfg.unlock_root().unwrap(),
        Network::Mainnet,
        clock.clone(),
        wf.clone(),
        tf.clone(),
    );
    let params = conclave_crypto::invite::InviteParams {
        version: 1,
        network: Network::Mainnet,
        threshold_m: 1,
        total_n: 1,
        room_seed: [7; 32],
        relay_urls: vec!["ws://127.0.0.1:7777".into()],
        name: None,
        airgap_only: false,
    };
    let mut rt = conclave::VaultRuntime::create(params, "alice".into(), services)
        .await
        .unwrap();
    let id = hex::encode(rt.vault_id());
    rt.coordinator()
        .store()
        .reserve_sign_once(1, [1; 32], [2; 32], BASE_NOW_MS)
        .unwrap();
    rt.shutdown().await.unwrap();
    drop(rt);
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(daemon::serve_with_services(cfg, wf, tf, clock, rx));
    tokio::time::timeout(Duration::from_secs(10), async {
        while !matches!(
            ipc::request(&root, Request::Ping).await,
            Ok(Response::Pong(_))
        ) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let c = http::Client::connect(&root).await;
    let status = format!("/api/vaults/{id}/status");
    let before = c.call(&status, None, 200).await.1;
    assert_eq!(before["halted_pending_recovery"], true);
    c.call(
        &format!("/api/vaults/{id}/proposals/{}/approve", "01".repeat(32)),
        Some(json!({"epoch":"1","verified_intent_hash":"02".repeat(32)})),
        409,
    )
    .await;
    assert_eq!(
        before["recovery"],
        c.call(&status, None, 200).await.1["recovery"]
    );
    tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

// Seed an agreed output view on a real roster, then exercise the production
// hybrid proposal and signing paths. Seat zero stays offline during the spend.
#[tokio::test]
async fn hybrid_selection() {
    use conclave_core::types::{DeliveryMode, HybridAgreement, MemberIndex, View};
    use conclave_store::store::VaultStore;
    let (mut nodes, id, tf) = ready_nodes(3, 4).await;
    let vault_id = hex::decode(&id).unwrap().try_into().unwrap();
    let mut seats = std::collections::BTreeMap::new();
    for (i, (w, d, _)) in nodes.iter_mut().enumerate() {
        d.shutdown_tx.take().unwrap().send(()).unwrap();
        d.join.take().unwrap().await.unwrap().unwrap();
        let cfg = make_test_config(d.data_dir(), Network::Mainnet);
        let root = cfg.unlock_root().unwrap();
        let store =
            VaultStore::open(&root.vault_dir(&vault_id), vault_id, root.master_key()).unwrap();
        let mut state = store.load_fsm_snapshot().unwrap().unwrap();
        let local = state.local_index.unwrap().0;
        seats.insert(local, i);
        if local == 0 {
            continue;
        }
        let offline = state.members.iter().find(|m| m.index.0 == 0).unwrap();
        state.hybrid.offline.insert(offline.sig_pk);
        state.hybrid.signatures = state.members.iter().map(|m| m.index).collect();
        state.hybrid.outputs.head = Some(View {
            epoch: state.current_epoch(),
            sequence: 1,
            previous: [0; 32],
            fingerprint: [7; 32],
        });
        state.hybrid.agreement = Some(HybridAgreement {
            revision: 1,
            roster_hash: state.roster_hash.unwrap(),
            source: Some(MemberIndex(1)),
            observers: [MemberIndex(2), MemberIndex(3)].into(),
            modes: state
                .members
                .iter()
                .map(|m| {
                    (
                        m.index,
                        if m.index.0 == 0 {
                            DeliveryMode::Offline
                        } else {
                            DeliveryMode::Online
                        },
                    )
                })
                .collect(),
        });
        store.save_fsm_snapshot(&state).unwrap();
        drop(store);
        drop(root);
        let (tx, rx) = oneshot::channel();
        d.shutdown_tx = Some(tx);
        d.join = Some(tokio::spawn(daemon::serve_with_services(
            cfg,
            MockWalletFactory { wallet: w.clone() },
            tf.clone(),
            TestClock::new(BASE_NOW_MS),
            rx,
        )));
        tokio::time::timeout(Duration::from_secs(10), async {
            while !matches!(
                ipc::request(d.data_dir(), Request::Ping).await,
                Ok(Response::Pong(_))
            ) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    let status = format!("/api/vaults/{id}/status");
    let path = format!("/api/vaults/{id}/proposals");
    let source = &nodes[seats[&1]].2;
    let body = json!({
        "destinations":[{"address":MAINNET_DEST_ADDR_1,"amount_xmr":"1"}],
        "signers":[0,2]
    });
    let proposal = source.call(&path, Some(body), 200).await.1;
    let pid = proposal["active_proposal"]["proposal_id"].as_str().unwrap();
    let base = format!("{path}/{pid}");
    for seat in [3, 2] {
        let c = &nodes[seats[&seat]].2;
        let before = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let v = c.call(&status, None, 200).await.1;
                if v["active_proposal"]["proposal_id"] == pid {
                    break v;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        let review = c
            .call(&format!("{base}/inspect"), Some(json!({})), 200)
            .await
            .1;
        assert_eq!(review["eligible_signers"], json!([0, 1, 2]));
        let pins =
            json!({"epoch":review["epoch"],"verified_intent_hash":review["verified_intent_hash"]});
        let approve = format!("{base}/approve");
        if seat == 3 {
            c.call(&approve, Some(pins), 409).await;
            assert_eq!(
                c.call(&status, None, 200).await.1["active_proposal"],
                before["active_proposal"]
            );
        } else {
            let after = c.call(&approve, Some(pins), 200).await.1;
            assert_eq!(after["active_proposal"]["local_approved"], true);
        }
    }
    for (_, d, _) in nodes {
        d.stop().await;
    }
}

#[tokio::test]
async fn baton_owner_follows_actor_clock() {
    let clock = TestClock::new(BASE_NOW_MS);
    let (nodes, id, _) = ready_with_clock(2, 3, clock.clone()).await;
    let a = &nodes[0].2;
    let path = format!("/api/vaults/{id}/proposals");
    a.call(
        &path,
        Some(json!({"destinations":[[MAINNET_DEST_ADDR_1,"1"]]})),
        400,
    )
    .await;
    let created = a
        .call(
            &path,
            Some(json!({"destinations":[{"address":MAINNET_DEST_ADDR_1,"amount_xmr":"1"}]})),
            200,
        )
        .await
        .1;
    let active = &created["active_proposal"];
    assert_eq!(active.get("baton_owner"), Some(&json!(null)));
    let status = format!("/api/vaults/{id}/status");
    clock.advance_ms(10_000);
    let first = a.call(&status, None, 200).await.1;
    let owner = &first["active_proposal"]["baton_owner"];
    assert!(owner.is_number() && *owner != created["local_index"]);
    clock.advance_ms(40_000);
    assert!(a.call(&status, None, 200).await.1["active_proposal"]["baton_owner"].is_null());
    clock.advance_ms(20_000);
    let second = a.call(&status, None, 200).await.1;
    assert_ne!(second["active_proposal"]["baton_owner"], *owner);
    for (_, d, _) in nodes {
        d.stop().await;
    }
}

#[tokio::test]
async fn daemon_address_divergence_is_redacted() {
    let factory = MockTransportFactory::new(MockBus::default());
    let mut nodes = vec![];
    for (seat, address) in [MAINNET_VAULT_ADDR, MAINNET_DEST_ADDR_1]
        .into_iter()
        .enumerate()
    {
        let d = DaemonHandle::start(
            Network::Mainnet,
            MockWallet::new(address.into(), 2, 2, seat),
            factory.clone(),
        )
        .await;
        let client = http::Client::connect(d.data_dir()).await;
        nodes.push((d, client));
    }
    let a = &nodes[0].1;
    let init = a
        .call(
            "/api/vaults/init",
            Some(json!({"alias":"Alice","threshold_m":2,"total_n":2})),
            200,
        )
        .await
        .1;
    nodes[1]
        .1
        .call(
            "/api/vaults/join",
            Some(json!({"alias":"Bob","invite":init["invite"]})),
            200,
        )
        .await;
    let status = format!("/api/vaults/{}/status", init["vault_id"].as_str().unwrap());
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let report = a.call(&status, None, 200).await.1;
            if report["phase"]["phase"] == "faulted" {
                assert_eq!(
                    report["phase"],
                    json!({"phase":"faulted","reason":"address_divergence"})
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    for (d, _) in nodes {
        d.stop().await;
    }
}
