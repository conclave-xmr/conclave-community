#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/airgap.rs"]
mod airgap;
use airgap::*;
use conclave::{Request, Response, SystemClock};
use conclave_airgap::cvmsg;
use conclave_store::store::VaultStore;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

const MAINNET_DEST_ADDR_1: &str = "48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD";

#[tokio::test]
async fn airgap_cli_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let a = &tmp.path().join("a");
    let b = &tmp.path().join("b");
    let da = start(&config(a)).await;
    let db = start(&config(b)).await;
    let invite = init(a).await;
    cli(
        CV,
        b,
        &["join", "--alias", "B", "--airgap", "-"],
        invite["invite_token"].as_str(),
        0,
    )
    .await;
    let binary = tmp.path().join("message");
    let path = binary.to_str().unwrap();
    let link = tmp.path().join("link");
    symlink(&binary, &link).unwrap();
    cli(CV, a, &["export", "--out", link.to_str().unwrap()], None, 1).await;
    assert!(!binary.exists());
    let meta = cli(
        CV,
        a,
        &["export", "--vault", "vault", "--out", path],
        None,
        0,
    )
    .await;
    assert_eq!(meta["frames"], 1);
    let queued = cli(CV, a, &["status"], None, 0).await;
    assert_eq!(queued["airgap"]["peers"][0]["pending"], 1);
    assert!(queued["airgap"]["peers"][0]["seat"].is_null());
    assert_eq!(
        fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let bytes = fs::read(&binary).unwrap();
    assert!(bytes.starts_with(b"CVMSG"));
    cli(CONCLAVE, a, &["export", "--out", path, "--armor"], None, 1).await;
    assert!(bytes == fs::read(&binary).unwrap());
    cli(CV, b, &["import", link.to_str().unwrap()], None, 1).await;
    let armor = tmp.path().join("armor");
    cli(
        CONCLAVE,
        a,
        &["export", "--out", armor.to_str().unwrap(), "--armor"],
        None,
        0,
    )
    .await;
    let armored = fs::read(&armor).unwrap();
    assert!(armored.starts_with(b"-----BEGIN"));
    assert_eq!(
        cvmsg::decode(&bytes).unwrap(),
        cvmsg::decode(&armored).unwrap()
    );
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 5);
    let r = cli(CONCLAVE, b, &["import", path], None, 0).await;
    assert_eq!(r["applied"], 1);
    for k in ["duplicate", "deferred", "rejected"] {
        assert_eq!(r[k], 0);
    }
    let r = cli(CV, b, &["import", armor.to_str().unwrap()], None, 0).await;
    assert_eq!(r["duplicate"], 1);
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&binary, damaged).unwrap();
    cli(CV, b, &["import", path], None, 2).await;
    let mut foreign = cvmsg::decode(&bytes).unwrap();
    foreign.vault_id[0] ^= 1;
    fs::write(&binary, cvmsg::encode(&foreign, false).unwrap()).unwrap();
    cli(CV, b, &["import", path], None, 2).await;
    fs::File::create(&binary)
        .unwrap()
        .set_len(cvmsg::MAX_ARMOR_BYTES as u64 + 1)
        .unwrap();
    cli(CV, b, &["import", path], None, 1).await;
    cli(CV, b, &["--offline", "status"], None, 4).await;
    stop(da).await;
    stop(db).await;
    let online = &tmp.path().join("network");
    let network = start(&config(online)).await;
    cli(
        CV,
        online,
        &[
            "init",
            "--relay",
            "wss://example.invalid",
            "--threshold",
            "2",
            "--total",
            "2",
        ],
        None,
        3,
    )
    .await;
    stop(network).await;
}

#[tokio::test]
async fn offline_dkg() {
    let tmp = tempfile::tempdir().unwrap();
    let a = &tmp.path().join("a");
    let b = &tmp.path().join("b");
    let cfg = config(a);
    let mut da = start(&cfg).await;
    let db = start(&config(b)).await;
    let invite = init(a).await;
    cli(
        CV,
        b,
        &["join", "--alias", "B"],
        invite["invite_uri"].as_str(),
        0,
    )
    .await;
    for i in 0..12 {
        let (from, to, bin, other) = if i % 2 == 0 {
            (b, a, CV, CONCLAVE)
        } else {
            (a, b, CONCLAVE, CV)
        };
        let file = tmp.path().join(i.to_string());
        let path = file.to_str().unwrap();
        let mut args = vec!["export", "--out", path];
        if i % 2 == 0 {
            args.push("--armor");
        }
        cli(bin, from, &args, None, 0).await;
        let r = cli(other, to, &["import", path], None, 0).await;
        assert_eq!(r["rejected"], 0);
        if i == 0 {
            stop(da).await;
            da = start(&cfg).await;
            let st = cli(CV, a, &["status"], None, 0).await;
            assert_eq!(st["airgap"]["last_import"]["applied"], r["applied"]);
        }
        let sa = cli(CV, a, &["status", "--verify-roster"], None, 0).await;
        let sb = cli(CONCLAVE, b, &["status"], None, 0).await;
        if sa["phase"]["phase"] == "active" && sb["phase"]["phase"] == "active" {
            assert_eq!(sa["primary_address"], "fixture-address");
            assert_eq!(sa["primary_address"], sb["primary_address"]);
            assert_eq!(sa["sas_words"], sb["sas_words"]);
            assert_eq!(sa["sas_words"].as_str().unwrap().split('-').count(), 6);
            assert_eq!(sa["transport_status"], "offline");
            let seat = sb["local_index"].to_string();
            let other = tmp.path().join("explicit");
            cli(
                CV,
                a,
                &["export", "--peer", &seat, "--out", other.to_str().unwrap()],
                None,
                0,
            )
            .await;
            cli(
                CV,
                a,
                &[
                    "propose",
                    "--to",
                    MAINNET_DEST_ADDR_1,
                    "--amount",
                    "1",
                    "--signer",
                    &seat,
                ],
                None,
                1,
            )
            .await;
            stop(da).await;
            stop(db).await;
            let id = hex::decode(invite["vault_id"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let report = conclave::offline::run_once_with_services(
                cfg.clone(),
                Wallet,
                SystemClock,
                Request::Status {
                    vault_id: id,
                    verify_roster: true,
                },
            )
            .await
            .unwrap();
            let Response::Status(report) = report else {
                panic!("missing offline status")
            };
            assert!(report.airgap.relay_free);
            assert!(report.airgap.last_import.is_some());
            assert_eq!(report.primary_address.as_deref(), Some("fixture-address"));
            let root = cfg.unlock_root().unwrap();
            let store = VaultStore::open(&root.vault_dir(&id), id, root.master_key()).unwrap();
            assert!(store.sign_once_state(1).unwrap().is_none());
            assert!(
                store
                    .load_fsm_snapshot()
                    .unwrap()
                    .unwrap()
                    .local_approval
                    .is_none()
            );
            return;
        }
    }
    panic!("DKG did not complete");
}
