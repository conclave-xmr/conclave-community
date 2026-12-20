#![cfg(feature = "web")]
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
#[path = "support/airgap.rs"]
mod airgap;
use airgap::*;
use conclave_airgap::{
    cvmsg::{self, Bundle},
    qr_stream::Encoder,
};
use serde_json::json;
mod http {
    include!("support/web.rs");
    impl Client {
        pub(super) async fn post(&self, path: &str, data: &[u8], mime: &str, code: u16) -> Vec<u8> {
            let mut stream = tokio::net::TcpStream::connect(self.addr).await.unwrap();
            let addr = self.addr;
            stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{}Content-Type: {mime}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",self.headers,data.len()).as_bytes()).await.unwrap();
            stream.write_all(data).await.unwrap();
            let mut raw = vec![];
            stream.read_to_end(&mut raw).await.unwrap();
            assert!(
                raw.starts_with(format!("HTTP/1.1 {code} ").as_bytes()),
                "{}",
                String::from_utf8_lossy(&raw[..raw.len().min(300)])
            );
            raw.split_off(raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4)
        }
    }
}
#[tokio::test]
async fn offline_exchange() {
    let tmp = tempfile::tempdir().unwrap();
    let a = &tmp.path().join("a");
    let b = &tmp.path().join("b");
    let da = start(&config(a)).await;
    let cfg = config(b);
    let db = start(&cfg).await;
    let invite = init(a).await;
    cli(
        CV,
        b,
        &["join", "--alias", "B", "--airgap", "-"],
        invite["invite_token"].as_str(),
        0,
    )
    .await;
    let id = invite["vault_id"].as_str().unwrap();
    let base = format!("/api/vaults/{id}/airgap");
    let api = conclave::web::api(a);
    let ca = http::Client::connect_with(a, api.clone()).await;
    // Independent bootstrap and cookie, shared QR registry and daemon.
    let second = http::Client::connect_with(a, api).await;
    let cb = http::Client::connect(b).await;
    let export = format!("{base}/export");
    ca.call(&export, Some(json!([null])), 400).await;
    ca.call(&export, Some(json!({"peer":99})), 400).await;
    let bytes = ca.post(&export, b"{}", "application/json", 200).await;
    let bundle = cvmsg::decode(&bytes).unwrap();
    let start = format!("{base}/qr/start");
    let next = format!("{base}/qr/next");
    let push = format!("{base}/qr/push");
    let handle = ca
        .call(&start, Some(json!({"direction":"export"})), 200)
        .await
        .1;
    let svg = String::from_utf8(
        ca.post(
            &next,
            handle.to_string().as_bytes(),
            "application/json",
            200,
        )
        .await,
    )
    .unwrap();
    assert!(svg.contains("<svg") && !svg.contains("style"));
    second.call(&next, Some(handle.clone()), 410).await;
    ca.call(
        &next.replace(id, &"ff".repeat(32)),
        Some(handle.clone()),
        410,
    )
    .await;
    ca.call(&format!("{base}/qr/stop"), Some(handle.clone()), 204)
        .await;
    ca.call(&next, Some(handle), 410).await;
    let h = cb
        .call(&start, Some(json!({"direction":"import"})), 200)
        .await
        .1;
    cb.call(&next, Some(h.clone()), 409).await;
    let part = |symbol: String| Some(json!({"handle":h["handle"],"symbol":symbol}));
    cb.call(&push, part("A".repeat(5000)), 413).await;
    let mut e = Encoder::with_fragment_size(&bytes, 80).unwrap();
    let first = e.next_part().unwrap();
    cb.call(&push, part(first.clone()), 200).await;
    cb.call(&push, part(first), 200).await;
    let mut foreign = Bundle {
        vault_id: bundle.vault_id,
        frames: vec![vec![1; 2000]],
    };
    let mut other = Encoder::new(&cvmsg::encode(&foreign, false).unwrap()).unwrap();
    cb.call(&push, part(other.next_part().unwrap()), 409).await;
    for i in 1..e.fragment_count() {
        let r = cb.call(&push, part(e.next_part().unwrap()), 200).await.1;
        if i + 1 == e.fragment_count() {
            assert_eq!(r["report"]["applied"], 1);
        }
    }
    let import = format!("{base}/import");
    let mime = "application/octet-stream";
    foreign.vault_id[0] ^= 1;
    cb.post(&import, &cvmsg::encode(&foreign, false).unwrap(), mime, 400)
        .await;
    for armor in [false, true] {
        let r = cb
            .post(&import, &cvmsg::encode(&bundle, armor).unwrap(), mime, 200)
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&r).unwrap()["duplicate"],
            1
        );
    }
    let status = cb
        .call(&format!("/api/vaults/{id}/status"), None, 200)
        .await
        .1;
    assert!(status["active_proposal"].is_null());
    let h = cb
        .call(&start, Some(json!({"direction":"import"})), 200)
        .await
        .1;
    for _ in 1..4 {
        cb.call(&start, Some(json!({"direction":"import"})), 200)
            .await;
    }
    cb.call(&start, Some(json!({"direction":"import"})), 429)
        .await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    tokio::time::resume();
    cb.call(&next, Some(h), 410).await;
    cb.call(&start, Some(json!({"direction":"import"})), 200)
        .await;
    cb.post(&import, &vec![0; cvmsg::MAX_BINARY_BYTES + 1], mime, 413)
        .await;
    stop(da).await;
    stop(db).await;
}

mod proposal {
    include!("support/spend.rs");
    use super::{Bundle, cvmsg, http};
    use serde_json::json;
    include!("support/web_nodes.rs");

    #[tokio::test]
    async fn replay_does_not_approve_or_sign() {
        let (mut nodes, id, tf) = ready_nodes(2, 3).await;
        let vault_id = hex::decode(&id).unwrap().try_into().unwrap();
        let (_, mut daemon, recipient) = nodes.pop().unwrap();
        let status = format!("/api/vaults/{id}/status");
        let before = recipient.call(&status, None, 200).await.1;
        let seat = &before["local_index"];
        let pk = before["roster_members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["index"] == *seat)
            .unwrap()["nostr_pk"]
            .clone();
        // Hold delivery so only the file import can introduce this signed proposal.
        *tf.bus.paused.lock().unwrap() = Some(vec![]);
        let path = format!("/api/vaults/{id}/proposals");
        let proposal = nodes[0]
            .2
            .call(
                &path,
                Some(json!({"destinations":[{"address":MAINNET_DEST_ADDR_1,"amount_xmr":"1"}]})),
                200,
            )
            .await
            .1;
        let pid = proposal["active_proposal"]["proposal_id"].as_str().unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(frame) = tf
                    .bus
                    .paused
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .iter()
                    .find(|env| hex::encode(env.recipient_nostr_pk) == pk)
                    .map(|env| env.sealed_frame.clone())
                {
                    break frame;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(recipient.call(&status, None, 200).await.1["active_proposal"].is_null());
        let bytes = cvmsg::encode(
            &Bundle {
                vault_id,
                frames: vec![frame],
            },
            false,
        )
        .unwrap();
        for duplicate in [0, 1] {
            let raw = recipient
                .post(
                    &format!("/api/vaults/{id}/airgap/import"),
                    &bytes,
                    "application/octet-stream",
                    200,
                )
                .await;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
                json!({"applied":1-duplicate,"duplicate":duplicate,"deferred":0,"rejected":0})
            );
            let after = recipient.call(&status, None, 200).await.1;
            let active = &after["active_proposal"];
            assert_eq!(active["proposal_id"], pid);
            assert_eq!(active["local_approved"], false);
            assert!(!active["approvals"].as_array().unwrap().contains(seat));
        }
        let review = recipient
            .call(&format!("{path}/{pid}/inspect"), Some(json!({})), 200)
            .await
            .1;
        let epoch = review["epoch"].as_str().unwrap().parse::<u64>().unwrap();
        daemon.shutdown_tx.take().unwrap().send(()).unwrap();
        daemon.join.take().unwrap().await.unwrap().unwrap();
        let root = make_test_config(daemon.data_dir(), Network::Mainnet)
            .unlock_root()
            .unwrap();
        let store = conclave_store::store::VaultStore::open(
            &root.vault_dir(&vault_id),
            vault_id,
            root.master_key(),
        )
        .unwrap();
        let state = store.load_fsm_snapshot().unwrap().unwrap();
        assert_eq!(state.current_epoch(), epoch);
        assert!(state.local_approval.is_none());
        assert!(store.sign_once_state(epoch).unwrap().is_none());
        for (_, d, _) in nodes {
            d.stop().await;
        }
    }
}
