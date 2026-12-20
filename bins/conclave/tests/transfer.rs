#![allow(clippy::unwrap_used, clippy::expect_used)]

use conclave::{
    AppError, Config, Overrides, Request, Response, SystemClock, UnlockSource, VaultWalletBackend,
    WalletFactory,
    daemon::{self, LocalSession},
    ipc::{self, InitializedVault},
    offline::OfflineTransport,
    transfer::{ImportReport, export_bundle, import_bundle},
};
use conclave_airgap::cvmsg::{Bundle, MAX_BINARY_BYTES, decode, encode};
use conclave_core::types::{
    FramePayload, Network, UnsignedConclaveFrame, VaultId, VerifiedTransferSummary, canonical_cbor,
};
use conclave_crypto::{
    frame::{seal_frame, sign_frame, unseal_bounded},
    identity::{MemberIdentity, RoomBootstrapSecrets, derive_k_vault},
    invite::InviteParams,
};
use conclave_store::{
    DeliveryOp,
    at_rest::KdfParams,
    store::{TransitionBatch, VaultStore},
};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::oneshot,
};
use zeroize::Zeroizing;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Clone, Default)]
struct Wallet(Arc<AtomicUsize>);
impl WalletBackend for Wallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }
    async fn create_or_open_vault_wallet(&self, _: &VaultId) -> Result<(), WalletError> {
        Ok(())
    }
    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        Ok((0, 0))
    }
    async fn refresh(&self) -> Result<u64, WalletError> {
        panic!("online refresh")
    }
    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        unreachable!()
    }
    async fn primary_address(&self) -> Result<String, WalletError> {
        Ok("fixture-address".into())
    }
    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok("local".into())
    }
    async fn make_multisig(&self, _: u16, _: &[String]) -> Result<KexStepOutput, WalletError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(KexStepOutput {
            address: Some("fixture-address".into()),
            next_multisig_info: None,
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold: 2,
                total: 2,
            },
        })
    }
    async fn exchange_multisig_keys(&self, _: &[String]) -> Result<KexStepOutput, WalletError> {
        unreachable!()
    }
    async fn export_sync_info(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn import_sync_info(&self, _: &[String]) -> Result<u64, WalletError> {
        unreachable!()
    }
    async fn construct_multisig_tx(
        &self,
        _: &[(String, u64)],
        _: &[u32],
    ) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn describe_multisig_tx(&self, _: &str) -> Result<VerifiedTransferSummary, WalletError> {
        unreachable!()
    }
    async fn sign_multisig_tx(&self, _: &str) -> Result<(String, Vec<String>), WalletError> {
        unreachable!()
    }
    async fn submit_multisig_tx(&self, _: &str) -> Result<Vec<String>, WalletError> {
        unreachable!()
    }
}
impl VaultWalletBackend for Wallet {
    async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        unreachable!()
    }
    async fn shutdown(&mut self) -> Result<(), WalletError> {
        Ok(())
    }
}
impl WalletFactory for Wallet {
    type Wallet = Self;
    async fn open_wallet(
        &self,
        _: &VaultId,
        _: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        panic!("network")
    }
    async fn open_offline(
        &self,
        _: &VaultId,
        _: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        Ok(self.clone())
    }
}
fn config(dir: &Path) -> Config {
    Config::resolve_with_env(
        Overrides {
            data_dir: Some(dir.to_path_buf()),
            ..Overrides::default()
        },
        |_| None,
    )
    .unwrap()
    .with_unlock(UnlockSource::Passphrase(Zeroizing::new("fixture".into())))
    .with_kdf_params(KdfParams::fast_for_tests())
}
fn init(airgap_only: bool) -> Request {
    Request::Init {
        name: None,
        threshold_m: 2,
        total_n: 2,
        network: None,
        alias: "a".into(),
        relays: None,
        airgap_only,
    }
}
async fn start(
    cfg: &Config,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), AppError>>,
) {
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(daemon::serve_with_services(
        cfg.clone(),
        Wallet::default(),
        OfflineTransport,
        SystemClock,
        rx,
    ));
    for _ in 0..200 {
        if matches!(
            ipc::request(&cfg.general.data_dir, Request::Ping).await,
            Ok(Response::Pong(_))
        ) {
            return (tx, task);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("daemon unavailable");
}

fn store(cfg: &Config, id: VaultId) -> VaultStore {
    let root = cfg.unlock_root().unwrap();
    VaultStore::open(&root.vault_dir(&id), id, root.master_key()).unwrap()
}
async fn initialize(cfg: &Config) -> InitializedVault {
    let session = LocalSession::start(cfg.clone(), Wallet::default(), SystemClock)
        .await
        .unwrap();
    let Response::Initialized(created) = session.request(init(true)).await.unwrap() else {
        panic!()
    };
    session.finish().await.unwrap();
    created
}
async fn exchange(socket: &mut UnixStream, message: Value) -> Value {
    let bytes = serde_json::to_vec(&message).unwrap();
    socket.write_u32(bytes.len() as u32).await.unwrap();
    socket.write_all(&bytes).await.unwrap();
    let len = socket.read_u32().await.unwrap();
    assert!(len <= 1_048_576);
    let mut body = vec![0; len as usize];
    socket.read_exact(&mut body).await.unwrap();
    serde_json::from_slice::<Value>(&body).unwrap()["response"].take()
}
async fn begin(root: &Path, command: Value) -> (UnixStream, Value) {
    let mut s = UnixStream::connect(ipc::socket_path(root)).await.unwrap();
    let response = exchange(&mut s, json!({"version":1,"command":command})).await;
    (s, response)
}

#[tokio::test]
async fn stream_limits() {
    let temp = tempfile::tempdir().unwrap();
    let root = &temp.path().join("a");
    let cfg = config(root);
    let v = initialize(&cfg).await.vault_id;
    let (stop, task) = start(&cfg).await;
    let import = json!({"kind":"begin_import","vault_id":v,"total":200000});
    for (field, value) in [
        ("total", json!(0)),
        ("total", json!(MAX_BINARY_BYTES + 1)),
        ("path", json!("/unused")),
        ("vault_id", json!(vec![1; 32])),
    ] {
        let mut bad = import.clone();
        bad[field] = value;
        assert_eq!(begin(root, bad).await.1["kind"], "error");
    }
    let (mut first, r) = begin(root, import.clone()).await;
    let token = r["token"].clone();
    assert_eq!(token["id"].as_array().unwrap().len(), 32);
    let chunk = json!({"kind":"write","token":token,"offset":0,"data":[1]});
    let mut held = vec![];
    for _ in 0..3 {
        let (s, r) = begin(root, import.clone()).await;
        assert_eq!(r["kind"], "ready");
        assert_ne!(r["token"], token);
        held.push(s);
    }
    assert_eq!(begin(root, import.clone()).await.1["kind"], "error");
    assert_eq!(
        exchange(&mut held.pop().unwrap(), chunk.clone()).await["kind"],
        "error"
    );
    drop(held);
    assert_eq!(
        exchange(&mut first, chunk.clone()).await["kind"],
        "accepted"
    );
    assert_eq!(exchange(&mut first, chunk.clone()).await["kind"], "error");
    for case in 0..7 {
        let (mut s, r) = begin(root, import.clone()).await;
        let mut op = chunk.clone();
        op["token"] = r["token"].clone();
        match case {
            0 => op["offset"] = json!(1),
            1 => op["token"]["vault_id"] = json!(vec![7; 32]),
            2 => op["token"]["direction"] = json!("export"),
            3 => op["data"] = json!(vec![255; 131073]),
            4 => op = json!({"kind":"finish","token":r["token"],"offset":0}),
            5 => op = json!({"kind":"read","token":r["token"],"offset":0}),
            _ => op["data"] = json!([]),
        }
        assert_eq!(exchange(&mut s, op).await["kind"], "error");
    }
    let (mut s, r) = begin(root, import).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    let mut prefix = [0; 4];
    assert_eq!(s.read(&mut prefix).await.unwrap(), 0);
    assert_eq!(r["kind"], "ready");
    drop(stop);
    task.await.unwrap().unwrap();
}

fn binary(vault_id: VaultId, frames: Vec<Vec<u8>>) -> Vec<u8> {
    encode(&Bundle { vault_id, frames }, false).unwrap()
}

struct Pair {
    a: Config,
    v: VaultId,
    boot: RoomBootstrapSecrets,
    join: Vec<u8>,
    commitments: Vec<u8>,
    id: MemberIdentity,
    kv: [u8; 32],
}

async fn setup_pair(tmp: &tempfile::TempDir) -> Pair {
    let a = config(&tmp.path().join("a"));
    let b = config(&tmp.path().join("b"));
    let created = initialize(&a).await;
    let v = created.vault_id;
    let boot = RoomBootstrapSecrets::from_seed(
        InviteParams::parse_any(&created.invite_uri)
            .unwrap()
            .room_seed,
    );
    let sa = LocalSession::start(a.clone(), Wallet::default(), SystemClock)
        .await
        .unwrap();
    let initial = sa.export_bundle(v, [0; 32]).await.unwrap();
    sa.finish().await.unwrap();
    let sb = LocalSession::start(b.clone(), Wallet::default(), SystemClock)
        .await
        .unwrap();
    sb.request(Request::JoinAirgap {
        invite: created.invite_uri,
        alias: "b".into(),
    })
    .await
    .unwrap();
    let join = decode(&sb.export_bundle(v, [0; 32]).await.unwrap())
        .unwrap()
        .frames
        .remove(0);
    assert_eq!(sb.import_bundle(v, &initial).await.unwrap().applied, 1);
    let commitments = sb.export_bundle(v, [0; 32]).await.unwrap();
    sb.finish().await.unwrap();

    let db = store(&b, v);
    let id = MemberIdentity::from_master_secret(
        db.load_secrets().unwrap().unwrap().member_master_secret,
    );
    let kv = derive_k_vault(
        boot.room_seed(),
        &db.load_fsm_snapshot()
            .unwrap()
            .unwrap()
            .roster_hash
            .unwrap(),
    );
    Pair {
        a,
        v,
        boot,
        join,
        commitments,
        id,
        kv,
    }
}

#[tokio::test]
async fn deferred_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let Pair {
        a,
        v,
        commitments,
        id,
        kv,
        ..
    } = setup_pair(&tmp).await;
    let peer = id.sig_verifying_key_bytes();
    let seal = |payload| {
        let frame = sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id: v,
                epoch: 0,
                seq_hint: 22,
                created_at_ms: 1,
                sender_sig_pk: peer,
                payload,
            },
            &id.sig_signing_key(),
        )
        .unwrap();
        seal_frame(&frame, &kv, &mut rand::rngs::OsRng).unwrap()
    };
    let local = LocalSession::start(a.clone(), Wallet::default(), SystemClock)
        .await
        .unwrap();
    local.import_bundle(v, &commitments).await.unwrap();
    local.finish().await.unwrap();

    // A valid deferred KEX needs a reservation for its outbound reply.
    // Fill the delivery quota until the peer acknowledges an export.
    let db = store(&a, v);
    let state = db.load_fsm_snapshot().unwrap().unwrap();
    assert!(state.pinned_roster);
    let local_pk = state.local_keys.sig_pk;
    let accepted = [12; 32];
    db.commit_transition(&TransitionBatch {
        delivery: vec![
            DeliveryOp::Reserve {
                effect_id: [31; 32],
                bytes: 58 * 1024 * 1024,
            },
            DeliveryOp::Retain {
                peer,
                msg_id: accepted,
                sealed_frame: vec![7; 4 * 1024 * 1024],
            },
            DeliveryOp::Defer {
                peer: local_pk,
                sealed_frame: seal(FramePayload::KexPayload {
                    round: 1,
                    multisig_info: "remote".into(),
                }),
            },
        ],
        ..Default::default()
    })
    .unwrap();
    drop(db);

    let wallet = Wallet::default();
    let local = LocalSession::start(a.clone(), wallet.clone(), SystemClock)
        .await
        .unwrap();
    let status = Request::Status {
        vault_id: v,
        verify_roster: false,
    };
    let failure = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let Response::Status(r) = local.request(status.clone()).await.unwrap() else {
                panic!()
            };
            if let Some(reason) = r.last_transport_error {
                break reason;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("background replay must report delivery pressure");
    assert!(failure.contains("quota") && failure.contains("import"));
    assert_eq!(wallet.0.load(Ordering::SeqCst), 0);
    let receipt = seal(FramePayload::Receipt {
        recipient: peer,
        accepted: vec![accepted],
    });
    let result = local
        .import_bundle(v, &binary(v, vec![receipt]))
        .await
        .unwrap();
    assert_eq!(result.applied, 1);
    assert_eq!(wallet.0.load(Ordering::SeqCst), 1);
    let Response::Status(r) = local.request(status).await.unwrap() else {
        panic!()
    };
    assert!(r.last_transport_error.is_none());
    local.finish().await.unwrap();
    assert!(store(&a, v).deferred_for(local_pk).unwrap().is_empty());
}

#[tokio::test]
async fn import_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let Pair {
        a,
        v,
        boot,
        join,
        commitments,
        id,
        kv,
    } = setup_pair(&tmp).await;
    let signed = |payload| {
        sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id: v,
                epoch: 0,
                seq_hint: 88,
                created_at_ms: 1,
                sender_sig_pk: id.sig_verifying_key_bytes(),
                payload,
            },
            &id.sig_signing_key(),
        )
        .unwrap()
    };
    let future = seal_frame(
        &signed(FramePayload::KexPayload {
            round: 1,
            multisig_info: "remote".into(),
        }),
        &kv,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let (stop, task) = start(&a).await;
    let root = &a.general.data_dir;
    // Force several bounded retry passes. The valid frame at the tail
    // must not be dropped because an earlier pass ran out of budget.
    let mut bomb = signed(FramePayload::KexPayload {
        round: 1,
        multisig_info: "x".repeat(3_990_000),
    });
    bomb.signature.0[0] ^= 1;
    let mut queue = (0..18)
        .map(|_| seal_frame(&bomb, &kv, &mut rand::rngs::OsRng).unwrap())
        .collect::<Vec<_>>();
    queue.push(future);
    let early = binary(v, queue);
    assert_eq!(import_bundle(root, v, &early).await.unwrap().deferred, 19);
    let good = binary(v, vec![join.clone()]);
    let mut over_budget =
        vec![seal_frame(&bomb, boot.k_bootstrap(), &mut rand::rngs::OsRng).unwrap(); 9];
    over_budget.push(join.clone());
    assert_eq!(
        import_bundle(root, v, &binary(v, over_budget))
            .await
            .unwrap()
            .rejected,
        10
    );
    assert!(
        import_bundle(root, v, &good[..good.len() - 1])
            .await
            .is_err()
    );
    assert!(
        import_bundle(root, v, &binary([0; 32], vec![join.clone()]))
            .await
            .is_err()
    );
    drop(stop);
    task.await.unwrap().unwrap();
    let db = store(&a, v);
    let state = db.load_fsm_snapshot().unwrap().unwrap();
    assert!(state.members.is_empty());
    assert_eq!(db.deferred_for(state.local_keys.sig_pk).unwrap().len(), 19);
    drop(db);
    let (stop, task) = start(&a).await;
    let mut budget = 4096;
    let mut bad = unseal_bounded(&join, &v, boot.k_bootstrap(), &mut budget).unwrap();
    bad.signature.0[0] ^= 1;
    let invalid = seal_frame(&bad, boot.k_bootstrap(), &mut rand::rngs::OsRng).unwrap();
    let FramePayload::OfflineJoin {
        ref mut join_auth_mac,
        ..
    } = bad.payload
    else {
        panic!()
    };
    join_auth_mac[0] ^= 1;
    let forged = seal_frame(
        &signed(bad.payload),
        boot.k_bootstrap(),
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let mut corrupted = join.clone();
    corrupted[4] ^= 1;
    let mixed = binary(v, vec![forged, join, invalid, corrupted]);
    let result = import_bundle(root, v, &mixed).await.unwrap();
    assert_eq!(
        result,
        ImportReport {
            applied: 1,
            rejected: 3,
            ..Default::default()
        }
    );
    assert_eq!(import_bundle(root, v, &good).await.unwrap().duplicate, 1);
    tokio::time::sleep(Duration::from_millis(600)).await;
    drop(stop);
    task.await.unwrap().unwrap();
    let db = store(&a, v);
    let state = db.load_fsm_snapshot().unwrap().unwrap();
    assert!(db.deferred_for(state.local_keys.sig_pk).unwrap().is_empty());
    assert_eq!(
        state.pending_future_frames[&id.sig_verifying_key_bytes()].len(),
        1
    );
    drop(db);

    // Reopen after the complete upload, lose the result, then replay.
    let wallet = Wallet::default();
    let local = LocalSession::start(a.clone(), wallet.clone(), SystemClock)
        .await
        .unwrap();
    local.import_bundle(v, &commitments).await.unwrap();
    local.finish().await.unwrap();
    assert_eq!(wallet.0.load(Ordering::SeqCst), 2);
    let local = LocalSession::start(a, wallet.clone(), SystemClock)
        .await
        .unwrap();
    assert_eq!(
        local.import_bundle(v, &commitments).await.unwrap().applied,
        0
    );
    local.finish().await.unwrap();
    assert_eq!(wallet.0.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn export_batches() {
    let temp = tempfile::tempdir().unwrap();
    let root = &temp.path().join("a");
    let cfg = config(root);
    let v = initialize(&cfg).await.vault_id;
    let db = store(&cfg, v);
    let peer = [7; 32];
    let mut batch = TransitionBatch::default();
    for i in 0..257u32 {
        batch.delivery.push(DeliveryOp::Retain {
            peer,
            msg_id: *blake3::hash(&i.to_le_bytes()).as_bytes(),
            sealed_frame: vec![i as u8; 4096],
        });
    }
    db.commit_transition(&batch).unwrap();
    let expected = db.pending_for(peer, 256).unwrap();
    drop(db);
    let (stop, task) = start(&cfg).await;
    let (mut stream, ready) = begin(
        root,
        json!({"kind":"begin_export","vault_id":v,"peer":peer}),
    )
    .await;
    let reply = exchange(
        &mut stream,
        json!({"kind":"read","token":ready["token"],"offset":0}),
    )
    .await;
    assert_eq!(reply["data"].as_array().unwrap().len(), 131072);
    drop(stream);
    let data = export_bundle(root, v, peer).await.unwrap();
    let decoded = decode(&data).unwrap();
    assert_eq!(decoded.frames.len(), 256);
    assert!(decoded.frames == expected);
    assert!(data == export_bundle(root, v, peer).await.unwrap());
    assert_eq!(import_bundle(root, v, &data).await.unwrap().rejected, 255);
    drop(stop);
    task.await.unwrap().unwrap();
}

#[test]
fn failed_decompression_is_charged() {
    let id = MemberIdentity::from_master_secret([1; 32]);
    let mut frame = sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id: [1; 32],
            epoch: 0,
            seq_hint: 1,
            created_at_ms: 1,
            sender_sig_pk: id.sig_verifying_key_bytes(),
            payload: FramePayload::KexPayload {
                round: 1,
                multisig_info: "x".repeat(3_999_999),
            },
        },
        &id.sig_signing_key(),
    )
    .unwrap();
    frame.signature.0[0] ^= 1;
    let bytes = seal_frame(&frame, &[9; 32], &mut rand::rngs::OsRng).unwrap();
    let mut budget = 32 * 1024 * 1024;
    let cost = canonical_cbor(&frame).unwrap().len();
    for _ in 0..8 {
        let before = budget;
        assert!(unseal_bounded(&bytes, &[1; 32], &[9; 32], &mut budget).is_err());
        assert_eq!(budget, before - cost);
    }
    assert!(unseal_bounded(&bytes, &[1; 32], &[9; 32], &mut budget).is_err());
    assert_eq!(budget, 0);
}
