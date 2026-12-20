#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use conclave_core::types::{ConclaveFrame, FramePayload, UnsignedConclaveFrame};
use conclave_crypto::frame::{seal_frame, sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_transport::discovery::fetch_relay_limits;
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::nostr_mailbox::{NostrTransport, RelayConfig, RelayEvent};
use conclave_transport::tor::{RoutePolicy, TorDialer};
use conclave_transport::traits::{MailboxSubscription, OutboundEnvelope, Transport};
use rand::SeedableRng;
use rand::rngs::StdRng;
use url::Url;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct RelayProcess {
    child: Child,
    addr: SocketAddr,
}

impl RelayProcess {
    fn spawn(
        bin: &Path,
        listen: &str,
        data_dir: &Path,
        max_bytes: Option<u64>,
        max_message_bytes: Option<usize>,
    ) -> Self {
        let mut cmd = Command::new(bin);
        cmd.arg("--listen")
            .arg(listen)
            .arg("--data-dir")
            .arg(data_dir);
        if let Some(bytes) = max_bytes {
            cmd.arg("--max-bytes").arg(bytes.to_string());
        }
        if let Some(msg_bytes) = max_message_bytes {
            cmd.arg("--max-message-bytes").arg(msg_bytes.to_string());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());

        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin.display()));
        let stdout = child.stdout.take().expect("relay stdout must be piped");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let read = match reader.read_line(&mut line) {
                Ok(n) => n,
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("failed to read conclave-relay stdout: {err}");
                }
            };
            if read == 0 {
                let _ = child.wait();
                panic!("conclave-relay exited before printing listening address");
            }
            if let Some(addr_str) = line.trim().strip_prefix("listening on ") {
                let addr: SocketAddr = match addr_str.parse() {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("invalid listening address '{addr_str}': {e}");
                    }
                };
                return Self { child, addr };
            }
        }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("ws://{}", self.addr)).unwrap()
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs()
}

fn make_sealed_frame(
    seed: u64,
    raw_hex_bytes: usize,
    seq_hint: u64,
) -> (RoomBootstrapSecrets, MemberIdentity, Vec<u8>, ConclaveFrame) {
    let mut rng = StdRng::seed_from_u64(seed);
    let bootstrap = RoomBootstrapSecrets::from_seed([0x31; 32]);
    let sender_id = MemberIdentity::from_master_secret([0x42; 32]);

    let mut raw = vec![0u8; raw_hex_bytes / 2];
    rand::RngCore::fill_bytes(&mut rng, &mut raw);
    let info_hex = hex::encode(&raw);
    let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();

    let unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id: bootstrap.vault_id(),
        epoch: 1,
        seq_hint,
        created_at_ms: 1_700_000_000_000 + seq_hint,
        sender_sig_pk: sender_id.sig_verifying_key_bytes(),
        payload: FramePayload::SyncInfo {
            wallet_height: 100 + seq_hint,
            info_hash,
            info_hex,
        },
    };
    let signed = sign_frame(unsigned, &sender_id.sig_signing_key()).unwrap();
    let sealed = seal_frame(&signed, bootstrap.k_bootstrap(), &mut rng).unwrap();
    (bootstrap, sender_id, sealed, signed)
}

async fn wait_for_eose(
    events_rx: &mut tokio::sync::mpsc::Receiver<RelayEvent>,
    timeout_dur: Duration,
) -> u64 {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(RelayEvent::Eose {
            received_at_unix_secs,
            ..
        })) = tokio::time::timeout(rem, events_rx.recv()).await
        {
            return received_at_unix_secs;
        }
    }
    panic!("timed out waiting for EOSE");
}

async fn wait_for_reconnect_eose(
    events_rx: &mut tokio::sync::mpsc::Receiver<RelayEvent>,
    timeout_dur: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut saw_reconnect = false;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(ev)) = tokio::time::timeout(rem, events_rx.recv()).await {
            match ev {
                RelayEvent::Reconnected { .. } => {
                    saw_reconnect = true;
                }
                RelayEvent::Eose { .. } if saw_reconnect => {
                    return;
                }
                _ => {}
            }
        }
    }
    panic!("timed out waiting for Reconnected + EOSE (saw_reconnect={saw_reconnect})");
}

#[tokio::test]
#[ignore = "requires built conclave-relay binary via CONCLAVE_RELAY_BIN"]
async fn local_relay_end_to_end() {
    let bin_path = std::env::var_os("CONCLAVE_RELAY_BIN")
        .map(PathBuf::from)
        .expect("CONCLAVE_RELAY_BIN must be set to the compiled conclave-relay binary path");
    assert!(
        bin_path.is_file(),
        "CONCLAVE_RELAY_BIN does not exist: {}",
        bin_path.display()
    );

    let root = PrivateTempDir::new("conclave-local-relay");
    let data_dir = root.path().join("relay-data");
    std::fs::create_dir_all(&data_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let relay = RelayProcess::spawn(&bin_path, "127.0.0.1:0", &data_dir, None, None);
    let addr = relay.addr;
    let relay_url = relay.url();

    // 1. NIP-11 discovery against live conclave-relay binary.
    let dialer = TorDialer::new(RoutePolicy::disabled()).unwrap();
    let limits = fetch_relay_limits(&dialer, &relay_url).await.unwrap();
    assert!(limits.from_nip11);
    assert_eq!(limits.max_message_length, 8 * 1024 * 1024);

    let sender_keys = MailboxKeys::from_secret_bytes([0x51; 32]).unwrap();
    let receiver_keys = MailboxKeys::from_secret_bytes([0x52; 32]).unwrap();
    let cfg = RelayConfig::new(vec![relay_url.clone()])
        .with_quorum(1)
        .with_reconnect_backoff_ms(100)
        .with_max_reconnect_backoff_ms(300)
        .with_publish_timeout(Duration::from_secs(5));

    let sender = NostrTransport::new(cfg.clone(), sender_keys, RoutePolicy::disabled()).unwrap();
    let mut receiver =
        NostrTransport::new(cfg.clone(), receiver_keys.clone(), RoutePolicy::disabled()).unwrap();
    let mut rx_events = receiver.take_events().unwrap();
    let mut inbound = receiver
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: receiver_keys.pubkey(),
            since_unix_secs: 0,
        }])
        .await
        .unwrap();

    let watermark_1 = wait_for_eose(&mut rx_events, Duration::from_secs(5)).await;

    // 2. Live delivery.
    let (bootstrap, sender_id, sealed_1, expected_1) = make_sealed_frame(1, 256, 1);
    let receipt_1 = sender
        .publish(OutboundEnvelope {
            recipient_nostr_pk: receiver_keys.pubkey(),
            sealed_frame: sealed_1,
        })
        .await
        .unwrap();
    assert_eq!(receipt_1.acked_relays, 1);

    let env_1 = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let frame_1 = unseal_frame(&env_1.sealed_frame, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
    verify_frame(&frame_1).unwrap();
    assert_eq!(frame_1.sender_sig_pk, sender_id.sig_verifying_key_bytes());
    assert_eq!(frame_1, expected_1);
    let commit_1 = receiver.confirm_delivery(env_1.recipient_nostr_pk, env_1.outer_event_id);
    assert!(!commit_1.completed_outer_ids.is_empty());

    // 3. Recipient disconnect + offline catchup from durable state.redb.
    drop(inbound);
    drop(rx_events);
    drop(receiver);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (_, _, sealed_2, expected_2) = make_sealed_frame(2, 256, 2);
    sender
        .publish(OutboundEnvelope {
            recipient_nostr_pk: receiver_keys.pubkey(),
            sealed_frame: sealed_2,
        })
        .await
        .unwrap();

    let mut receiver_2 =
        NostrTransport::new(cfg.clone(), receiver_keys.clone(), RoutePolicy::disabled()).unwrap();
    receiver_2.seed_seen_outer_events(commit_1.completed_outer_ids);
    let mut rx_events_2 = receiver_2.take_events().unwrap();
    let mut inbound_2 = receiver_2
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: receiver_keys.pubkey(),
            since_unix_secs: watermark_1,
        }])
        .await
        .unwrap();

    let env_2 = tokio::time::timeout(Duration::from_secs(5), inbound_2.recv())
        .await
        .unwrap()
        .unwrap();
    let frame_2 = unseal_frame(&env_2.sealed_frame, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
    verify_frame(&frame_2).unwrap();
    assert_eq!(frame_2.sender_sig_pk, sender_id.sig_verifying_key_bytes());
    assert_eq!(frame_2, expected_2);
    receiver_2.confirm_delivery(env_2.recipient_nostr_pk, env_2.outer_event_id);
    let _watermark_2 = wait_for_eose(&mut rx_events_2, Duration::from_secs(5)).await;

    // 4. Relay process restart on same address + data dir; receiver reconnects and receives new frame.
    relay.stop();
    let mut saw_disconnect = false;
    let dc_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < dc_deadline {
        if let Ok(Some(RelayEvent::Disconnected { .. })) =
            tokio::time::timeout(Duration::from_millis(300), rx_events_2.recv()).await
        {
            saw_disconnect = true;
            break;
        }
    }
    assert!(saw_disconnect, "receiver should observe relay disconnect");

    let listen_same = addr.to_string();
    let relay_2 = RelayProcess::spawn(&bin_path, &listen_same, &data_dir, None, None);
    wait_for_reconnect_eose(&mut rx_events_2, Duration::from_secs(5)).await;

    let (_, _, sealed_3, expected_3) = make_sealed_frame(3, 256, 3);
    sender
        .publish(OutboundEnvelope {
            recipient_nostr_pk: receiver_keys.pubkey(),
            sealed_frame: sealed_3,
        })
        .await
        .unwrap();

    let env_3 = tokio::time::timeout(Duration::from_secs(5), inbound_2.recv())
        .await
        .unwrap()
        .unwrap();
    let frame_3 = unseal_frame(&env_3.sealed_frame, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
    verify_frame(&frame_3).unwrap();
    assert_eq!(frame_3.sender_sig_pk, sender_id.sig_verifying_key_bytes());
    assert_eq!(frame_3, expected_3);
    receiver_2.confirm_delivery(env_3.recipient_nostr_pk, env_3.outer_event_id);

    drop(inbound_2);
    drop(rx_events_2);
    drop(receiver_2);
    drop(sender);
    relay_2.stop();

    // 5. Chunked multi-chunk delivery with small relay --max-message-bytes (32 KiB).
    let chunked_dir = root.path().join("relay-chunked-data");
    std::fs::create_dir_all(&chunked_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&chunked_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let relay_3 = RelayProcess::spawn(
        &bin_path,
        &listen_same,
        &chunked_dir,
        Some(16 * 1024 * 1024),
        Some(32 * 1024),
    );
    let limits_3 = fetch_relay_limits(&dialer, &relay_3.url()).await.unwrap();
    assert!(limits_3.from_nip11);
    assert_eq!(limits_3.max_message_length, 32 * 1024);

    let sender_chunked = NostrTransport::new(
        cfg.clone(),
        MailboxKeys::from_secret_bytes([0x61; 32]).unwrap(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let chunk_rx_keys = MailboxKeys::from_secret_bytes([0x62; 32]).unwrap();
    let mut receiver_chunked =
        NostrTransport::new(cfg, chunk_rx_keys.clone(), RoutePolicy::disabled()).unwrap();
    let mut rx_events_3 = receiver_chunked.take_events().unwrap();
    let mut inbound_3 = receiver_chunked
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: chunk_rx_keys.pubkey(),
            since_unix_secs: current_unix_secs().saturating_sub(60),
        }])
        .await
        .unwrap();
    let _ = wait_for_eose(&mut rx_events_3, Duration::from_secs(5)).await;

    // 131072 hex chars of random bytes (> 64 KiB binary, incompressible) forces multi-chunking under 32 KiB limit.
    let (_, _, sealed_big, expected_big) = make_sealed_frame(4, 131_072, 4);
    assert!(sealed_big.len() > 32 * 1024);
    let receipt_big = sender_chunked
        .publish(OutboundEnvelope {
            recipient_nostr_pk: chunk_rx_keys.pubkey(),
            sealed_frame: sealed_big,
        })
        .await
        .unwrap();
    assert_eq!(receipt_big.acked_relays, 1);

    let env_big = tokio::time::timeout(Duration::from_secs(10), inbound_3.recv())
        .await
        .unwrap()
        .unwrap();
    let frame_big = unseal_frame(&env_big.sealed_frame, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
    verify_frame(&frame_big).unwrap();
    assert_eq!(frame_big.sender_sig_pk, sender_id.sig_verifying_key_bytes());
    assert_eq!(frame_big, expected_big);
    let commit_big =
        receiver_chunked.confirm_delivery(env_big.recipient_nostr_pk, env_big.outer_event_id);
    assert!(
        commit_big.completed_outer_ids.len() > 1,
        "expected multi-chunk bundle, got {} chunk(s)",
        commit_big.completed_outer_ids.len()
    );

    relay_3.stop();
}
