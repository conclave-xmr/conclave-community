#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use conclave_core::types::{ConclaveFrame, FramePayload, UnsignedConclaveFrame};
use conclave_crypto::frame::{seal_frame, sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_transport::chunks::wrap_frame_for_limit;
use conclave_transport::giftwrap::{MailboxKeys, WrapOptions};
use conclave_transport::nostr_mailbox::{
    DEFAULT_RECONNECT_BACKOFF_MS, NostrTransport, RelayConfig, RelayEvent, WATERMARK_LOOKBACK_SECS,
};
use conclave_transport::subscription::{
    DEFAULT_INBOUND_CHANNEL_CAPACITY, compute_reconnect_delay_with_rng,
};
use conclave_transport::tor::{RoutePolicy, TransportStatus};
use conclave_transport::traits::{
    MailboxSubscription, OutboundEnvelope, Transport, TransportError,
};
use futures_util::{SinkExt as _, StreamExt as _};
use nostr::event::Event;
use nostr::message::{ClientMessage, RelayMessage};
use rand::SeedableRng;
use rand::rngs::StdRng;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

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
    let bootstrap = RoomBootstrapSecrets::from_seed([0x11; 32]);
    let sender_id = MemberIdentity::from_master_secret([0x22; 32]);

    let mut raw = vec![0u8; raw_hex_bytes / 2];
    rand::RngCore::fill_bytes(&mut rng, &mut raw);
    let info_hex = hex::encode(&raw);
    let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();

    let unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id: bootstrap.vault_id(),
        epoch: 3,
        seq_hint,
        created_at_ms: 1_700_000_000_000 + seq_hint,
        sender_sig_pk: sender_id.sig_verifying_key_bytes(),
        payload: FramePayload::SyncInfo {
            wallet_height: 42_000 + seq_hint,
            info_hash,
            info_hex,
        },
    };
    let signed = sign_frame(unsigned, &sender_id.sig_signing_key()).unwrap();
    let sealed = seal_frame(&signed, bootstrap.k_bootstrap(), &mut rng).unwrap();
    (bootstrap, sender_id, sealed, signed)
}

#[derive(Clone, Debug)]
enum PublishBehavior {
    Normal,
    RejectChunkAt { index: usize, reason: String },
    WrongOkIdAt { index: usize },
    DuplicateFirstThenDropChunkAt { drop_index: usize },
    SilentMissingChunkAt { missing_index: usize },
    DuplicateFirstThenNormal,
    CloseImmediately,
}

#[derive(Clone, Debug)]
struct RecordedReq {
    kinds: Vec<u16>,
    p_tags: Vec<String>,
    since: Option<u64>,
}

#[derive(Clone, Debug)]
struct RecordedEventFrame {
    raw_ws_bytes: usize,
    event: Event,
}

#[derive(Clone)]
struct RelayBehavior {
    max_message_length: Option<usize>,
    publish: PublishBehavior,
    replay_plan: Arc<Mutex<Vec<ConnScript>>>,
    conn_counter: Arc<AtomicUsize>,
}

#[derive(Clone, Debug)]
struct ConnScript {
    events: Vec<Event>,
    send_eose: bool,
    disconnect_after_events: Option<usize>,
}

struct FakeRelay {
    url: Url,
    stored_events: Arc<Mutex<Vec<RecordedEventFrame>>>,
    reqs: Arc<Mutex<Vec<RecordedReq>>>,
    behavior: Arc<Mutex<RelayBehavior>>,
    shutdown: Arc<Notify>,
    _task: tokio::task::JoinHandle<()>,
}

impl FakeRelay {
    async fn start(max_message_length: Option<usize>, publish: PublishBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let url = Url::parse(&format!("ws://{addr}")).unwrap();

        let stored_events = Arc::new(Mutex::new(Vec::new()));
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let behavior = Arc::new(Mutex::new(RelayBehavior {
            max_message_length,
            publish,
            replay_plan: Arc::new(Mutex::new(Vec::new())),
            conn_counter: Arc::new(AtomicUsize::new(0)),
        }));
        let shutdown = Arc::new(Notify::new());

        let stored_bg = Arc::clone(&stored_events);
        let reqs_bg = Arc::clone(&reqs);
        let behavior_bg = Arc::clone(&behavior);
        let shutdown_bg = Arc::clone(&shutdown);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_bg.notified() => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _)) = accept_res else {
                            break;
                        };
                        let stored = Arc::clone(&stored_bg);
                        let reqs = Arc::clone(&reqs_bg);
                        let behavior = Arc::clone(&behavior_bg);
                        tokio::spawn(async move {
                            handle_relay_conn(stream, stored, reqs, behavior).await;
                        });
                    }
                }
            }
        });

        Self {
            url,
            stored_events,
            reqs,
            behavior,
            shutdown,
            _task: task,
        }
    }

    fn set_publish_behavior(&self, publish: PublishBehavior) {
        self.behavior.lock().unwrap().publish = publish;
    }

    fn set_scripts(&self, scripts: Vec<ConnScript>) {
        let guard = self.behavior.lock().unwrap();
        guard.conn_counter.store(0, Ordering::SeqCst);
        *guard.replay_plan.lock().unwrap() = scripts;
    }

    fn stored_events(&self) -> Vec<RecordedEventFrame> {
        self.stored_events.lock().unwrap().clone()
    }

    fn reqs(&self) -> Vec<RecordedReq> {
        self.reqs.lock().unwrap().clone()
    }

    fn clear_stored(&self) {
        self.stored_events.lock().unwrap().clear();
    }

    fn clear_reqs(&self) {
        self.reqs.lock().unwrap().clear();
    }
}

impl Drop for FakeRelay {
    fn drop(&mut self) {
        self.shutdown.notify_waiters();
    }
}

async fn handle_relay_conn(
    mut stream: TcpStream,
    stored_events: Arc<Mutex<Vec<RecordedEventFrame>>>,
    reqs: Arc<Mutex<Vec<RecordedReq>>>,
    behavior: Arc<Mutex<RelayBehavior>>,
) {
    let mut peek_buf = [0u8; 2048];
    let n = match stream.peek(&mut peek_buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let head = String::from_utf8_lossy(&peek_buf[..n]).to_ascii_lowercase();

    if !head.contains("upgrade: websocket") {
        let max_len = behavior.lock().unwrap().max_message_length;
        let body = match max_len {
            Some(limit) => format!(r#"{{"limitation":{{"max_message_length":{limit}}}}}"#),
            None => "{}".to_string(),
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return;
    }

    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };

    let mut received_event_idx = 0usize;

    while let Some(Ok(msg)) = ws.next().await {
        let Message::Text(txt) = msg else {
            if matches!(msg, Message::Close(_)) {
                let _ = ws.close(None).await;
                break;
            }
            continue;
        };
        let raw_len = txt.len();
        let Ok(client_msg) = ClientMessage::from_json(txt.as_str()) else {
            continue;
        };

        match client_msg {
            ClientMessage::Event(event) => {
                let event = event.into_owned();
                let publish_mode = behavior.lock().unwrap().publish.clone();
                let idx = received_event_idx;
                received_event_idx += 1;

                match publish_mode {
                    PublishBehavior::Normal => {
                        let id = event.id;
                        stored_events.lock().unwrap().push(RecordedEventFrame {
                            raw_ws_bytes: raw_len,
                            event,
                        });
                        let ok = RelayMessage::ok(id, true, "");
                        let _ = ws.send(Message::Text(ok.as_json().into())).await;
                    }
                    PublishBehavior::RejectChunkAt { index, reason } => {
                        let id = event.id;
                        if idx == index {
                            let ok = RelayMessage::ok(id, false, reason);
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        } else {
                            let ok = RelayMessage::ok(id, true, "");
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        }
                    }
                    PublishBehavior::WrongOkIdAt { index } => {
                        let id = if idx == index {
                            nostr::event::EventId::from_byte_array([0xDE; 32])
                        } else {
                            event.id
                        };
                        let ok = RelayMessage::ok(id, true, "");
                        let _ = ws.send(Message::Text(ok.as_json().into())).await;
                    }
                    PublishBehavior::DuplicateFirstThenDropChunkAt { drop_index } => {
                        let id = event.id;
                        if idx == 0 {
                            let ok = RelayMessage::ok(id, true, "");
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        } else if idx == drop_index {
                            let _ = ws.close(None).await;
                            break;
                        } else {
                            let ok = RelayMessage::ok(id, true, "");
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        }
                    }
                    PublishBehavior::SilentMissingChunkAt { missing_index } => {
                        if idx != missing_index {
                            let ok = RelayMessage::ok(event.id, true, "");
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        }
                    }
                    PublishBehavior::DuplicateFirstThenNormal => {
                        let id = event.id;
                        stored_events.lock().unwrap().push(RecordedEventFrame {
                            raw_ws_bytes: raw_len,
                            event,
                        });
                        let ok = RelayMessage::ok(id, true, "");
                        let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        if idx == 0 {
                            let _ = ws.send(Message::Text(ok.as_json().into())).await;
                        }
                    }
                    PublishBehavior::CloseImmediately => {
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            }
            ClientMessage::Req {
                subscription_id,
                filters,
            } => {
                for filter in &filters {
                    let kinds: Vec<u16> = filter
                        .kinds
                        .as_ref()
                        .map(|k| k.iter().map(|kind| kind.as_u16()).collect())
                        .unwrap_or_default();
                    let p_tags: Vec<String> = filter
                        .generic_tags
                        .iter()
                        .filter(|(tag, _)| tag.as_str() == "p")
                        .flat_map(|(_, vals)| vals.iter().cloned())
                        .collect();
                    reqs.lock().unwrap().push(RecordedReq {
                        kinds,
                        p_tags,
                        since: filter.since.map(|t| t.as_secs()),
                    });
                }

                let script_opt = {
                    let guard = behavior.lock().unwrap();
                    let plan = guard.replay_plan.lock().unwrap();
                    if plan.is_empty() {
                        None
                    } else {
                        let c = guard.conn_counter.fetch_add(1, Ordering::SeqCst);
                        Some(plan.get(c).cloned().unwrap_or_else(|| plan.last().unwrap().clone()))
                    }
                };

                let sub_id = subscription_id.into_owned();
                if let Some(script) = script_opt {
                    let mut sent = 0usize;
                    let mut dropped = false;
                    for ev in script.events {
                        let msg = RelayMessage::event(sub_id.clone(), ev);
                        if ws.send(Message::Text(msg.as_json().into())).await.is_err() {
                            dropped = true;
                            break;
                        }
                        sent += 1;
                        if let Some(limit) = script.disconnect_after_events {
                            if sent >= limit {
                                dropped = true;
                                break;
                            }
                        }
                    }
                    if dropped {
                        let _ = ws.close(None).await;
                        break;
                    }
                    if script.send_eose {
                        let eose = RelayMessage::eose(sub_id);
                        let _ = ws.send(Message::Text(eose.as_json().into())).await;
                    }
                } else {
                    let events: Vec<Event> = stored_events
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|rec| {
                            filters.iter().any(|f| {
                                let kind_ok = f
                                    .kinds
                                    .as_ref()
                                    .map(|ks| ks.contains(&rec.event.kind))
                                    .unwrap_or(true);
                                let p_ok = f
                                    .generic_tags
                                    .iter()
                                    .find(|(t, _)| t.as_str() == "p")
                                    .map(|(_, pks)| {
                                        rec.event.tags.iter().any(|tag| {
                                            tag.kind() == "p"
                                                && tag
                                                    .content()
                                                    .map(|c| pks.contains(c))
                                                    .unwrap_or(false)
                                        })
                                    })
                                    .unwrap_or(true);
                                let since_ok =
                                    f.since.map(|s| rec.event.created_at >= s).unwrap_or(true);
                                kind_ok && p_ok && since_ok
                            })
                        })
                        .map(|rec| rec.event.clone())
                        .collect();
                    for ev in events {
                        let msg = RelayMessage::event(sub_id.clone(), ev);
                        let _ = ws.send(Message::Text(msg.as_json().into())).await;
                    }
                    let eose = RelayMessage::eose(sub_id);
                    let _ = ws.send(Message::Text(eose.as_json().into())).await;
                }
            }
            ClientMessage::Close(_) => {
                let _ = ws.close(None).await;
                break;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn delivery_quorum() {
    let sender_keys = MailboxKeys::from_secret_bytes([0x41; 32]).unwrap();
    let recipient_keys = MailboxKeys::from_secret_bytes([0x42; 32]).unwrap();

    let relay_a = FakeRelay::start(Some(262_144), PublishBehavior::Normal).await;
    let relay_b = FakeRelay::start(Some(20_480), PublishBehavior::Normal).await;
    let relay_c = FakeRelay::start(Some(131_072), PublishBehavior::Normal).await;

    // Config validation: reject empty relays, 0 quorum, > distinct relays, and duplicate URL quorum.
    assert!(
        NostrTransport::new(
            RelayConfig::new(vec![]),
            sender_keys.clone(),
            RoutePolicy::disabled(),
        )
        .is_err()
    );
    assert!(
        NostrTransport::new(
            RelayConfig::new(vec![relay_a.url.clone()]).with_quorum(0),
            sender_keys.clone(),
            RoutePolicy::disabled(),
        )
        .is_err()
    );
    assert!(
        NostrTransport::new(
            RelayConfig::new(vec![relay_a.url.clone(), relay_b.url.clone()]).with_quorum(3),
            sender_keys.clone(),
            RoutePolicy::disabled(),
        )
        .is_err()
    );
    assert!(
        NostrTransport::new(
            RelayConfig::new(vec![relay_a.url.clone(), relay_a.url.clone()]).with_quorum(2),
            sender_keys.clone(),
            RoutePolicy::disabled(),
        )
        .is_err()
    );

    // Default quorum rules: min(2, distinct_relays).
    assert_eq!(
        RelayConfig::new(vec![relay_a.url.clone()])
            .effective_quorum()
            .unwrap(),
        1
    );
    assert_eq!(
        RelayConfig::new(vec![relay_a.url.clone(), relay_b.url.clone()])
            .effective_quorum()
            .unwrap(),
        2
    );
    assert_eq!(
        RelayConfig::new(vec![
            relay_a.url.clone(),
            relay_b.url.clone(),
            relay_c.url.clone(),
        ])
        .effective_quorum()
        .unwrap(),
        2
    );

    // Two relays with different size limits (256 KiB vs 20 KiB) & offline recipient:
    // publish must fan out ONE consistent chunk layout sized for the stricter relay (20 KiB).
    let (bootstrap, _sender_id, sealed_frame, original_frame) =
        make_sealed_frame(0x5EED_8001, 110_000, 1);
    assert!(sealed_frame.len() > 45_000);

    let sender_transport = NostrTransport::new(
        RelayConfig::new(vec![relay_a.url.clone(), relay_b.url.clone()])
            .with_publish_timeout(Duration::from_secs(3)),
        sender_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    assert_eq!(sender_transport.status(), TransportStatus::Ready);

    let receipt = sender_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .expect("offline recipient publish should succeed once quorum relays ACK all chunks");

    assert_eq!(receipt.acked_relays, 2);

    let stored_a = relay_a.stored_events();
    let stored_b = relay_b.stored_events();
    assert!(
        stored_a.len() >= 3,
        "expected multi-chunk fanout due to 20 KiB relay limit, got {} chunks",
        stored_a.len()
    );
    assert_eq!(stored_a.len(), stored_b.len());
    assert_eq!(receipt.outer_event_id, stored_a[0].event.id.to_bytes());

    // Exact same outer event IDs across relays and every frame fits within 20 KiB limit.
    let ids_a: Vec<[u8; 32]> = stored_a.iter().map(|r| r.event.id.to_bytes()).collect();
    let ids_b: Vec<[u8; 32]> = stored_b.iter().map(|r| r.event.id.to_bytes()).collect();
    assert_eq!(ids_a, ids_b);
    for rec in stored_a.iter().chain(stored_b.iter()) {
        assert!(
            rec.raw_ws_bytes <= 20_480,
            "chunk frame {} bytes exceeded 20 KiB limit",
            rec.raw_ws_bytes
        );
    }

    // Bring previously offline recipient online and catch up from both relays.
    let mut rx_transport = NostrTransport::new(
        RelayConfig::new(vec![relay_a.url.clone(), relay_b.url.clone()])
            .with_reconnect_backoff_ms(50),
        recipient_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let mut events_rx = rx_transport.take_events().unwrap();
    assert!(rx_transport.take_events().is_none());

    let mut inbound = rx_transport
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            since_unix_secs: 0,
        }])
        .await
        .unwrap();

    let delivered = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
        .await
        .expect("timed out waiting for offline recipient catchup")
        .expect("inbound stream closed unexpectedly");
    assert_eq!(delivered.recipient_nostr_pk, recipient_keys.pubkey());
    assert_eq!(delivered.sealed_frame, sealed_frame);
    let unsealed =
        unseal_frame(&delivered.sealed_frame, &bootstrap.vault_id(), bootstrap.k_bootstrap())
            .unwrap();
    verify_frame(&unsealed).unwrap();
    assert_eq!(unsealed, original_frame);

    // Ensure no second duplicate emission arrives.
    assert!(
        tokio::time::timeout(Duration::from_millis(150), inbound.recv())
            .await
            .is_err()
    );
    // Drain at least one EOSE control event.
    let mut got_eose = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), events_rx.recv()).await {
        if let RelayEvent::Eose { mailbox_pk, .. } = ev {
            assert_eq!(mailbox_pk, recipient_keys.pubkey());
            got_eose = true;
            break;
        }
    }
    assert!(got_eose);
    drop(rx_transport);

    // Fault injection 1: False OK (`status = false`) on chunk 1 on relay B -> quorum 2 must fail.
    relay_a.set_publish_behavior(PublishBehavior::Normal);
    relay_b.set_publish_behavior(PublishBehavior::RejectChunkAt {
        index: 1,
        reason: "blocked: false ok".into(),
    });
    let err = sender_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QuorumNotMet {
            acked: 1,
            required: 2
        }
    ));

    // Fault injection 2: Wrong event ID in OK on relay B -> quorum 2 must fail.
    relay_b.set_publish_behavior(PublishBehavior::WrongOkIdAt { index: 1 });
    let err = sender_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QuorumNotMet {
            acked: 1,
            required: 2
        }
    ));

    // Fault injection 3: Duplicate ACKs for chunk 0 + missing chunk 1 on relay B,
    // while relay A sends duplicate ACK for chunk 0 + ACKs all remaining chunks.
    relay_a.set_publish_behavior(PublishBehavior::DuplicateFirstThenNormal);
    relay_b.set_publish_behavior(PublishBehavior::DuplicateFirstThenDropChunkAt { drop_index: 1 });
    let err = sender_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QuorumNotMet {
            acked: 1,
            required: 2
        }
    ));

    // Even with quorum=1 on a single relay, duplicate ACK for chunk 0 cannot cover missing chunk 1.
    let single_transport = NostrTransport::new(
        RelayConfig::new(vec![relay_b.url.clone()])
            .with_quorum(1)
            .with_publish_timeout(Duration::from_secs(2)),
        sender_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let err = single_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QuorumNotMet {
            acked: 0,
            required: 1
        }
    ));

    // 3 relays with default quorum 2: relay B drops, relay A & C ACK all parts -> succeeds with 2.
    relay_a.set_publish_behavior(PublishBehavior::Normal);
    relay_b.set_publish_behavior(PublishBehavior::CloseImmediately);
    relay_c.set_publish_behavior(PublishBehavior::Normal);
    let three_transport = NostrTransport::new(
        RelayConfig::new(vec![
            relay_a.url.clone(),
            relay_b.url.clone(),
            relay_c.url.clone(),
        ])
        .with_publish_timeout(Duration::from_secs(3)),
        sender_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let receipt = three_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap();
    assert_eq!(receipt.acked_relays, 2);

    // Fault injection 4: Silent missing chunk (no OK, no close) on relay B times out -> QuorumNotMet.
    relay_b.set_publish_behavior(PublishBehavior::SilentMissingChunkAt { missing_index: 1 });
    let timeout_transport = NostrTransport::new(
        RelayConfig::new(vec![relay_a.url.clone(), relay_b.url.clone()])
            .with_publish_timeout(Duration::from_millis(250)),
        sender_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let err = timeout_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QuorumNotMet {
            acked: 1,
            required: 2
        }
    ));

    // Unrepresentably tiny relay limit on 1 of 3 relays (400 B) is excluded when quorum (2)
    // can still be satisfied by the remaining relays (relay A & C).
    let tiny_relay = FakeRelay::start(Some(400), PublishBehavior::Normal).await;
    relay_a.set_publish_behavior(PublishBehavior::Normal);
    relay_c.set_publish_behavior(PublishBehavior::Normal);
    let mixed_limit_transport = NostrTransport::new(
        RelayConfig::new(vec![
            relay_a.url.clone(),
            tiny_relay.url.clone(),
            relay_c.url.clone(),
        ])
        .with_publish_timeout(Duration::from_secs(2)),
        sender_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let receipt = mixed_limit_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame: sealed_frame.clone(),
        })
        .await
        .unwrap();
    assert_eq!(receipt.acked_relays, 2);
    assert!(tiny_relay.stored_events().is_empty());

    // Fail-closed TorRequired against closed SOCKS5 proxy: must return TorUnreachable,
    // transition status to OfflineTorUnreachable, and make zero direct connections to relay.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused_proxy_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    relay_a.clear_stored();
    relay_a.clear_reqs();
    let proxy_url = Url::parse(&format!("socks5h://{unused_proxy_addr}")).unwrap();
    let tor_transport = NostrTransport::new(
        RelayConfig::new(vec![relay_a.url.clone()])
            .with_quorum(1)
            .with_reconnect_backoff_ms(50),
        sender_keys,
        RoutePolicy::required_with_proxy(proxy_url, "vault-delivery").unwrap(),
    )
    .unwrap();
    let err = tor_transport
        .publish(OutboundEnvelope {
            recipient_nostr_pk: recipient_keys.pubkey(),
            sealed_frame,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::TorUnreachable(_)));
    assert_eq!(tor_transport.status(), TransportStatus::OfflineTorUnreachable);
    assert!(relay_a.stored_events().is_empty());

    // Subscribe under fail-closed TorRequired against closed SOCKS5 proxy must also emit
    // Disconnected, maintain OfflineTorUnreachable, and make zero direct connections.
    let mut tor_rx_transport = NostrTransport::new(
        RelayConfig::new(vec![relay_a.url.clone()])
            .with_quorum(1)
            .with_reconnect_backoff_ms(50),
        recipient_keys.clone(),
        RoutePolicy::required_with_proxy(
            Url::parse(&format!("socks5h://{unused_proxy_addr}")).unwrap(),
            "vault-delivery-rx",
        )
        .unwrap(),
    )
    .unwrap();
    let mut tor_ctrl = tor_rx_transport.take_events().unwrap();
    let _tor_inbound = tor_rx_transport
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            since_unix_secs: 0,
        }])
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(2), tor_ctrl.recv())
        .await
        .expect("expected Disconnected event under unreachable Tor proxy")
        .unwrap();
    assert!(matches!(ev, RelayEvent::Disconnected { .. }));
    assert_eq!(tor_rx_transport.status(), TransportStatus::OfflineTorUnreachable);
    assert!(relay_a.reqs().is_empty());
}

#[tokio::test]
async fn delivery_reconnect() {
    assert_eq!(DEFAULT_RECONNECT_BACKOFF_MS, 1_500);
    assert_eq!(WATERMARK_LOOKBACK_SECS, 180_000);
    const { assert!(DEFAULT_INBOUND_CHANNEL_CAPACITY >= 64) };

    // Deterministic check of jittered exponential backoff starting at 1500 ms.
    let mut rng = StdRng::seed_from_u64(0xBADC_0FFE);
    let d0 = compute_reconnect_delay_with_rng(1_500, 60_000, 0, &mut rng);
    let d1 = compute_reconnect_delay_with_rng(1_500, 60_000, 1, &mut rng);
    let d2 = compute_reconnect_delay_with_rng(1_500, 60_000, 2, &mut rng);
    let d6 = compute_reconnect_delay_with_rng(1_500, 60_000, 6, &mut rng);
    assert!(d0 >= Duration::from_millis(1_500) && d0 <= Duration::from_millis(1_875));
    assert!(d1 >= Duration::from_millis(3_000) && d1 <= Duration::from_millis(3_750));
    assert!(d2 >= Duration::from_millis(6_000) && d2 <= Duration::from_millis(7_500));
    assert!(d6 >= Duration::from_millis(60_000) && d6 <= Duration::from_millis(75_000));

    let sender_keys = MailboxKeys::from_secret_bytes([0x51; 32]).unwrap();
    let recipient_keys = MailboxKeys::from_secret_bytes([0x52; 32]).unwrap();
    let now = current_unix_secs();

    let (_bootstrap, _sender_id, sealed_frame_1, _) = make_sealed_frame(0x5EED_9001, 100_000, 10);
    let gifts_1 = wrap_frame_for_limit(
        &sender_keys,
        recipient_keys.pubkey(),
        &sealed_frame_1,
        24_576,
        now,
        WrapOptions::default(),
    )
    .unwrap();
    assert!(gifts_1.len() >= 3);
    let events_1: Vec<Event> = gifts_1.iter().map(|g| g.clone().into_event()).collect();

    // Part A: Disconnect mid-bundle before EOSE with default 1500 ms backoff, then reconnect and complete.
    let relay = FakeRelay::start(Some(65_536), PublishBehavior::Normal).await;
    relay.set_scripts(vec![
        // Connection 0: deliver only chunk 0 and disconnect BEFORE chunk 1 and BEFORE EOSE.
        ConnScript {
            events: events_1.clone(),
            send_eose: false,
            disconnect_after_events: Some(1),
        },
        // Connection 1 (after >= 1500 ms backoff): replay all chunks and send EOSE.
        ConnScript {
            events: events_1.clone(),
            send_eose: true,
            disconnect_after_events: None,
        },
    ]);

    let default_cfg = RelayConfig::new(vec![relay.url.clone()]);
    assert_eq!(default_cfg.reconnect_backoff_ms, 1_500);
    let mut transport =
        NostrTransport::new(default_cfg, recipient_keys.clone(), RoutePolicy::disabled()).unwrap();
    let mut ctrl = transport.take_events().unwrap();
    let mut inbound = transport
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            since_unix_secs: 0,
        }])
        .await
        .unwrap();

    // Must see Disconnected first and observe durable watermark stays None.
    let disconnected_at = loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), ctrl.recv())
            .await
            .expect("expected Disconnected event")
            .unwrap();
        if let RelayEvent::Disconnected { relay: r, .. } = ev {
            assert_eq!(r, relay.url.as_str());
            break Instant::now();
        }
    };
    assert_eq!(
        transport.durable_watermark(relay.url.as_str(), recipient_keys.pubkey()),
        None
    );

    // Wait for Reconnected event and verify >= 1500 ms backoff elapsed.
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(4), ctrl.recv())
            .await
            .expect("expected Reconnected event")
            .unwrap();
        if let RelayEvent::Reconnected { relay: r } = ev {
            assert_eq!(r, relay.url.as_str());
            assert!(
                disconnected_at.elapsed() >= Duration::from_millis(1_450),
                "expected >= 1500 ms backoff before reconnect, got {:?}",
                disconnected_at.elapsed()
            );
            break;
        }
    }

    // Complete bundle arrives once on InboundStream.
    let env_1 = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
        .await
        .expect("timed out waiting for completed bundle after reconnect")
        .unwrap();
    assert_eq!(env_1.sealed_frame, sealed_frame_1);
    assert!(transport.outer_duplicates_filtered() >= 1);

    // EOSE arrives with real receive time and safe_cursor_unix_secs = Some(..),
    // but durable_watermark STILL holds until confirm_delivery commits env_1!
    let eose_ts = loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), ctrl.recv())
            .await
            .expect("expected EOSE event")
            .unwrap();
        if let RelayEvent::Eose {
            relay: r,
            mailbox_pk,
            received_at_unix_secs,
            safe_cursor_unix_secs,
        } = ev
        {
            assert_eq!(r, relay.url.as_str());
            assert_eq!(mailbox_pk, recipient_keys.pubkey());
            assert!(received_at_unix_secs >= now);
            assert_eq!(safe_cursor_unix_secs, Some(received_at_unix_secs));
            break received_at_unix_secs;
        }
    };
    assert_eq!(
        transport.durable_watermark(relay.url.as_str(), recipient_keys.pubkey()),
        None,
        "durable watermark must wait until preceding delivery commits"
    );

    let commit_1 = transport.confirm_delivery(env_1.recipient_nostr_pk, env_1.outer_event_id);
    assert_eq!(commit_1.completed_outer_ids.len(), events_1.len());
    assert_eq!(
        transport.durable_watermark(relay.url.as_str(), recipient_keys.pubkey()),
        Some(eose_ts)
    );
    drop(transport);

    // Part B: Crash/restart when EOSE arrived while a bundle was INCOMPLETE (no partial dedup markers!).
    let (_b2, _s2, sealed_frame_2, _) = make_sealed_frame(0x5EED_9002, 100_000, 20);
    let gifts_2 = wrap_frame_for_limit(
        &sender_keys,
        recipient_keys.pubkey(),
        &sealed_frame_2,
        24_576,
        now,
        WrapOptions::default(),
    )
    .unwrap();
    let events_2: Vec<Event> = gifts_2.iter().map(|g| g.clone().into_event()).collect();
    assert!(events_2.len() >= 3);

    relay.clear_reqs();
    relay.set_scripts(vec![ConnScript {
        // Relay sends ONLY chunk 0 and then EOSE (bundle incomplete!).
        events: vec![events_2[0].clone()],
        send_eose: true,
        disconnect_after_events: None,
    }]);

    let mut crashed_transport = NostrTransport::new(
        RelayConfig::new(vec![relay.url.clone()]).with_reconnect_backoff_ms(50),
        recipient_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let mut crashed_ctrl = crashed_transport.take_events().unwrap();
    let mut crashed_inbound = crashed_transport
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            // Value < 180_000 tests saturating 50h subtraction -> since == 0.
            since_unix_secs: 100_000,
        }])
        .await
        .unwrap();

    loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), crashed_ctrl.recv())
            .await
            .expect("expected EOSE on partial bundle")
            .unwrap();
        if let RelayEvent::Eose {
            safe_cursor_unix_secs,
            ..
        } = ev
        {
            assert_eq!(
                safe_cursor_unix_secs, None,
                "EOSE with incomplete chunk bundle must NOT expose safe cursor"
            );
            break;
        }
    }
    assert_eq!(
        crashed_transport.durable_watermark(relay.url.as_str(), recipient_keys.pubkey()),
        None
    );
    assert!(crashed_transport.pending_incomplete_bundles(recipient_keys.pubkey()) == 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(120), crashed_inbound.recv())
            .await
            .is_err()
    );
    // Verify REQ sent saturating subtraction (100_000 - 180_000 == 0).
    let reqs = relay.reqs();
    assert_eq!(reqs[0].kinds, vec![1059]);
    assert_eq!(reqs[0].p_tags, vec![hex::encode(recipient_keys.pubkey())]);
    assert_eq!(reqs[0].since, Some(0));

    // Crash/drop first transport before rest of bundle arrives.
    drop(crashed_transport);

    // Restart with the unchanged durable watermark (100_000) and full bundle available.
    relay.clear_reqs();
    relay.set_scripts(vec![ConnScript {
        events: events_2.clone(),
        send_eose: true,
        disconnect_after_events: None,
    }]);

    let mut restarted = NostrTransport::new(
        RelayConfig::new(vec![relay.url.clone()]).with_reconnect_backoff_ms(50),
        recipient_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let mut restarted_ctrl = restarted.take_events().unwrap();
    let mut restarted_inbound = restarted
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            since_unix_secs: 100_000,
        }])
        .await
        .unwrap();

    let env_2 = tokio::time::timeout(Duration::from_secs(3), restarted_inbound.recv())
        .await
        .expect("partial bundle replay on restart must complete")
        .unwrap();
    assert_eq!(env_2.sealed_frame, sealed_frame_2);
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), restarted_ctrl.recv())
            .await
            .expect("expected EOSE after restart")
            .unwrap();
        if let RelayEvent::Eose {
            safe_cursor_unix_secs,
            ..
        } = ev
        {
            assert!(safe_cursor_unix_secs.is_some());
            break;
        }
    }
    let commit_2 = restarted.confirm_delivery(env_2.recipient_nostr_pk, env_2.outer_event_id);
    assert_eq!(commit_2.completed_outer_ids.len(), events_2.len());
    assert!(
        restarted
            .durable_watermark(relay.url.as_str(), recipient_keys.pubkey())
            .is_some()
    );
    drop(restarted);

    // Part C: Restart with durable watermark W > 180_000, verify 50h subtraction,
    // pre-decryption dedup of replayed overlap events, and cross-relay reordered chunk assembly.
    let relay_2 = FakeRelay::start(Some(65_536), PublishBehavior::Normal).await;
    let (_b3, _s3, sealed_frame_3, _) = make_sealed_frame(0x5EED_9003, 100_000, 30);
    let gifts_3 = wrap_frame_for_limit(
        &sender_keys,
        recipient_keys.pubkey(),
        &sealed_frame_3,
        24_576,
        now,
        WrapOptions::default(),
    )
    .unwrap();
    let events_3: Vec<Event> = gifts_3.iter().map(|g| g.clone().into_event()).collect();
    assert!(events_3.len() >= 3);

    // Relay 1 replays all old events_2 + out-of-order chunk subset of events_3.
    let mut r1_events = events_2.clone();
    r1_events.push(events_3[events_3.len() - 1].clone());
    r1_events.push(events_3[0].clone());
    relay.clear_reqs();
    relay.set_scripts(vec![ConnScript {
        events: r1_events,
        send_eose: true,
        disconnect_after_events: None,
    }]);

    // Relay 2 sends all middle chunks + duplicate chunk 0 + old events_2.
    let mut r2_events = events_2.clone();
    for ev in &events_3[..events_3.len() - 1] {
        r2_events.push(ev.clone());
    }
    relay_2.set_scripts(vec![ConnScript {
        events: r2_events,
        send_eose: true,
        disconnect_after_events: None,
    }]);

    let durable_watermark = 1_700_200_000u64;
    let transport_3 = NostrTransport::new(
        RelayConfig::new(vec![relay.url.clone(), relay_2.url.clone()])
            .with_reconnect_backoff_ms(50),
        recipient_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    transport_3.seed_seen_outer_events(commit_2.completed_outer_ids);

    let mut inbound_3 = transport_3
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            since_unix_secs: durable_watermark,
        }])
        .await
        .unwrap();

    let env_3 = tokio::time::timeout(Duration::from_secs(3), inbound_3.recv())
        .await
        .expect("cross-relay reordered delivery should complete")
        .unwrap();
    assert_eq!(env_3.sealed_frame, sealed_frame_3);

    // Wait briefly to let both relays finish replaying duplicates; only ONE delivery must arrive.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), inbound_3.recv())
            .await
            .is_err(),
        "duplicate outer events across overlap window & multiple relays must produce only one delivery"
    );
    assert!(
        transport_3.outer_duplicates_filtered() >= events_2.len() as u64,
        "expected seeded overlap events to be filtered before decryption"
    );

    // Verify both relays received REQ with exact 50h lookback: durable_watermark - 180_000.
    let expected_since = durable_watermark - 180_000;
    for req_list in [relay.reqs(), relay_2.reqs()] {
        assert!(!req_list.is_empty());
        assert_eq!(req_list[0].kinds, vec![1059]);
        assert_eq!(req_list[0].p_tags, vec![hex::encode(recipient_keys.pubkey())]);
        assert_eq!(req_list[0].since, Some(expected_since));
    }

    drop(transport_3);

    // Part D: Bounded queue backpressure — flood > DEFAULT_INBOUND_CHANNEL_CAPACITY small messages
    // while consumer is paused, then drain all without loss or EOSE overtaking deliveries.
    let total_burst = DEFAULT_INBOUND_CHANNEL_CAPACITY + 20;
    let mut burst_events = Vec::with_capacity(total_burst);
    let (_bb, _sb, small_sealed, _) = make_sealed_frame(0x5EED_9999, 64, 1);
    for _ in 0..total_burst {
        let g = wrap_frame_for_limit(
            &sender_keys,
            recipient_keys.pubkey(),
            &small_sealed,
            65_536,
            now,
            WrapOptions::default(),
        )
        .unwrap();
        burst_events.push(g.into_iter().next().unwrap().into_event());
    }
    relay.set_scripts(vec![ConnScript {
        events: burst_events,
        send_eose: true,
        disconnect_after_events: None,
    }]);
    let mut bp_transport = NostrTransport::new(
        RelayConfig::new(vec![relay.url.clone()]).with_reconnect_backoff_ms(50),
        recipient_keys.clone(),
        RoutePolicy::disabled(),
    )
    .unwrap();
    let mut bp_ctrl = bp_transport.take_events().unwrap();
    let mut bp_inbound = bp_transport
        .subscribe_mailboxes(vec![MailboxSubscription {
            mailbox_pk: recipient_keys.pubkey(),
            since_unix_secs: 0,
        }])
        .await
        .unwrap();

    // Pause reading InboundStream briefly; EOSE must wait behind backpressured channel sends.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), bp_ctrl.recv())
            .await
            .is_err(),
        "EOSE must not bypass backpressured inbound delivery queue"
    );

    let mut drained = 0usize;
    while drained < total_burst {
        let _ = tokio::time::timeout(Duration::from_secs(3), bp_inbound.recv())
            .await
            .expect("backpressured queue should drain completely")
            .unwrap();
        drained += 1;
    }
    assert_eq!(drained, total_burst);

    // Now EOSE arrives cleanly after all preceding deliveries were queued.
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), bp_ctrl.recv())
            .await
            .expect("EOSE should follow once inbound queue drains")
            .unwrap();
        if matches!(ev, RelayEvent::Eose { .. }) {
            break;
        }
    }

    drop(bp_transport);
    relay.clear_stored();
    relay_2.clear_stored();
}
