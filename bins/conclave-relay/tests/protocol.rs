#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use conclave_relay::{Mailbox, RelayServerConfig, serve, serve_with_config};
use futures_util::{SinkExt as _, StreamExt as _};
use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::filter::Filter;
use nostr::key::Keys;
use nostr::message::{ClientMessage, RelayMessage, SubscriptionId};
use nostr::types::Timestamp;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after unix epoch")
        .as_secs()
}

fn make_gift_wrap(
    recipient: &Keys,
    created_at: u64,
    content: &str,
    expiration: Option<u64>,
) -> Event {
    let ephemeral = Keys::generate();
    let mut tags = vec![Tag::public_key(recipient.public_key())];
    if let Some(exp) = expiration {
        tags.push(Tag::parse(["expiration", &exp.to_string()]).unwrap());
    }
    EventBuilder::new(Kind::GiftWrap, content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize(&ephemeral)
        .unwrap()
}

async fn start_relay() -> (
    SocketAddr,
    Arc<Mailbox>,
    tempfile::TempDir,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), conclave_relay::RelayError>>,
) {
    let dir = tempdir().unwrap();
    let db_dir = dir.path().join("relay-db");
    let mailbox = Arc::new(Mailbox::open(&db_dir, 64 * 1024 * 1024).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = tokio::spawn(serve(listener, Arc::clone(&mailbox), shutdown_rx));
    (addr, mailbox, dir, shutdown_tx, handle)
}

async fn connect_ws(
    addr: SocketAddr,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let url = format!("ws://{addr}");
    let (ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    ws
}

async fn recv_relay_msg(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    timeout_dur: Duration,
) -> RelayMessage<'static> {
    let frame = tokio::time::timeout(timeout_dur, ws.next())
        .await
        .expect("timed out waiting for relay message")
        .expect("websocket stream ended unexpectedly")
        .expect("websocket read error");
    let Message::Text(txt) = frame else {
        panic!("expected text frame from relay, got {frame:?}");
    };
    serde_json::from_str::<RelayMessage<'static>>(txt.as_str()).unwrap()
}

#[tokio::test]
async fn protocol_replay() {
    let (addr, mailbox, _dir, shutdown_tx, server_handle) = start_relay().await;
    let now = now_secs();
    let alice = Keys::generate();
    let bob = Keys::generate();

    let mut pub_ws = connect_ws(addr).await;

    // 1. EVENT -> OK only after commit to durable Mailbox; invalid events get OK false.
    let invalid_kind = {
        let eph = Keys::generate();
        EventBuilder::new(Kind::TextNote, "nope")
            .tags([Tag::public_key(alice.public_key())])
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&eph)
            .unwrap()
    };
    let invalid_id = invalid_kind.id;
    pub_ws
        .send(Message::Text(
            ClientMessage::event(invalid_kind).as_json().into(),
        ))
        .await
        .unwrap();
    match recv_relay_msg(&mut pub_ws, Duration::from_secs(2)).await {
        RelayMessage::Ok {
            event_id,
            status,
            message,
        } => {
            assert_eq!(event_id, invalid_id);
            assert!(!status);
            assert!(!message.is_empty());
        }
        other => panic!("expected OK false for invalid kind, got {other:?}"),
    }
    assert_eq!(mailbox.len().unwrap(), 0);

    // Publish 3 historical events for Alice and 1 for Bob.
    let ev_old = make_gift_wrap(&alice, now - 300, "old-alice", None);
    let ev_mid = make_gift_wrap(&alice, now - 100, "mid-alice", None);
    let ev_new = make_gift_wrap(&alice, now - 20, "new-alice", None);
    let ev_bob = make_gift_wrap(&bob, now - 10, "bob-msg", None);

    for ev in [&ev_old, &ev_mid, &ev_new, &ev_bob] {
        pub_ws
            .send(Message::Text(
                ClientMessage::event(ev.clone()).as_json().into(),
            ))
            .await
            .unwrap();
        match recv_relay_msg(&mut pub_ws, Duration::from_secs(2)).await {
            RelayMessage::Ok {
                event_id, status, ..
            } => {
                assert_eq!(event_id, ev.id);
                assert!(status);
            }
            other => panic!("expected OK true, got {other:?}"),
        }
    }
    // Committed immediately when OK returned.
    assert_eq!(mailbox.len().unwrap(), 4);
    assert_eq!(
        mailbox
            .query(alice.public_key().to_bytes(), 0, now)
            .unwrap()
            .len(),
        3
    );

    // Duplicate EVENT is idempotent (returns OK true, does not duplicate).
    pub_ws
        .send(Message::Text(
            ClientMessage::event(ev_new.clone()).as_json().into(),
        ))
        .await
        .unwrap();
    match recv_relay_msg(&mut pub_ws, Duration::from_secs(2)).await {
        RelayMessage::Ok {
            event_id, status, ..
        } => {
            assert_eq!(event_id, ev_new.id);
            assert!(status);
        }
        other => panic!("expected OK true for duplicate, got {other:?}"),
    }
    assert_eq!(mailbox.len().unwrap(), 4);

    // 2. REQ with kinds=[1059], #p=[alice], since=(now - 150) -> replays mid & new, then exactly one EOSE.
    let mut sub_ws = connect_ws(addr).await;
    let sub_id = SubscriptionId::new("alice-sub");
    let filter = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(alice.public_key())
        .since(Timestamp::from_secs(now - 150));
    sub_ws
        .send(Message::Text(
            ClientMessage::req(sub_id.clone(), vec![filter])
                .as_json()
                .into(),
        ))
        .await
        .unwrap();

    let mut replayed = Vec::new();
    let mut eose_count = 0usize;
    loop {
        match recv_relay_msg(&mut sub_ws, Duration::from_secs(2)).await {
            RelayMessage::Event {
                subscription_id,
                event,
            } => {
                assert_eq!(subscription_id.as_ref(), &sub_id);
                replayed.push(event.id);
            }
            RelayMessage::EndOfStoredEvents(sid) => {
                assert_eq!(sid.as_ref(), &sub_id);
                eose_count += 1;
                break;
            }
            other => panic!("unexpected message during replay: {other:?}"),
        }
    }
    assert_eq!(eose_count, 1);
    assert_eq!(replayed, vec![ev_mid.id, ev_new.id]);

    // Ensure no second EOSE arrives.
    let extra = tokio::time::timeout(Duration::from_millis(120), sub_ws.next()).await;
    assert!(extra.is_err(), "expected no extra EOSE or stray events");

    // 3. Concurrent live arrival: matching event arrives once, non-matching events are filtered.
    let ev_live_bob = make_gift_wrap(&bob, now, "live-bob", None);
    let ev_live_stale = make_gift_wrap(&alice, now - 500, "live-stale", None);
    let ev_live_alice = make_gift_wrap(&alice, now, "live-alice", None);
    for ev in [&ev_live_bob, &ev_live_stale, &ev_live_alice] {
        pub_ws
            .send(Message::Text(
                ClientMessage::event(ev.clone()).as_json().into(),
            ))
            .await
            .unwrap();
        match recv_relay_msg(&mut pub_ws, Duration::from_secs(2)).await {
            RelayMessage::Ok { status, .. } => assert!(status),
            other => panic!("expected OK, got {other:?}"),
        }
    }

    match recv_relay_msg(&mut sub_ws, Duration::from_secs(2)).await {
        RelayMessage::Event {
            subscription_id,
            event,
        } => {
            assert_eq!(subscription_id.as_ref(), &sub_id);
            assert_eq!(event.id, ev_live_alice.id);
        }
        other => panic!("expected live alice event, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(120), sub_ws.next())
            .await
            .is_err(),
        "expected only matching live event and no duplicates/EOSE"
    );

    // Concurrent overlap test: publish while issuing a fresh REQ and verify every matching event arrives once + one EOSE.
    let overlap_sub = SubscriptionId::new("overlap-sub");
    let overlap_filter = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(alice.public_key())
        .since(Timestamp::from_secs(now - 5));
    let overlap_events: Vec<Event> = (0..12)
        .map(|i| make_gift_wrap(&alice, now + 1, &format!("overlap-{i}"), None))
        .collect();
    let expected_overlap_ids: HashSet<_> = overlap_events.iter().map(|e| e.id).collect();

    let pub_fut = async {
        for ev in &overlap_events {
            pub_ws
                .send(Message::Text(
                    ClientMessage::event(ev.clone()).as_json().into(),
                ))
                .await
                .unwrap();
            match recv_relay_msg(&mut pub_ws, Duration::from_secs(2)).await {
                RelayMessage::Ok { status, .. } => assert!(status),
                other => panic!("expected OK, got {other:?}"),
            }
        }
    };
    let req_fut = async {
        sub_ws
            .send(Message::Text(
                ClientMessage::req(overlap_sub.clone(), vec![overlap_filter])
                    .as_json()
                    .into(),
            ))
            .await
            .unwrap();
    };
    tokio::join!(pub_fut, req_fut);

    let mut seen_overlap = Vec::new();
    let mut overlap_eose = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if overlap_eose == 1
            && seen_overlap
                .iter()
                .filter(|id| expected_overlap_ids.contains(id))
                .count()
                == expected_overlap_ids.len()
        {
            break;
        }
        if let Ok(Some(Ok(Message::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(250), sub_ws.next()).await
        {
            let msg: RelayMessage<'static> = serde_json::from_str(txt.as_str()).unwrap();
            match msg {
                RelayMessage::Event {
                    subscription_id,
                    event,
                } if subscription_id.as_ref() == &overlap_sub => {
                    seen_overlap.push(event.id);
                }
                RelayMessage::EndOfStoredEvents(sid) if sid.as_ref() == &overlap_sub => {
                    overlap_eose += 1;
                }
                RelayMessage::Event { .. } => {
                    // Also arrives on `alice-sub`
                }
                other => panic!("unexpected msg during overlap: {other:?}"),
            }
        }
    }
    assert_eq!(overlap_eose, 1);
    let unique_overlap: HashSet<_> = seen_overlap.iter().copied().collect();
    assert_eq!(unique_overlap.len(), seen_overlap.len(), "duplicate overlap event");
    for id in &expected_overlap_ids {
        assert!(unique_overlap.contains(id), "missing overlap event {id}");
    }

    // 4. CLOSE stops delivery for closed subscription while leaving socket usable.
    sub_ws
        .send(Message::Text(
            ClientMessage::close(sub_id.clone()).as_json().into(),
        ))
        .await
        .unwrap();
    sub_ws
        .send(Message::Text(
            ClientMessage::close(overlap_sub.clone()).as_json().into(),
        ))
        .await
        .unwrap();
    // Drain any pre-CLOSE events queued on `alice-sub` while `overlap-sub` finished.
    while let Ok(Some(Ok(Message::Text(_)))) =
        tokio::time::timeout(Duration::from_millis(80), sub_ws.next()).await
    {}

    let post_close = make_gift_wrap(&alice, now + 2, "after-close", None);
    pub_ws
        .send(Message::Text(
            ClientMessage::event(post_close).as_json().into(),
        ))
        .await
        .unwrap();
    match recv_relay_msg(&mut pub_ws, Duration::from_secs(2)).await {
        RelayMessage::Ok { status, .. } => assert!(status),
        other => panic!("expected OK, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(150), sub_ws.next())
            .await
            .is_err(),
        "closed subscription must not receive post-CLOSE events"
    );

    let _ = pub_ws.close(None).await;
    let _ = sub_ws.close(None).await;
    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn protocol_nip40_periodic_prune() {
    let dir = tempdir().unwrap();
    let db_dir = dir.path().join("relay-prune-db");
    let mailbox = Arc::new(Mailbox::open(&db_dir, 16 * 1024 * 1024).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let cfg = RelayServerConfig::default().with_prune_interval(Duration::from_millis(50));
    let handle = tokio::spawn(serve_with_config(
        listener,
        Arc::clone(&mailbox),
        cfg,
        shutdown_rx,
    ));

    let alice = Keys::generate();
    let now = now_secs();
    let short_lived = make_gift_wrap(&alice, now, "ephemeral", Some(now + 1));
    let durable = make_gift_wrap(&alice, now, "durable", Some(now + 3600));

    let mut ws = connect_ws(addr).await;
    for ev in [&short_lived, &durable] {
        ws.send(Message::Text(ClientMessage::event(ev.clone()).as_json().into()))
            .await
            .unwrap();
        match recv_relay_msg(&mut ws, Duration::from_secs(2)).await {
            RelayMessage::Ok { status, .. } => assert!(status),
            other => panic!("expected OK, got {other:?}"),
        }
    }
    assert_eq!(mailbox.len().unwrap(), 2);

    // Wait for expiration + periodic NIP-40 prune sweep.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if mailbox.len().unwrap() == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "periodic NIP-40 prune did not remove expired event"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let remaining = mailbox.query(alice.public_key().to_bytes(), 0, now + 5).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, durable.id);

    let _ = ws.close(None).await;
    let _ = shutdown_tx.send(());
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn protocol_limits() {
    let (addr, _mailbox, _dir, shutdown_tx, server_handle) = start_relay().await;
    let now = now_secs();
    let alice = Keys::generate();

    // 1. NIP-11 HTTP discovery on same TCP listener.
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nAccept: application/nostr+json\r\nConnection: close\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();
        let mut raw = Vec::new();
        tcp.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "headers: {headers}");
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/nostr+json"),
            "headers: {headers}"
        );
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            json["limitation"]["max_message_length"].as_u64(),
            Some(8 * 1024 * 1024)
        );
        let nips: Vec<u64> = json["supported_nips"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect();
        assert_eq!(nips, vec![1, 11, 40, 59]);
    }

    // 2. Malformed commands return NOTICE without breaking connection.
    let mut cmd_ws = connect_ws(addr).await;
    for bad in [
        "not-valid-json",
        r#"["UNKNOWN","arg"]"#,
        r#"["REQ","sub1"]"#,
        r#"["REQ","sub2",{"kinds":[1059]}]"#,
    ] {
        cmd_ws.send(Message::Text(bad.into())).await.unwrap();
        match recv_relay_msg(&mut cmd_ws, Duration::from_secs(2)).await {
            RelayMessage::Notice(msg) => assert!(!msg.is_empty()),
            RelayMessage::Closed { message, .. } => assert!(!message.is_empty()),
            other => panic!("expected NOTICE/CLOSED for malformed '{bad}', got {other:?}"),
        }
    }
    // Connection remains usable after NOTICE.
    let good_ev = make_gift_wrap(&alice, now, "after-malformed", None);
    cmd_ws
        .send(Message::Text(
            ClientMessage::event(good_ev.clone()).as_json().into(),
        ))
        .await
        .unwrap();
    match recv_relay_msg(&mut cmd_ws, Duration::from_secs(2)).await {
        RelayMessage::Ok {
            event_id, status, ..
        } => {
            assert_eq!(event_id, good_ev.id);
            assert!(status);
        }
        other => panic!("expected OK after NOTICE, got {other:?}"),
    }

    // 3. Fragmented WebSocket message exceeding 8 MiB is rejected cleanly.
    {
        let mut frag_ws = connect_ws(addr).await;
        let chunk_len = 1024 * 1024; // 1 MiB per fragment
        let chunk = vec![b'a'; chunk_len];
        for i in 0..9 {
            let opcode = if i == 0 {
                OpCode::Data(Data::Text)
            } else {
                OpCode::Data(Data::Continue)
            };
            let is_fin = i == 8;
            let frame = Frame::message(chunk.clone(), opcode, is_fin);
            if frag_ws.send(Message::Frame(frame)).await.is_err() {
                break;
            }
        }
        // Server must close or error cleanly without crashing.
        let mut closed_or_err = false;
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < wait_deadline {
            match tokio::time::timeout(Duration::from_millis(500), frag_ws.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                    closed_or_err = true;
                    break;
                }
                Ok(Some(Ok(_))) => {}
                Err(_) => break,
            }
        }
        assert!(closed_or_err, "oversized fragmented WS message must be rejected/closed");
    }

    // 4. Bounded slow reader: stalls reading -> disconnected cleanly; healthy reader unaffected.
    let mut healthy_ws = connect_ws(addr).await;
    let healthy_sub = SubscriptionId::new("healthy");
    let sub_filter = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(alice.public_key())
        .since(Timestamp::from_secs(now + 1));
    healthy_ws
        .send(Message::Text(
            ClientMessage::req(healthy_sub.clone(), vec![sub_filter.clone()])
                .as_json()
                .into(),
        ))
        .await
        .unwrap();
    match recv_relay_msg(&mut healthy_ws, Duration::from_secs(2)).await {
        RelayMessage::EndOfStoredEvents(sid) => assert_eq!(sid.as_ref(), &healthy_sub),
        other => panic!("expected EOSE on healthy sub, got {other:?}"),
    }

    // Connect slow reader and subscribe, read EOSE, then stop draining.
    let mut slow_ws = connect_ws(addr).await;
    let slow_sub = SubscriptionId::new("slow");
    slow_ws
        .send(Message::Text(
            ClientMessage::req(slow_sub.clone(), vec![sub_filter])
                .as_json()
                .into(),
        ))
        .await
        .unwrap();
    match recv_relay_msg(&mut slow_ws, Duration::from_secs(2)).await {
        RelayMessage::EndOfStoredEvents(sid) => assert_eq!(sid.as_ref(), &slow_sub),
        other => panic!("expected EOSE on slow sub, got {other:?}"),
    }

    // Flood 140 events of 64 KiB (~9 MiB) while draining `healthy_ws` and NOT draining `slow_ws`.
    let big_payload = "x".repeat(64 * 1024);
    let total_burst = 140usize;
    let mut published_ids = Vec::with_capacity(total_burst);

    let healthy_drain = tokio::spawn(async move {
        let mut received = Vec::new();
        while received.len() < total_burst {
            let msg = recv_relay_msg(&mut healthy_ws, Duration::from_secs(10)).await;
            if let RelayMessage::Event { event, .. } = msg {
                received.push(event.id);
            }
        }
        (healthy_ws, received)
    });

    for i in 0..total_burst {
        let ev = make_gift_wrap(&alice, now + 10 + i as u64, &big_payload, None);
        published_ids.push(ev.id);
        cmd_ws
            .send(Message::Text(ClientMessage::event(ev).as_json().into()))
            .await
            .unwrap();
        match recv_relay_msg(&mut cmd_ws, Duration::from_secs(5)).await {
            RelayMessage::Ok { status, .. } => assert!(status),
            other => panic!("expected OK during burst, got {other:?}"),
        }
    }

    let (mut healthy_ws, healthy_received) = healthy_drain.await.unwrap();
    assert_eq!(healthy_received.len(), total_burst);
    assert_eq!(healthy_received, published_ids);

    // Now drain `slow_ws`: it must hit Close/EOF/Error before receiving all `total_burst` events!
    let mut slow_received = 0usize;
    let mut slow_disconnected = false;
    let slow_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < slow_deadline {
        match tokio::time::timeout(Duration::from_millis(500), slow_ws.next()).await {
            Ok(Some(Ok(Message::Text(_)))) => {
                slow_received += 1;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                slow_disconnected = true;
                break;
            }
            Ok(Some(Ok(_))) => {}
            Err(_) => break,
        }
    }
    assert!(
        slow_disconnected && slow_received < total_burst,
        "slow reader should be evicted before receiving all {total_burst} events (got {slow_received}, disconnected={slow_disconnected})"
    );

    let _ = cmd_ws.close(None).await;
    let _ = healthy_ws.close(None).await;
    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().unwrap();
}
