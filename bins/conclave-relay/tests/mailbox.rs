#![allow(clippy::unwrap_used, clippy::expect_used)]

use conclave_relay::{DEFAULT_MAX_BYTES, MAX_EVENT_BYTES, Mailbox, RelayError};
use nostr::event::{Event, EventBuilder, EventId, FinalizeEvent, Kind, Tag};
use nostr::key::Keys;
use nostr::types::Timestamp;
use tempfile::tempdir;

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

#[test]
fn mailbox_policy() {
    assert_eq!(DEFAULT_MAX_BYTES, 512 * 1024 * 1024);
    assert_eq!(MAX_EVENT_BYTES, 8 * 1024 * 1024);

    let dir = tempdir().unwrap();
    let mailbox_dir = dir.path().join("relay-db");
    let mailbox = Mailbox::open(&mailbox_dir, 64 * 1024).unwrap();
    let now = 1_700_000_000_u64;
    let alice = Keys::generate();
    let bob = Keys::generate();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&mailbox_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let db_mode = std::fs::metadata(mailbox_dir.join("state.redb"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(db_mode, 0o600);
    }

    // 1. Reject non-1059 kind (even validly signed with valid p tag).
    let ephemeral = Keys::generate();
    let wrong_kind = EventBuilder::new(Kind::TextNote, "hello")
        .tags([Tag::public_key(alice.public_key())])
        .custom_created_at(Timestamp::from_secs(now))
        .finalize(&ephemeral)
        .unwrap();
    assert!(matches!(
        mailbox.accept(wrong_kind, now),
        Err(RelayError::InvalidEvent(_))
    ));

    // 2. Reject invalid signature.
    let valid_for_tamper = make_gift_wrap(&alice, now - 10, "opaque-ciphertext", None);
    let mut bad_sig_json: serde_json::Value =
        serde_json::from_str(&valid_for_tamper.as_json()).unwrap();
    let sig_hex = bad_sig_json["sig"].as_str().unwrap();
    let flipped_sig = if let Some(rest) = sig_hex.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &sig_hex[1..])
    };
    bad_sig_json["sig"] = serde_json::Value::String(flipped_sig);
    let bad_sig = Event::from_json(bad_sig_json.to_string()).unwrap();
    assert!(matches!(
        mailbox.accept(bad_sig, now),
        Err(RelayError::InvalidEvent(_))
    ));

    // 3. Reject wrong event ID (mutated id bytes).
    let mut bad_id = valid_for_tamper.clone();
    let mut id_bytes = bad_id.id.to_bytes();
    id_bytes[0] ^= 0xFF;
    bad_id.id = EventId::from_byte_array(id_bytes);
    assert!(matches!(
        mailbox.accept(bad_id, now),
        Err(RelayError::InvalidEvent(_))
    ));

    // 4. Reject missing p tag.
    let missing_p = EventBuilder::new(Kind::GiftWrap, "opaque")
        .custom_created_at(Timestamp::from_secs(now))
        .finalize(&ephemeral)
        .unwrap();
    assert!(matches!(
        mailbox.accept(missing_p, now),
        Err(RelayError::InvalidEvent(_))
    ));

    // 5. Reject multiple p tags.
    let multi_p = EventBuilder::new(Kind::GiftWrap, "opaque")
        .tags([
            Tag::public_key(alice.public_key()),
            Tag::public_key(bob.public_key()),
        ])
        .custom_created_at(Timestamp::from_secs(now))
        .finalize(&ephemeral)
        .unwrap();
    assert!(matches!(
        mailbox.accept(multi_p, now),
        Err(RelayError::InvalidEvent(_))
    ));

    // 6. Reject bad p tag (not hex, wrong length, invalid secp256k1 x-only pubkey).
    for bad_p_val in [
        "not-hex",
        "abcd",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let bad_p = EventBuilder::new(Kind::GiftWrap, "opaque")
            .tags([Tag::parse(["p", bad_p_val]).unwrap()])
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&ephemeral)
            .unwrap();
        assert!(
            matches!(mailbox.accept(bad_p, now), Err(RelayError::InvalidEvent(_))),
            "expected invalid p tag rejection for {bad_p_val}"
        );
    }

    // 7. Reject malformed / multiple / expired NIP-40 expiration tags.
    let bad_exp_tags = [
        vec![Tag::public_key(alice.public_key()), Tag::parse(["expiration", "not-a-num"]).unwrap()],
        vec![Tag::public_key(alice.public_key()), Tag::parse(["expiration", "-10"]).unwrap()],
        vec![Tag::public_key(alice.public_key()), Tag::parse(["expiration"]).unwrap()],
        vec![
            Tag::public_key(alice.public_key()),
            Tag::parse(["expiration", &(now + 100).to_string(), "extra"]).unwrap(),
        ],
        vec![
            Tag::public_key(alice.public_key()),
            Tag::parse(["expiration", &(now + 100).to_string()]).unwrap(),
            Tag::parse(["expiration", &(now + 200).to_string()]).unwrap(),
        ],
    ];
    for tags in bad_exp_tags {
        let ev = EventBuilder::new(Kind::GiftWrap, "opaque")
            .tags(tags)
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&ephemeral)
            .unwrap();
        assert!(matches!(
            mailbox.accept(ev, now),
            Err(RelayError::InvalidEvent(_))
        ));
    }

    // Already expired (expiration == now and expiration < now).
    let expired_eq = make_gift_wrap(&alice, now - 60, "opaque", Some(now));
    assert!(matches!(
        mailbox.accept(expired_eq, now),
        Err(RelayError::InvalidEvent(_))
    ));
    let expired_lt = make_gift_wrap(&alice, now - 60, "opaque", Some(now - 1));
    assert!(matches!(
        mailbox.accept(expired_lt, now),
        Err(RelayError::InvalidEvent(_))
    ));

    // 8. Accept valid opaque gift wraps (never decrypts content).
    let valid_no_exp = make_gift_wrap(&alice, now - 120, "totally-not-nip44-plaintext", None);
    let valid_with_exp = make_gift_wrap(&alice, now - 60, "opaque-2", Some(now + 3600));
    assert!(mailbox.accept(valid_no_exp.clone(), now).unwrap());
    assert!(mailbox.accept(valid_with_exp.clone(), now).unwrap());

    // 9. Refuse oversized insert BEFORE evicting existing entries.
    let huge_content = "x".repeat(70 * 1024);
    let oversized = make_gift_wrap(&alice, now, &huge_content, None);
    assert!(matches!(
        mailbox.accept(oversized, now),
        Err(RelayError::OversizedEvent { .. })
    ));
    let stored = mailbox
        .query(alice.public_key().to_bytes(), 0, now)
        .unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].id, valid_no_exp.id);
    assert_eq!(stored[1].id, valid_with_exp.id);

    // 10. Reject wider-than-0700 directory and wider-than-0600 file permissions on open.
    drop(mailbox);
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;
        let db_file = mailbox_dir.join("state.redb");
        std::fs::set_permissions(&db_file, Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Mailbox::open(&mailbox_dir, 64 * 1024),
            Err(RelayError::InsecurePermissions { .. })
        ));
        std::fs::set_permissions(&db_file, Permissions::from_mode(0o600)).unwrap();

        std::fs::set_permissions(&mailbox_dir, Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            Mailbox::open(&mailbox_dir, 64 * 1024),
            Err(RelayError::InsecurePermissions { .. })
        ));
    }
}

#[test]
fn mailbox_restart() {
    let dir = tempdir().unwrap();
    let mailbox_dir = dir.path().join("relay-restart");
    let now = 1_700_000_000_u64;
    let alice = Keys::generate();
    let bob = Keys::generate();
    let alice_pk = alice.public_key().to_bytes();
    let bob_pk = bob.public_key().to_bytes();

    // Small logical budget to test FIFO eviction by arrival sequence (not backdated created_at).
    // Each event JSON is ~650 bytes + ~270 index overhead (~920 bytes). Budget 2_400 fits 2 events, evicts 1 on 3rd.
    let budget = 2_400_u64;
    let ev_a = make_gift_wrap(&alice, now - 10, &"a".repeat(350), None);
    let ev_b_backdated = make_gift_wrap(&alice, now - 10_000, &"b".repeat(350), Some(now + 100));
    let ev_c = make_gift_wrap(&alice, now - 500, &"c".repeat(350), Some(now + 50));
    let ev_bob = make_gift_wrap(&bob, now - 20, &"d".repeat(100), Some(now + 10));

    {
        let mailbox = Mailbox::open(&mailbox_dir, budget).unwrap();
        // Duplicate check.
        assert!(mailbox.accept(ev_a.clone(), now).unwrap());
        assert!(!mailbox.accept(ev_a.clone(), now).unwrap());

        // Second arrival has MUCH OLDER created_at (backdated), third arrival forces eviction of 1st arrival (ev_a).
        assert!(mailbox.accept(ev_b_backdated.clone(), now).unwrap());
        assert!(mailbox.accept(ev_c.clone(), now).unwrap());

        let all_alice = mailbox.query(alice_pk, 0, now).unwrap();
        assert_eq!(all_alice.len(), 2);
        assert!(
            all_alice.iter().all(|e| e.id != ev_a.id),
            "oldest arrival ev_a must be evicted, not backdated ev_b"
        );
        assert_eq!(all_alice[0].id, ev_b_backdated.id);
        assert_eq!(all_alice[1].id, ev_c.id);
    }

    // Reopen and verify persistence, duplicate idempotency, inclusive `since`, expiry filtering, and prune.
    {
        let mailbox = Mailbox::open(&mailbox_dir, 64 * 1024).unwrap();
        assert!(!mailbox.accept(ev_c.clone(), now).unwrap());
        assert!(mailbox.accept(ev_bob.clone(), now).unwrap());

        // Inclusive `since`: ev_b_backdated has created_at = now - 10_000.
        let exact_since = mailbox.query(alice_pk, now - 10_000, now).unwrap();
        assert_eq!(exact_since.len(), 2);
        let after_b = mailbox.query(alice_pk, now - 9_999, now).unwrap();
        assert_eq!(after_b.len(), 1);
        assert_eq!(after_b[0].id, ev_c.id);

        // At now + 50: ev_c (exp = now + 50) and ev_bob (exp = now + 10) are expired and excluded from query.
        let active_alice = mailbox.query(alice_pk, 0, now + 50).unwrap();
        assert_eq!(active_alice.len(), 1);
        assert_eq!(active_alice[0].id, ev_b_backdated.id);
        let active_bob = mailbox.query(bob_pk, 0, now + 50).unwrap();
        assert!(active_bob.is_empty());

        // Prune at now + 50 removes ev_bob and ev_c (2 events).
        let pruned = mailbox.prune(now + 50).unwrap();
        assert_eq!(pruned, 2);
        assert_eq!(mailbox.prune(now + 50).unwrap(), 0);
    }

    // Reopen again and verify indices remain consistent after prune.
    {
        let mailbox = Mailbox::open(&mailbox_dir, 64 * 1024).unwrap();
        assert_eq!(mailbox.prune(now + 50).unwrap(), 0);
        let remaining_alice = mailbox.query(alice_pk, 0, now + 50).unwrap();
        assert_eq!(remaining_alice.len(), 1);
        assert_eq!(remaining_alice[0].id, ev_b_backdated.id);
        assert!(mailbox.query(bob_pk, 0, now + 50).unwrap().is_empty());

        // Prune remaining expiring event at now + 100.
        assert_eq!(mailbox.prune(now + 100).unwrap(), 1);
        assert!(mailbox.query(alice_pk, 0, now + 100).unwrap().is_empty());
    }
}

#[test]
fn mailbox_disk_budget_under_churn() {
    let dir = tempdir().unwrap();
    let mailbox_dir = dir.path().join("relay-churn");
    let max_bytes = 4 * 1024 * 1024_u64; // 4 MiB disk cap (above redb's ~1.3 MiB minimum file floor)
    let mailbox = Mailbox::open(&mailbox_dir, max_bytes).unwrap();

    let now = 1_700_000_000_u64;
    let alice = Keys::generate();
    let bob = Keys::generate();
    let alice_pk = alice.public_key().to_bytes();

    // Pump 450 events of ~32 KiB each (~14.4 MiB total churn > 3.5x the 4 MiB disk budget).
    let mut last_alice_ids = Vec::new();
    for i in 0_u64..450 {
        let recipient = if i % 3 == 0 { &bob } else { &alice };
        let payload = format!("msg-{i:04}-{}", "z".repeat(32 * 1024));
        let exp = if i % 5 == 0 { Some(now + 100 + i) } else { None };
        let backdate = (i % 7) * 3600;
        let ev = make_gift_wrap(recipient, now - backdate, &payload, exp);
        if i >= 440 && i % 3 != 0 {
            last_alice_ids.push(ev.id);
        }
        assert!(mailbox.accept(ev, now + (i / 10)).unwrap());
        if i % 50 == 49 {
            let _ = mailbox.prune(now + 120);
        }
        let disk_size = std::fs::metadata(mailbox_dir.join("state.redb"))
            .unwrap()
            .len();
        assert!(
            disk_size <= max_bytes,
            "state.redb on disk ({disk_size} bytes) exceeded budget ({max_bytes} bytes) at step {i}"
        );
    }

    // Refuse an oversized event that would exceed the usable budget BEFORE evicting existing entries.
    let pre_oversized_count = mailbox.len().unwrap();
    let too_big_payload = "x".repeat(3 * 1024 * 1024);
    let oversized = make_gift_wrap(&alice, now + 100, &too_big_payload, None);
    assert!(matches!(
        mailbox.accept(oversized, now + 100),
        Err(RelayError::OversizedEvent { .. })
    ));
    assert_eq!(mailbox.len().unwrap(), pre_oversized_count);

    // Reopen and verify most recent non-expired Alice events survived churn.
    drop(mailbox);
    let reopened = Mailbox::open(&mailbox_dir, max_bytes).unwrap();
    let alice_events = reopened.query(alice_pk, 0, now + 45).unwrap();
    assert!(!alice_events.is_empty());
    for id in last_alice_ids {
        assert!(
            alice_events.iter().any(|e| e.id == id),
            "recent event {id} should survive FIFO churn"
        );
    }
    let reopened_disk_size = std::fs::metadata(mailbox_dir.join("state.redb"))
        .unwrap()
        .len();
    assert!(reopened_disk_size <= max_bytes);
}
