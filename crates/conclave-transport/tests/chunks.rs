#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{SystemTime, UNIX_EPOCH};

use conclave_core::types::{FramePayload, UnsignedConclaveFrame};
use conclave_crypto::frame::{seal_frame, sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_transport::chunks::{
    Assembler, BUNDLE_EXPIRY_SECS, CHUNK_RECORD_VERSION, CHUNK_SIZE_LARGE_BYTES,
    CHUNK_SIZE_MEDIUM_BYTES, Chunk, MAX_PENDING_BYTES_PER_VAULT, MAX_SEALED_FRAME_BYTES,
    choose_chunk_bytes_for_limit, open_chunk, relay_event_message_bytes, split, split_for_limit,
    wrap_chunk, wrap_frame_for_limit,
};
use conclave_transport::giftwrap::{MailboxKeys, WrapOptions};
use conclave_transport::traits::TransportError;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs()
}

fn make_large_sealed_frame(seed: u64, raw_hex_bytes: usize) -> (RoomBootstrapSecrets, MemberIdentity, Vec<u8>, conclave_core::types::ConclaveFrame) {
    let mut rng = StdRng::seed_from_u64(seed);
    let bootstrap = RoomBootstrapSecrets::from_seed([0x11; 32]);
    let sender_id = MemberIdentity::from_master_secret([0x22; 32]);

    // Generate high-entropy bytes encoded as hex so zstd cannot compress it into a tiny bucket.
    let mut raw = vec![0u8; raw_hex_bytes / 2];
    rng.fill_bytes(&mut raw);
    let info_hex = hex::encode(&raw);
    let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();

    let unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id: bootstrap.vault_id(),
        epoch: 3,
        seq_hint: 19,
        created_at_ms: 1_700_000_000_000,
        sender_sig_pk: sender_id.sig_verifying_key_bytes(),
        payload: FramePayload::SyncInfo {
            wallet_height: 42_000,
            info_hash,
            info_hex,
        },
    };
    let signed = sign_frame(unsigned, &sender_id.sig_signing_key()).unwrap();
    let sealed = seal_frame(&signed, bootstrap.k_bootstrap(), &mut rng).unwrap();
    (bootstrap, sender_id, sealed, signed)
}

#[test]
fn chunks_reordered() {
    let (bootstrap, sender_id, sealed_frame, original_frame) =
        make_large_sealed_frame(0x5EED_1001, 140_000);
    assert!(
        sealed_frame.len() > 65_576,
        "test requires multi-chunk sealed frame, got {} bytes",
        sealed_frame.len()
    );

    let recipient_id = MemberIdentity::from_master_secret([0x33; 32]);
    let sender_keys = MailboxKeys::from_member_identity(&sender_id).unwrap();
    let recipient_keys = MailboxKeys::from_member_identity(&recipient_id).unwrap();
    let recipient_pk = recipient_keys.pubkey();
    let now = current_unix_secs();

    let chunks = split(&sealed_frame, CHUNK_SIZE_MEDIUM_BYTES).unwrap();
    assert!(chunks.len() >= 4, "expected >= 4 chunks, got {}", chunks.len());
    assert_eq!(chunks[0].version, CHUNK_RECORD_VERSION);
    assert_eq!(chunks[0].total_chunks as usize, chunks.len());
    assert_eq!(chunks[0].total_len as usize, sealed_frame.len());
    assert_eq!(chunks[0].root_blake3, *blake3::hash(&sealed_frame).as_bytes());

    // Authenticate every chunk via Task 5 NIP-59 Gift Wrap.
    let gifts: Vec<_> = chunks
        .iter()
        .map(|chunk| wrap_chunk(&sender_keys, recipient_pk, chunk, now).unwrap())
        .collect();

    // Deliver in reverse order with duplicate gifts interleaved before and after completion.
    let mut assembler = Assembler::new();
    let mut delivery_order: Vec<usize> = (0..gifts.len()).rev().collect();
    // Inject duplicates of the last and middle chunks prior to final chunk 0.
    delivery_order.insert(1, gifts.len() - 1);
    delivery_order.insert(3, gifts.len() / 2);

    let mut emitted: Option<Vec<u8>> = None;
    for idx in delivery_order {
        let opened = open_chunk(&recipient_keys, &gifts[idx], now).unwrap();
        assert_eq!(opened.sender_pubkey, sender_keys.pubkey());
        assert_eq!(opened.recipient_pubkey, recipient_pk);
        let res = assembler
            .push(opened.sender_pubkey, opened.recipient_pubkey, opened.chunk, now)
            .unwrap();
        if let Some(bytes) = res {
            assert!(emitted.is_none(), "bundle must only be emitted once");
            emitted = Some(bytes);
        }
    }

    let reconstructed = emitted.expect("final chunk should emit completed sealed frame");
    assert_eq!(reconstructed, sealed_frame);
    assert_eq!(assembler.pending_bytes(&recipient_pk), 0);
    assert_eq!(assembler.pending_bundles(), 0);

    // Replaying duplicate chunks after completion must not emit a second time or leak pending bytes.
    for gift in &gifts {
        let opened = open_chunk(&recipient_keys, gift, now).unwrap();
        let dup = assembler
            .push(opened.sender_pubkey, opened.recipient_pubkey, opened.chunk, now + 5)
            .unwrap();
        assert!(dup.is_none(), "completed bundle must not emit twice");
    }
    assert_eq!(assembler.pending_bytes(&recipient_pk), 0);
    assert_eq!(assembler.pending_bundles(), 0);

    // Conflicting sender or root against an already-completed bundle must still be rejected.
    let mut mixed_sender_chunk = chunks[0].clone();
    assert!(matches!(
        assembler.push([0xEE; 32], recipient_pk, mixed_sender_chunk.clone(), now + 6),
        Err(TransportError::InvalidEnvelope(_))
    ));
    mixed_sender_chunk.root_blake3[0] ^= 0xFF;
    assert!(matches!(
        assembler.push(sender_keys.pubkey(), recipient_pk, mixed_sender_chunk, now + 6),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // Full end-to-end verification back through unseal_frame + verify_frame.
    let unsealed = unseal_frame(&reconstructed, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
    verify_frame(&unsealed).unwrap();
    assert_eq!(unsealed, original_frame);

    // Task 8 replay recoverability: a partial assembly lost on restart can be replayed cleanly
    // into a fresh Assembler without partial dedup markers suppressing completion.
    let mut crashed_assembler = Assembler::new();
    for gift in gifts.iter().take(gifts.len() - 1) {
        let opened = open_chunk(&recipient_keys, gift, now).unwrap();
        assert!(
            crashed_assembler
                .push(opened.sender_pubkey, opened.recipient_pubkey, opened.chunk, now)
                .unwrap()
                .is_none()
        );
    }
    drop(crashed_assembler);

    let mut restarted_assembler = Assembler::new();
    let mut replayed = None;
    for gift in gifts.iter().rev() {
        let opened = open_chunk(&recipient_keys, gift, now + 10).unwrap();
        if let Some(bytes) = restarted_assembler
            .push(opened.sender_pubkey, opened.recipient_pubkey, opened.chunk, now + 10)
            .unwrap()
        {
            assert!(replayed.is_none());
            replayed = Some(bytes);
        }
    }
    assert_eq!(replayed.unwrap(), sealed_frame);
}

#[test]
fn chunks_bounds() {
    let sender_a = [0x11; 32];
    let sender_b = [0x22; 32];
    let recipient = [0xAA; 32];
    let recipient_b = [0xBB; 32];
    let now = 1_700_000_000;

    // 1. split bounds: empty frame, zero chunk size, oversized sealed frame.
    assert!(matches!(split(&[], 1024), Err(TransportError::InvalidEnvelope(_))));
    assert!(matches!(split(&[1, 2, 3], 0), Err(TransportError::InvalidEnvelope(_))));
    let oversized = vec![0x42u8; MAX_SEALED_FRAME_BYTES + 1];
    assert!(matches!(
        split(&oversized, CHUNK_SIZE_LARGE_BYTES),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // Exact MAX_SEALED_FRAME_BYTES must succeed.
    let max_frame = vec![0x5Au8; MAX_SEALED_FRAME_BYTES];
    let max_chunks = split(&max_frame, CHUNK_SIZE_LARGE_BYTES).unwrap();
    assert_eq!(max_chunks[0].total_len as usize, MAX_SEALED_FRAME_BYTES);

    let sample = vec![0x7Cu8; 4_136];
    let base_chunks = split(&sample, 2_048).unwrap();
    assert_eq!(base_chunks.len(), 3);

    // 2. Zero total (total_chunks == 0 or total_len == 0).
    let mut assembler = Assembler::new();
    let mut zero_chunks = base_chunks[0].clone();
    zero_chunks.total_chunks = 0;
    assert!(matches!(
        assembler.push(sender_a, recipient, zero_chunks, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    let mut zero_len = base_chunks[0].clone();
    zero_len.total_len = 0;
    assert!(matches!(
        assembler.push(sender_a, recipient, zero_len, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // 3. Invalid indexes (chunk_index >= total_chunks) and wrong version / empty payload.
    let mut bad_idx = base_chunks[0].clone();
    bad_idx.chunk_index = bad_idx.total_chunks;
    assert!(matches!(
        assembler.push(sender_a, recipient, bad_idx, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    let mut bad_version = base_chunks[0].clone();
    bad_version.version = 99;
    assert!(matches!(
        assembler.push(sender_a, recipient, bad_version, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    let mut empty_payload = base_chunks[0].clone();
    empty_payload.payload.clear();
    assert!(matches!(
        assembler.push(sender_a, recipient, empty_payload, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // 4. Allocation overflow checks: oversized total_len, u32::MAX total_chunks, total_chunks > total_len.
    let mut overflow_len = base_chunks[0].clone();
    overflow_len.total_len = (MAX_SEALED_FRAME_BYTES as u32) + 1;
    assert!(matches!(
        assembler.push(sender_a, recipient, overflow_len, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    let mut huge_len = base_chunks[0].clone();
    huge_len.total_len = u32::MAX;
    assert!(matches!(
        assembler.push(sender_a, recipient, huge_len, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    let mut huge_count = base_chunks[0].clone();
    huge_count.total_chunks = u32::MAX;
    assert!(matches!(
        assembler.push(sender_a, recipient, huge_count, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    let mut more_chunks_than_bytes = Chunk {
        version: CHUNK_RECORD_VERSION,
        bundle_id: [0x99; 32],
        chunk_index: 0,
        total_chunks: 10,
        total_len: 5,
        root_blake3: [0x11; 32],
        payload: vec![1],
    };
    assert!(matches!(
        assembler.push(sender_a, recipient, more_chunks_than_bytes.clone(), now),
        Err(TransportError::InvalidEnvelope(_))
    ));
    more_chunks_than_bytes.total_chunks = 2;
    more_chunks_than_bytes.total_len = 5;
    // CBOR trailing-bytes rejection check.
    let mut encoded = base_chunks[0].encode().unwrap();
    encoded.push(0x00);
    assert!(matches!(
        Chunk::decode(&encoded),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // 5. Conflicting duplicates (same index, different payload) and mixed senders / roots.
    assert!(assembler
        .push(sender_a, recipient, base_chunks[0].clone(), now)
        .unwrap()
        .is_none());

    let mut conflicting_dup = base_chunks[0].clone();
    conflicting_dup.payload[0] ^= 0xFF;
    assert!(matches!(
        assembler.push(sender_a, recipient, conflicting_dup, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // Mixed sender for same (recipient, bundle_id).
    assert!(matches!(
        assembler.push(sender_b, recipient, base_chunks[1].clone(), now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // Mixed root for same (recipient, bundle_id).
    let mut mixed_root = base_chunks[1].clone();
    mixed_root.root_blake3[0] ^= 0xAA;
    assert!(matches!(
        assembler.push(sender_a, recipient, mixed_root, now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // Original valid bundle must still complete cleanly after rejecting invalid peers.
    assert!(assembler
        .push(sender_a, recipient, base_chunks[1].clone(), now)
        .unwrap()
        .is_none());
    let done = assembler
        .push(sender_a, recipient, base_chunks[2].clone(), now)
        .unwrap()
        .unwrap();
    assert_eq!(done, sample);
    assert_eq!(assembler.pending_bytes(&recipient), 0);

    // 6. Corrupted root over full chunk set must be rejected and free pending bytes.
    let mut bad_root_chunks = split(&sample, 2_048).unwrap();
    bad_root_chunks[2].payload[0] ^= 0x55;
    assert!(assembler
        .push(sender_a, recipient, bad_root_chunks[0].clone(), now)
        .unwrap()
        .is_none());
    assert!(assembler
        .push(sender_a, recipient, bad_root_chunks[1].clone(), now)
        .unwrap()
        .is_none());
    assert!(matches!(
        assembler.push(sender_a, recipient, bad_root_chunks[2].clone(), now),
        Err(TransportError::InvalidEnvelope(_))
    ));
    assert_eq!(assembler.pending_bytes(&recipient), 0);

    // 7. Missing parts past expiry (1 h = 3,600 s).
    let exp_chunks = split(&sample, 2_048).unwrap();
    assert!(assembler
        .push(sender_a, recipient, exp_chunks[0].clone(), now)
        .unwrap()
        .is_none());
    assert!(assembler.pending_bytes(&recipient) > 0);
    // Just before 1 hour: still pending.
    assert!(assembler
        .push(sender_a, recipient, exp_chunks[1].clone(), now + BUNDLE_EXPIRY_SECS - 1)
        .unwrap()
        .is_none());
    // Past 1 hour from initial bundle arrival: chunk 0+1 expire; pushing chunk 2 cannot complete.
    assert!(assembler
        .push(sender_a, recipient, exp_chunks[2].clone(), now + BUNDLE_EXPIRY_SECS)
        .unwrap()
        .is_none());
    assert_eq!(assembler.pending_bundles(), 1);
    assert_eq!(
        assembler.pending_bytes(&recipient),
        exp_chunks[2].payload.len()
    );
    let evicted = assembler.prune_expired(now + 2 * BUNDLE_EXPIRY_SECS);
    assert_eq!(evicted, 1);
    assert_eq!(assembler.pending_bytes(&recipient), 0);

    // 8. 32 MiB per-vault pending byte cap.
    let mut cap_assembler = Assembler::new();
    let chunk_4m = 4 * 1024 * 1024;
    let frame_4m = vec![0x33u8; chunk_4m + 1];
    for _ in 0..8 {
        let parts = split(&frame_4m, chunk_4m).unwrap();
        assert_eq!(parts.len(), 2);
        // Push only the 4 MiB first part so bundle stays incomplete: 8 * 4 MiB = 32 MiB.
        assert!(cap_assembler
            .push(sender_a, recipient, parts[0].clone(), now)
            .unwrap()
            .is_none());
    }
    assert_eq!(
        cap_assembler.pending_bytes(&recipient),
        MAX_PENDING_BYTES_PER_VAULT
    );

    // One more byte for the same vault must be rejected.
    let overflow_parts = split(&[0x99u8; 1024], 512).unwrap();
    assert!(matches!(
        cap_assembler.push(sender_a, recipient, overflow_parts[0].clone(), now),
        Err(TransportError::InvalidEnvelope(_))
    ));

    // A separate vault has its own 32 MiB budget and must succeed.
    assert!(cap_assembler
        .push(sender_a, recipient_b, overflow_parts[0].clone(), now)
        .unwrap()
        .is_none());

    // After 1h expiry, vault A's budget recovers.
    assert!(cap_assembler
        .push(
            sender_a,
            recipient,
            overflow_parts[0].clone(),
            now + BUNDLE_EXPIRY_SECS
        )
        .unwrap()
        .is_none());
    assert_eq!(
        cap_assembler.pending_bytes(&recipient),
        overflow_parts[0].payload.len()
    );
}

#[test]
fn chunks_relay_limits() {
    let sender_keys = MailboxKeys::generate();
    let recipient_keys = MailboxKeys::generate();
    let recipient_pk = recipient_keys.pubkey();
    let now = current_unix_secs();
    let options = WrapOptions::default();

    const LIMIT_48_KIB: usize = 48 * 1024;
    const LIMIT_64_KIB: usize = 64 * 1024;
    const LIMIT_256_KIB: usize = 256 * 1024;

    // Small 4 KiB sealed bucket: whole payload must fit inside 48 KiB and 64 KiB relay limits.
    let (_, _, small_sealed, _) = make_large_sealed_frame(0x5EED_2001, 512);
    assert_eq!(small_sealed.len(), 4_096 + 24 + 16);

    for limit in [LIMIT_48_KIB, LIMIT_64_KIB] {
        let chunks = split_for_limit(&small_sealed, limit, now, options).unwrap();
        assert_eq!(chunks.len(), 1, "4 KiB sealed frame should fit whole in {limit}");
        let gifts =
            wrap_frame_for_limit(&sender_keys, recipient_pk, &small_sealed, limit, now, options)
                .unwrap();
        assert_eq!(gifts.len(), 1);
        assert!(
            relay_event_message_bytes(&gifts[0]) <= limit,
            "encoded event size {} exceeded {limit}",
            relay_event_message_bytes(&gifts[0])
        );
    }

    // Large 256 KiB sealed bucket: test 256 KiB, 64 KiB, and 48 KiB relay limits.
    let (_, _, large_sealed, _) = make_large_sealed_frame(0x5EED_2002, 140_000);
    assert!(large_sealed.len() >= 262_144);

    // At 256 KiB limit -> picks 48 KiB chunks.
    let chosen_256k =
        choose_chunk_bytes_for_limit(large_sealed.len(), LIMIT_256_KIB, now, options).unwrap();
    assert_eq!(chosen_256k, CHUNK_SIZE_LARGE_BYTES);
    let gifts_256k = wrap_frame_for_limit(
        &sender_keys,
        recipient_pk,
        &large_sealed,
        LIMIT_256_KIB,
        now,
        options,
    )
    .unwrap();
    for gift in &gifts_256k {
        let event_bytes = relay_event_message_bytes(gift);
        assert!(
            event_bytes <= LIMIT_256_KIB,
            "256 KiB limit violated: {event_bytes} > {LIMIT_256_KIB}"
        );
    }

    // At 64 KiB limit -> 48 KiB wrapped exceeds 64 KiB, so picks 16 KiB chunks.
    let chosen_64k =
        choose_chunk_bytes_for_limit(large_sealed.len(), LIMIT_64_KIB, now, options).unwrap();
    assert_eq!(chosen_64k, CHUNK_SIZE_MEDIUM_BYTES);
    let gifts_64k = wrap_frame_for_limit(
        &sender_keys,
        recipient_pk,
        &large_sealed,
        LIMIT_64_KIB,
        now,
        options,
    )
    .unwrap();
    for gift in &gifts_64k {
        let event_bytes = relay_event_message_bytes(gift);
        assert!(
            event_bytes <= LIMIT_64_KIB,
            "64 KiB limit violated: {event_bytes} > {LIMIT_64_KIB}"
        );
    }

    // At 48 KiB limit -> nested NIP-44/NIP-59/Base64 expansion pushes 16 KiB over 48 KiB,
    // so chunk sizing must step down so every actual encoded Nostr EVENT fits <= 48 KiB.
    let gifts_48k = wrap_frame_for_limit(
        &sender_keys,
        recipient_pk,
        &large_sealed,
        LIMIT_48_KIB,
        now,
        options,
    )
    .unwrap();
    assert!(gifts_48k.len() > gifts_64k.len());
    let mut assembler = Assembler::new();
    let mut reassembled = None;
    for gift in gifts_48k.iter().rev() {
        let event_bytes = relay_event_message_bytes(gift);
        assert!(
            event_bytes <= LIMIT_48_KIB,
            "48 KiB limit violated: {event_bytes} > {LIMIT_48_KIB}"
        );
        let opened = open_chunk(&recipient_keys, gift, now).unwrap();
        if let Some(frame) = assembler
            .push(opened.sender_pubkey, opened.recipient_pubkey, opened.chunk, now)
            .unwrap()
        {
            reassembled = Some(frame);
        }
    }
    assert_eq!(reassembled.unwrap(), large_sealed);

    // Unrepresentable limits (zero or smaller than minimum NIP-59 EVENT framing) must fail.
    for impossible_limit in [0, 128, 1_024] {
        assert!(
            matches!(
                choose_chunk_bytes_for_limit(large_sealed.len(), impossible_limit, now, options),
                Err(TransportError::InvalidEnvelope(_))
            ),
            "limit {impossible_limit} must be rejected as unrepresentable"
        );
        assert!(matches!(
            wrap_frame_for_limit(
                &sender_keys,
                recipient_pk,
                &large_sealed,
                impossible_limit,
                now,
                options
            ),
            Err(TransportError::InvalidEnvelope(_))
        ));
    }
}
