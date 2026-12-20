#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use conclave_core::types::{FramePayload, MemberIndex, UnsignedConclaveFrame};
use conclave_crypto::error::CryptoError;
use conclave_crypto::frame::{seal_frame, sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{
    MemberIdentity, RoomBootstrapSecrets, validate_live_nostr_pubkey,
};
use conclave_transport::giftwrap::{
    CONCLAVE_RUMOR_KIND, GIFT_WRAP_KIND, Gift, MAX_BACKDATE_SECS, MailboxKeys,
    NIP40_EXPIRATION_DAYS, SECONDS_PER_DAY, WrapOptions,
};
use nostr::nips::{nip44, nip59};
use nostr::prelude::*;
use rand::SeedableRng;
use rand::rngs::StdRng;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs()
}

#[test]
fn gift_roundtrip() {
    let mut rng = StdRng::seed_from_u64(0x5EED_0005);
    let bootstrap = RoomBootstrapSecrets::from_seed([0x11; 32]);
    let sender_id = MemberIdentity::from_master_secret([0x22; 32]);
    let recipient_id = MemberIdentity::from_master_secret([0x33; 32]);
    let third_party_id = MemberIdentity::from_master_secret([0x44; 32]);

    let sender_pk = sender_id.nostr_pubkey().unwrap();
    let recipient_pk = recipient_id.nostr_pubkey().unwrap();
    let rendezvous_pk = bootstrap.rendezvous_nostr_pk().unwrap();
    assert_ne!(sender_pk, recipient_pk);
    assert_ne!(sender_pk, rendezvous_pk);

    let sender_keys = MailboxKeys::from_member_identity(&sender_id).unwrap();
    let recipient_keys = MailboxKeys::from_member_identity(&recipient_id).unwrap();
    let third_party_keys = MailboxKeys::from_member_identity(&third_party_id).unwrap();
    let rendezvous_keys = MailboxKeys::from_bootstrap_rendezvous(&bootstrap).unwrap();

    assert_eq!(sender_keys.pubkey(), sender_pk);
    assert_eq!(recipient_keys.pubkey(), recipient_pk);
    assert_eq!(rendezvous_keys.pubkey(), rendezvous_pk);

    // Redacted Debug must never leak secret key material.
    let dbg = format!("{sender_keys:?}");
    assert!(!dbg.contains(&hex::encode(sender_id.nostr_secret_bytes())));

    // Wrap a real sealed ConclaveFrame to prove Ed25519 + AEAD + NIP-59 layering.
    let unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id: bootstrap.vault_id(),
        epoch: 1,
        seq_hint: 7,
        created_at_ms: 1_700_000_000_000,
        sender_sig_pk: sender_id.sig_verifying_key_bytes(),
        payload: FramePayload::RejectionSignal {
            proposal_id: [0xAB; 32],
            rejector: MemberIndex(0),
            reason: "multisig-info-payload".into(),
        },
    };
    let signed_frame = sign_frame(unsigned, &sender_id.sig_signing_key()).unwrap();
    let sealed_frame = seal_frame(&signed_frame, bootstrap.k_bootstrap(), &mut rng).unwrap();

    let now = current_unix_secs();
    let gift = sender_keys.wrap(recipient_pk, &sealed_frame, now).unwrap();

    assert_eq!(gift.event.kind.as_u16(), GIFT_WRAP_KIND);
    assert_eq!(gift.recipient_pubkey_bytes().unwrap(), recipient_pk);
    assert_ne!(gift.outer_pubkey_bytes(), sender_pk);
    assert!(gift.created_at_secs() <= now);
    assert!(gift.created_at_secs() >= now.saturating_sub(MAX_BACKDATE_SECS));

    // NIP-40 expiration: day-quantized ~30 days ahead.
    let exp = gift.expiration_secs().expect("NIP-40 expiration tag present");
    assert_eq!(exp % SECONDS_PER_DAY, 0);
    assert!(exp >= now + NIP40_EXPIRATION_DAYS * SECONDS_PER_DAY);
    assert!(exp < now + (NIP40_EXPIRATION_DAYS + 1) * SECONDS_PER_DAY);

    // Metadata shield: outer JSON must not leak sender pubkey, vault_id, or raw payload.
    let json = gift.to_json();
    assert!(!json.contains(&hex::encode(sender_pk)));
    assert!(!json.contains(&hex::encode(bootstrap.vault_id())));
    assert!(!json.contains("multisig-info-payload"));

    // Standard NIP-44 v2 payload version check and NIP-59 unwrap vector check.
    let raw_outer_ct = BASE64_STANDARD.decode(&gift.event.content).unwrap();
    assert_eq!(raw_outer_ct[0], 0x02);
    let recipient_nostr = Keys::new(SecretKey::from_slice(recipient_id.nostr_secret_bytes()).unwrap());
    let unwrapped = nip59::UnwrappedGift::from_gift_wrap(&recipient_nostr, &gift.event).unwrap();
    assert_eq!(unwrapped.sender.to_bytes(), sender_pk);
    assert_eq!(unwrapped.rumor.kind, Kind::Custom(CONCLAVE_RUMOR_KIND));

    // Correct recipient opens and recovers exact sealed_frame; inner Ed25519 frame still verifies.
    let opened = recipient_keys.open_verified(&gift).unwrap();
    assert_eq!(opened.sender_pubkey, sender_pk);
    assert_eq!(opened.payload, sealed_frame);
    assert_eq!(recipient_keys.open(&gift).unwrap(), sealed_frame);

    let unsealed = unseal_frame(&opened.payload, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
    verify_frame(&unsealed).unwrap();
    assert_eq!(unsealed, signed_frame);

    // Wrong recipients cannot open.
    assert!(sender_keys.open(&gift).is_err());
    assert!(third_party_keys.open(&gift).is_err());

    // Repeated wraps use independent ephemeral keys and randomized timestamps within [now - 48h, now].
    let mut outer_pks = HashSet::new();
    let mut outer_timestamps = HashSet::new();
    let mut seal_timestamps = HashSet::new();
    let mut diff_seal_outer = 0usize;
    for _ in 0..16 {
        let g = sender_keys.wrap(recipient_pk, b"repeat-check", now).unwrap();
        assert!(outer_pks.insert(g.outer_pubkey_bytes()));
        let outer_ts = g.created_at_secs();
        assert!(outer_ts <= now && outer_ts >= now.saturating_sub(MAX_BACKDATE_SECS));
        outer_timestamps.insert(outer_ts);

        let seal_json = nip44::decrypt(
            recipient_nostr.secret_key(),
            &g.event.pubkey,
            &g.event.content,
        )
        .unwrap();
        let seal = Event::from_json(&seal_json).unwrap();
        let seal_ts = seal.created_at.as_secs();
        assert!(seal_ts <= now && seal_ts >= now.saturating_sub(MAX_BACKDATE_SECS));
        seal_timestamps.insert(seal_ts);
        if seal_ts != outer_ts {
            diff_seal_outer += 1;
        }
    }
    assert_eq!(outer_pks.len(), 16);
    assert!(outer_timestamps.len() > 1);
    assert!(seal_timestamps.len() > 1);
    assert!(diff_seal_outer > 0);

    // Optional NIP-40 expiration disabled works cleanly.
    let no_exp = sender_keys
        .wrap_with_options(
            recipient_pk,
            b"no-exp",
            now,
            WrapOptions {
                include_expiration: false,
            },
        )
        .unwrap();
    assert_eq!(no_exp.expiration_secs(), None);
    assert_eq!(recipient_keys.open(&no_exp).unwrap(), b"no-exp");

    // Rendezvous mailbox roundtrip.
    let rdv_gift = sender_keys.wrap(rendezvous_pk, b"join-frame", now).unwrap();
    assert_eq!(rendezvous_keys.open(&rdv_gift).unwrap(), b"join-frame");
}

#[test]
fn gift_reject() {
    let mut rng = StdRng::seed_from_u64(0x5EED_0006);
    let bootstrap = RoomBootstrapSecrets::from_seed([0x51; 32]);
    let sender_id = MemberIdentity::from_master_secret([0x52; 32]);
    let recipient_id = MemberIdentity::from_master_secret([0x53; 32]);
    let attacker_id = MemberIdentity::from_master_secret([0x54; 32]);

    let sender_pk = sender_id.nostr_pubkey().unwrap();
    let recipient_pk = recipient_id.nostr_pubkey().unwrap();
    let attacker_pk = attacker_id.nostr_pubkey().unwrap();

    let sender_keys = MailboxKeys::from_member_identity(&sender_id).unwrap();
    let recipient_keys = MailboxKeys::from_member_identity(&recipient_id).unwrap();

    let now = current_unix_secs();
    let secret_plaintext = b"SENSITIVE_CONCLAVE_PAYLOAD_NEVER_LEAK";
    let valid_gift = sender_keys.wrap(recipient_pk, secret_plaintext, now).unwrap();

    let assert_reject_no_leak = |res: Result<Vec<u8>, conclave_transport::traits::TransportError>| {
        let err = res.expect_err("corrupted gift wrap must be rejected");
        let msg = err.to_string();
        assert!(!msg.contains("SENSITIVE_CONCLAVE_PAYLOAD"));
    };

    // 1. Altered outer signature.
    {
        let mut tampered = valid_gift.clone();
        let mut sig_bytes = tampered.event.sig.to_bytes();
        sig_bytes[0] ^= 0x01;
        tampered.event.sig = Signature::from_slice(&sig_bytes).unwrap();
        assert_reject_no_leak(recipient_keys.open(&tampered));
    }

    // 2. Altered outer event ID.
    {
        let mut tampered = valid_gift.clone();
        let mut id_bytes = tampered.event.id.to_bytes();
        id_bytes[0] ^= 0xFF;
        tampered.event.id = EventId::from_byte_array(id_bytes);
        assert_reject_no_leak(recipient_keys.open(&tampered));
    }

    // 3. Altered outer kind (even re-signed with fresh ephemeral key).
    {
        let eph = Keys::generate();
        let wrong_kind = EventBuilder::new(Kind::TextNote, valid_gift.event.content.clone())
            .tag(Tag::public_key(PublicKey::from_byte_array(recipient_pk)))
            .finalize(&eph)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(wrong_kind)));
    }

    // 4a. Altered p tag without re-signing.
    {
        let mut tampered = valid_gift.clone();
        tampered.event.tags = Tags::from_list(vec![Tag::public_key(
            PublicKey::from_byte_array(attacker_pk),
        )]);
        assert_reject_no_leak(recipient_keys.open(&tampered));
    }

    // 4b. Altered p tag AND validly re-signed by ephemeral key (same encrypted seal).
    {
        let eph = Keys::generate();
        let recipient_nostr =
            Keys::new(SecretKey::from_slice(recipient_id.nostr_secret_bytes()).unwrap());
        let seal_json = nip44::decrypt(
            recipient_nostr.secret_key(),
            &valid_gift.event.pubkey,
            &valid_gift.event.content,
        )
        .unwrap();
        let re_encrypted = nip44::encrypt(
            eph.secret_key(),
            &recipient_nostr.public_key(),
            seal_json,
            nip44::Version::V2,
        )
        .unwrap();
        let wrong_p = EventBuilder::new(Kind::GiftWrap, re_encrypted)
            .tag(Tag::public_key(PublicKey::from_byte_array(attacker_pk)))
            .finalize(&eph)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(wrong_p)));

        // 4c. Missing p tag (validly re-signed).
        let no_p = EventBuilder::new(Kind::GiftWrap, valid_gift.event.content.clone())
            .finalize(&eph)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(no_p)));

        // 4d. Multiple p tags (validly re-signed).
        let multi_p = EventBuilder::new(Kind::GiftWrap, valid_gift.event.content.clone())
            .tags([
                Tag::public_key(PublicKey::from_byte_array(recipient_pk)),
                Tag::public_key(PublicKey::from_byte_array(attacker_pk)),
            ])
            .finalize(&eph)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(multi_p)));
    }

    // 5. Altered inner author (rumor pubkey != seal pubkey).
    {
        let sender_nostr =
            Keys::new(SecretKey::from_slice(sender_id.nostr_secret_bytes()).unwrap());
        let recipient_nostr =
            Keys::new(SecretKey::from_slice(recipient_id.nostr_secret_bytes()).unwrap());
        let mut spoofed_rumor = EventBuilder::new(
            Kind::Custom(CONCLAVE_RUMOR_KIND),
            BASE64_STANDARD.encode(secret_plaintext),
        )
        .custom_created_at(Timestamp::from_secs(now))
        .finalize_unsigned(PublicKey::from_byte_array(attacker_pk));
        spoofed_rumor.ensure_id();

        let forged_wrap = nip59::GiftWrapBuilder::new(recipient_nostr.public_key(), spoofed_rumor)
            .finalize(&sender_nostr)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(forged_wrap)));
    }

    // 6. Wrong inner rumor kind (kind 1 instead of 21059).
    {
        let sender_nostr =
            Keys::new(SecretKey::from_slice(sender_id.nostr_secret_bytes()).unwrap());
        let recipient_nostr =
            Keys::new(SecretKey::from_slice(recipient_id.nostr_secret_bytes()).unwrap());
        let mut bad_kind_rumor =
            EventBuilder::new(Kind::TextNote, BASE64_STANDARD.encode(secret_plaintext))
                .custom_created_at(Timestamp::from_secs(now))
                .finalize_unsigned(sender_nostr.public_key());
        bad_kind_rumor.ensure_id();
        let wrap = nip59::GiftWrapBuilder::new(recipient_nostr.public_key(), bad_kind_rumor)
            .finalize(&sender_nostr)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(wrap)));
    }

    // 7. Altered outer ciphertext (both raw mutation and re-signed garbage).
    {
        let mut tampered = valid_gift.clone();
        tampered.event.content.pop();
        tampered.event.content.push('!');
        assert_reject_no_leak(recipient_keys.open(&tampered));

        let eph = Keys::generate();
        let garbage_wrap = EventBuilder::new(Kind::GiftWrap, "not-valid-nip44-ciphertext")
            .tag(Tag::public_key(PublicKey::from_byte_array(recipient_pk)))
            .finalize(&eph)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(garbage_wrap)));
    }

    // 8. Altered inner seal ciphertext (re-signed by sender and wrapped by ephemeral key).
    {
        let sender_nostr =
            Keys::new(SecretKey::from_slice(sender_id.nostr_secret_bytes()).unwrap());
        let recipient_nostr =
            Keys::new(SecretKey::from_slice(recipient_id.nostr_secret_bytes()).unwrap());
        let bad_seal = EventBuilder::new(Kind::Seal, "corrupted-inner-ciphertext")
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&sender_nostr)
            .unwrap();
        let eph = Keys::generate();
        let enc_seal = nip44::encrypt(
            eph.secret_key(),
            &recipient_nostr.public_key(),
            bad_seal.as_json(),
            nip44::Version::V2,
        )
        .unwrap();
        let wrap = EventBuilder::new(Kind::GiftWrap, enc_seal)
            .tag(Tag::public_key(recipient_nostr.public_key()))
            .finalize(&eph)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&Gift::new(wrap)));
    }

    // 9. Expired NIP-40 gift wrap rejected.
    {
        let expired_now = now.saturating_sub(40 * SECONDS_PER_DAY);
        let expired_gift = sender_keys
            .wrap(recipient_pk, secret_plaintext, expired_now)
            .unwrap();
        assert_reject_no_leak(recipient_keys.open(&expired_gift));
    }

    // 10. Separate Ed25519 frame signature check is preserved inside valid Gift Wrap.
    {
        let unsigned = UnsignedConclaveFrame {
            version: 1,
            vault_id: bootstrap.vault_id(),
            epoch: 1,
            seq_hint: 1,
            created_at_ms: 1_700_000_000_000,
            sender_sig_pk: sender_id.sig_verifying_key_bytes(),
            payload: FramePayload::RejectionSignal {
                proposal_id: [0xCD; 32],
                rejector: MemberIndex(1),
                reason: "tamper-me".into(),
            },
        };
        let mut bad_frame = sign_frame(unsigned, &sender_id.sig_signing_key()).unwrap();
        bad_frame.signature.0[0] ^= 0x80;
        let sealed = seal_frame(&bad_frame, bootstrap.k_bootstrap(), &mut rng).unwrap();
        let gift = sender_keys.wrap(recipient_pk, &sealed, now).unwrap();
        let unwrapped_bytes = recipient_keys.open(&gift).unwrap();
        assert!(matches!(
            unseal_frame(&unwrapped_bytes, &bootstrap.vault_id(), bootstrap.k_bootstrap()),
            Err(CryptoError::InvalidSignature(_))
        ));

        // Also check direct verify_frame rejection on an unsealed valid frame after tampering.
        let valid_frame = sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id: bootstrap.vault_id(),
                epoch: 1,
                seq_hint: 2,
                created_at_ms: 1_700_000_000_000,
                sender_sig_pk: sender_id.sig_verifying_key_bytes(),
                payload: FramePayload::RejectionSignal {
                    proposal_id: [0xCE; 32],
                    rejector: MemberIndex(1),
                    reason: "tamper-after-unseal".into(),
                },
            },
            &sender_id.sig_signing_key(),
        )
        .unwrap();
        let sealed_valid = seal_frame(&valid_frame, bootstrap.k_bootstrap(), &mut rng).unwrap();
        let valid_gift = sender_keys.wrap(recipient_pk, &sealed_valid, now).unwrap();
        let recovered = recipient_keys.open(&valid_gift).unwrap();
        let mut unsealed =
            unseal_frame(&recovered, &bootstrap.vault_id(), bootstrap.k_bootstrap()).unwrap();
        unsealed.signature.0[0] ^= 0x01;
        assert!(matches!(
            verify_frame(&unsealed),
            Err(CryptoError::InvalidSignature(_))
        ));
    }

    // 11. Simulator placeholder keys cannot enter live invites / mailboxes.
    {
        let real_member_pk = sender_id.nostr_pubkey().unwrap();
        let placeholder_member_pk = sender_id.nostr_pubkey_placeholder();
        assert_ne!(real_member_pk, placeholder_member_pk);

        let real_rdv_pk = bootstrap.rendezvous_nostr_pk().unwrap();
        assert!(validate_live_nostr_pubkey(&real_rdv_pk).is_ok());

        // Join proof bound to simulator placeholder key fails live pubkey verification.
        let placeholder_mac = bootstrap
            .compute_join_proof(&sender_id.sig_verifying_key_bytes(), &placeholder_member_pk);
        assert!(!bootstrap.verify_join_proof(
            &sender_id.sig_verifying_key_bytes(),
            &real_member_pk,
            &placeholder_mac,
        ));

        // Wrapping to a placeholder key either fails validation (off-curve) or cannot be opened
        // by the member's real MailboxKeys.
        match recipient_keys.wrap(placeholder_member_pk, secret_plaintext, now) {
            Err(_) => {}
            Ok(gift_to_placeholder) => {
                assert!(sender_keys.open(&gift_to_placeholder).is_err());
            }
        }

        // All-zero placeholder key is always rejected as invalid secp256k1 pubkey.
        assert!(validate_live_nostr_pubkey(&[0u8; 32]).is_err());
        assert!(validate_live_nostr_pubkey(&real_member_pk).is_ok());
        assert!(sender_keys.wrap([0u8; 32], secret_plaintext, now).is_err());
        let _ = sender_pk;
    }
}
