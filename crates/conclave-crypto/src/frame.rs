use std::io::{Cursor, Read};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use conclave_core::types::{
    ConclaveFrame, MsgId, SignatureBytes, UnsignedConclaveFrame, VaultId, canonical_cbor,
    compute_frame_sig_digest, compute_msg_id,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::error::CryptoError;

/// Coarse ciphertext bucket sizes (in bytes) used to mitigate frame traffic analysis.
pub const SIZE_BUCKETS: [usize; 6] = [4_096, 16_384, 65_536, 262_144, 1_048_576, 4_194_304];

/// Maximum allowed decompressed `ConclaveFrame` CBOR byte length (4 MiB).
pub const MAX_FRAME_DECOMPRESSED_BYTES: usize = 4_194_304;

const SUPPORTED_FRAME_VERSION: u8 = 1;
const SEALED_AAD_PREFIX: &[u8] = b"conclave.sealed.v1";
const SEALED_AAD_LEN: usize = SEALED_AAD_PREFIX.len() + 32;
const NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;
const LENGTH_PREFIX_LEN: usize = 4;
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

fn sealed_aad(vault_id: &VaultId) -> [u8; SEALED_AAD_LEN] {
    let mut aad = [0u8; SEALED_AAD_LEN];
    aad[..SEALED_AAD_PREFIX.len()].copy_from_slice(SEALED_AAD_PREFIX);
    aad[SEALED_AAD_PREFIX.len()..].copy_from_slice(vault_id);
    aad
}

fn build_padded_bucket(compressed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let total_needed = LENGTH_PREFIX_LEN
        .checked_add(compressed.len())
        .ok_or(CryptoError::FrameTooLarge)?;
    let bucket = SIZE_BUCKETS
        .iter()
        .copied()
        .find(|&b| b >= total_needed)
        .ok_or(CryptoError::FrameTooLarge)?;

    let content_len = u32::try_from(compressed.len()).map_err(|_| CryptoError::FrameTooLarge)?;
    let mut plaintext = vec![0u8; bucket];
    plaintext[..LENGTH_PREFIX_LEN].copy_from_slice(&content_len.to_be_bytes());
    plaintext[LENGTH_PREFIX_LEN..total_needed].copy_from_slice(compressed);
    Ok(plaintext)
}

fn encrypt_bucket(
    vault_id: &VaultId,
    key: &[u8; 32],
    plaintext: &mut Vec<u8>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);
    let aad = sealed_aad(vault_id);
    let cipher = XChaCha20Poly1305::new(key.into());
    let encrypt_result = cipher.encrypt(
        &nonce,
        Payload {
            msg: plaintext.as_slice(),
            aad: &aad,
        },
    );
    plaintext.zeroize();

    let ciphertext = encrypt_result.map_err(|_| CryptoError::Aead("encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Signs an [`UnsignedConclaveFrame`] with `key` over its domain-separated BLAKE3 digest.
pub fn sign_frame(
    unsigned: UnsignedConclaveFrame,
    key: &SigningKey,
) -> Result<ConclaveFrame, CryptoError> {
    if unsigned.version != SUPPORTED_FRAME_VERSION {
        return Err(CryptoError::InvalidFrame(format!(
            "unsupported frame version: {}",
            unsigned.version
        )));
    }
    if unsigned.sender_sig_pk != key.verifying_key().to_bytes() {
        return Err(CryptoError::InvalidSignature(
            "sender_sig_pk does not match signing key".into(),
        ));
    }

    let digest = compute_frame_sig_digest(&unsigned)?;
    let sig = key.sign(&digest);

    Ok(ConclaveFrame {
        version: unsigned.version,
        vault_id: unsigned.vault_id,
        epoch: unsigned.epoch,
        seq_hint: unsigned.seq_hint,
        created_at_ms: unsigned.created_at_ms,
        sender_sig_pk: unsigned.sender_sig_pk,
        payload: unsigned.payload,
        signature: SignatureBytes(sig.to_bytes()),
    })
}

/// Strictly verifies a [`ConclaveFrame`] version and Ed25519 signature, returning its [`MsgId`].
pub fn verify_frame(frame: &ConclaveFrame) -> Result<MsgId, CryptoError> {
    if frame.version != SUPPORTED_FRAME_VERSION {
        return Err(CryptoError::InvalidFrame(format!(
            "unsupported frame version: {}",
            frame.version
        )));
    }

    let vk = VerifyingKey::from_bytes(&frame.sender_sig_pk)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
    let sig = Signature::from_bytes(&frame.signature.0);
    let digest = compute_frame_sig_digest(&frame.to_unsigned())?;
    vk.verify_strict(&digest, &sig)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;

    Ok(compute_msg_id(frame)?)
}

/// Compresses, bucket-pads, and `XChaCha20-Poly1305` seals a signed [`ConclaveFrame`].
///
/// Output wire layout: `nonce_24B || ciphertext_with_16B_tag`.
pub fn seal_frame(
    frame: &ConclaveFrame,
    key: &[u8; 32],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<u8>, CryptoError> {
    let mut cbor = canonical_cbor(frame)?;
    if cbor.len() > MAX_FRAME_DECOMPRESSED_BYTES {
        cbor.zeroize();
        return Err(CryptoError::FrameTooLarge);
    }

    let compress_res = zstd::bulk::compress(&cbor, ZSTD_COMPRESSION_LEVEL);
    cbor.zeroize();
    let mut compressed = compress_res.map_err(|e| CryptoError::Compression(e.to_string()))?;

    let bucket_res = build_padded_bucket(&compressed);
    compressed.zeroize();
    let mut plaintext = bucket_res?;

    encrypt_bucket(&frame.vault_id, key, &mut plaintext, rng)
}

/// Decrypts, validates bucket padding, bounded-decompresses, and verifies a sealed [`ConclaveFrame`].
pub fn unseal_frame(
    sealed: &[u8],
    vault_id: &VaultId,
    key: &[u8; 32],
) -> Result<ConclaveFrame, CryptoError> {
    let mut remaining = usize::MAX;
    unseal_bounded(sealed, vault_id, key, &mut remaining)
}

/// As `unseal_frame`, charging all decompressed output (even for invalid CBOR,
/// signatures or truncated streams) to a caller-owned cumulative budget.
pub fn unseal_bounded(
    sealed: &[u8],
    vault_id: &VaultId,
    key: &[u8; 32],
    remaining: &mut usize,
) -> Result<ConclaveFrame, CryptoError> {
    if *remaining == 0 {
        return Err(CryptoError::FrameTooLarge);
    }
    let min_len = NONCE_LEN + AEAD_TAG_LEN;
    if sealed.len() < min_len {
        return Err(CryptoError::Aead(
            "sealed frame shorter than header and tag".into(),
        ));
    }
    let expected_plaintext_len = sealed.len() - min_len;
    if !SIZE_BUCKETS.contains(&expected_plaintext_len) {
        return Err(CryptoError::InvalidPadding(format!(
            "ciphertext plaintext length {expected_plaintext_len} is not a valid bucket size"
        )));
    }

    let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce = XNonce::from_slice(nonce_bytes);
    let aad = sealed_aad(vault_id);
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Aead("AEAD decryption failed".into()))?;

    let result = parse_and_verify_plaintext(&plaintext, remaining, vault_id);
    plaintext.zeroize();
    result
}

const ZSTD_DECOMPRESS_CHUNK_BYTES: usize = 8_192;

fn bounded_zstd_decompress(
    compressed: &[u8],
    remaining: &mut usize,
) -> Result<Vec<u8>, CryptoError> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| CryptoError::Decompression(e.to_string()))?;
    // Bound the decoder's history even when a small stream advertises a large window.
    decoder
        .window_log_max(MAX_FRAME_DECOMPRESSED_BYTES.ilog2())
        .map_err(|e| CryptoError::Decompression(e.to_string()))?;
    let mut decompressed = Vec::new();
    let mut chunk = [0u8; ZSTD_DECOMPRESS_CHUNK_BYTES];

    loop {
        // Probe one extra byte at the boundary to distinguish exact EOF.
        let limit = chunk
            .len()
            .min(remaining.saturating_add(1))
            .min(MAX_FRAME_DECOMPRESSED_BYTES + 1 - decompressed.len());
        match decoder.read(&mut chunk[..limit]) {
            Ok(0) => {
                chunk.zeroize();
                return Ok(decompressed);
            }
            Ok(n) => {
                let exhausted = n > *remaining;
                *remaining = remaining.saturating_sub(n);
                let needed = decompressed
                    .len()
                    .checked_add(n)
                    .ok_or(CryptoError::FrameTooLarge);
                let Ok(needed) = needed else {
                    chunk.zeroize();
                    decompressed.zeroize();
                    return Err(CryptoError::FrameTooLarge);
                };
                if exhausted || needed > MAX_FRAME_DECOMPRESSED_BYTES {
                    chunk.zeroize();
                    decompressed.zeroize();
                    return Err(CryptoError::FrameTooLarge);
                }
                if decompressed.capacity() < needed {
                    let next_cap = decompressed
                        .capacity()
                        .saturating_mul(2)
                        .max(needed)
                        .min(MAX_FRAME_DECOMPRESSED_BYTES);
                    let additional = next_cap.saturating_sub(decompressed.len());
                    if decompressed.try_reserve_exact(additional).is_err() {
                        chunk.zeroize();
                        decompressed.zeroize();
                        return Err(CryptoError::FrameTooLarge);
                    }
                }
                decompressed.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                chunk.zeroize();
                decompressed.zeroize();
                return Err(CryptoError::Decompression(err.to_string()));
            }
        }
    }
}

fn parse_and_verify_plaintext(
    plaintext: &[u8],
    remaining: &mut usize,
    vault_id: &VaultId,
) -> Result<ConclaveFrame, CryptoError> {
    if !SIZE_BUCKETS.contains(&plaintext.len()) {
        return Err(CryptoError::InvalidPadding(format!(
            "plaintext length {} is not a valid bucket size",
            plaintext.len()
        )));
    }

    let len_bytes: [u8; LENGTH_PREFIX_LEN] = plaintext
        .get(..LENGTH_PREFIX_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CryptoError::InvalidPadding("missing content length prefix".into()))?;
    let content_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| CryptoError::InvalidPadding("content length exceeds usize".into()))?;
    let content_end = LENGTH_PREFIX_LEN
        .checked_add(content_len)
        .ok_or_else(|| CryptoError::InvalidPadding("content length overflow".into()))?;
    if content_end > plaintext.len() {
        return Err(CryptoError::InvalidPadding(format!(
            "content length {content_len} exceeds bucket size {}",
            plaintext.len()
        )));
    }

    if plaintext[content_end..].iter().any(|&b| b != 0) {
        return Err(CryptoError::InvalidPadding(
            "non-zero trailing padding byte".into(),
        ));
    }

    let compressed = &plaintext[LENGTH_PREFIX_LEN..content_end];
    if compressed.is_empty() {
        return Err(CryptoError::Decompression(
            "empty compressed frame payload".into(),
        ));
    }

    let decompressed = bounded_zstd_decompress(compressed, remaining)?;
    decode_signed_cbor(decompressed, vault_id)
}

/// Offline format checks only. Input is signed CBOR or a zstd stream, never ciphertext.
#[cfg(feature = "format-tests")]
pub fn decode_format_sample(
    bytes: &[u8],
    vault_id: &VaultId,
) -> Result<ConclaveFrame, CryptoError> {
    let mut budget = MAX_FRAME_DECOMPRESSED_BYTES;
    let plain = if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        bounded_zstd_decompress(bytes, &mut budget)?
    } else if bytes.len() <= budget {
        bytes.to_vec()
    } else {
        return Err(CryptoError::FrameTooLarge);
    };
    decode_signed_cbor(plain, vault_id)
}

fn decode_signed_cbor(
    mut decompressed: Vec<u8>,
    vault_id: &VaultId,
) -> Result<ConclaveFrame, CryptoError> {
    let mut cursor = Cursor::new(&decompressed);
    let frame_res: Result<ConclaveFrame, _> = ciborium::from_reader(&mut cursor);
    let consumed = usize::try_from(cursor.position()).unwrap_or(usize::MAX);
    let decompressed_len = decompressed.len();
    decompressed.zeroize();

    let frame = frame_res.map_err(|e| CryptoError::Serialization(e.to_string()))?;
    if consumed != decompressed_len {
        return Err(CryptoError::Serialization(
            "trailing bytes after ConclaveFrame CBOR payload".into(),
        ));
    }

    if frame.vault_id != *vault_id {
        return Err(CryptoError::InvalidFrame(
            "inner frame vault_id does not match sealing vault_id".into(),
        ));
    }

    verify_frame(&frame)?;
    Ok(frame)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
fn seal_raw_bytes_for_test(
    vault_id: &VaultId,
    key: &[u8; 32],
    compressed: &[u8],
    corrupt_padding: bool,
) -> Vec<u8> {
    let mut plaintext = build_padded_bucket(compressed).unwrap();
    if corrupt_padding {
        let pad_idx = LENGTH_PREFIX_LEN + compressed.len();
        assert!(
            pad_idx < plaintext.len(),
            "no trailing padding byte available to corrupt"
        );
        plaintext[pad_idx] = 0xAA;
    }
    encrypt_bucket(vault_id, key, &mut plaintext, &mut rand::rngs::OsRng).unwrap()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use conclave_core::types::{FramePayload, MemberIndex, UnsignedConclaveFrame};
    use rand::rngs::OsRng;

    fn sample_frame(payload: FramePayload, sig_key: &ed25519_dalek::SigningKey) -> ConclaveFrame {
        let unsigned = UnsignedConclaveFrame {
            version: 1,
            vault_id: [0x11; 32],
            epoch: 1,
            seq_hint: 1,
            created_at_ms: 1_700_000_000_000,
            sender_sig_pk: sig_key.verifying_key().to_bytes(),
            payload,
        };
        sign_frame(unsigned, sig_key).unwrap()
    }

    #[test]
    fn small_frames_pad_to_identical_4kib_bucket_and_roundtrip() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let key = [0x44; 32];
        let f1 = sample_frame(
            FramePayload::ApprovalSignal {
                proposal_id: [0x01; 32],
                approver: MemberIndex(0),
                verified_intent_hash: [0x02; 32],
            },
            &sk,
        );
        let f2 = sample_frame(
            FramePayload::RejectionSignal {
                proposal_id: [0x01; 32],
                rejector: MemberIndex(1),
                reason: "no".into(),
            },
            &sk,
        );
        let s1 = seal_frame(&f1, &key, &mut OsRng).unwrap();
        let s2 = seal_frame(&f2, &key, &mut OsRng).unwrap();
        assert_eq!(s1.len(), 24 + 4_096 + 16);
        assert_eq!(s1.len(), s2.len());
        assert_eq!(unseal_frame(&s1, &[0x11; 32], &key).unwrap(), f1);
        assert!(unseal_frame(&s1, &[0x99; 32], &key).is_err()); // wrong vault_id AAD
        assert!(unseal_frame(&s1, &[0x11; 32], &[0x55; 32]).is_err()); // wrong key
    }

    #[test]
    fn verify_rejects_tampered_frame_and_unseal_rejects_zip_bomb_and_nonzero_padding() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let mut f = sample_frame(
            FramePayload::SyncInfo {
                wallet_height: 10,
                info_hash: [0x05; 32],
                info_hex: "deadbeef".into(),
            },
            &sk,
        );
        assert!(verify_frame(&f).is_ok());
        f.epoch = 2;
        assert!(verify_frame(&f).is_err());

        // Review Focus #2: craft valid AEAD ciphertext containing zstd bomb > 4 MiB
        let key = [0x44; 32];
        let bomb_raw = vec![0u8; MAX_FRAME_DECOMPRESSED_BYTES + 1024];
        let compressed_bomb = zstd::bulk::compress(&bomb_raw, 3).unwrap();
        assert!(compressed_bomb.len() < 65_536);
        let sealed_bomb = seal_raw_bytes_for_test(&[0x11; 32], &key, &compressed_bomb, false);
        assert!(matches!(
            unseal_frame(&sealed_bomb, &[0x11; 32], &key),
            Err(CryptoError::FrameTooLarge)
        ));

        // Review Focus #2: non-zero padding byte
        let good_cbor = conclave_core::types::canonical_cbor(&sample_frame(
            FramePayload::ProposalCancelled {
                proposal_id: [0x07; 32],
            },
            &sk,
        ))
        .unwrap();
        let compressed = zstd::bulk::compress(&good_cbor, 3).unwrap();
        let bad_pad = seal_raw_bytes_for_test(&[0x11; 32], &key, &compressed, true);
        assert!(matches!(
            unseal_frame(&bad_pad, &[0x11; 32], &key),
            Err(CryptoError::InvalidPadding(_))
        ));
    }

    #[test]
    fn verify_rejects_bad_version_bad_signature_and_invalid_pubkey() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let valid = sample_frame(
            FramePayload::ProposalCancelled {
                proposal_id: [0x09; 32],
            },
            &sk,
        );
        let msg_id = verify_frame(&valid).unwrap();
        assert_eq!(msg_id, compute_msg_id(&valid).unwrap());

        let mut bad_ver = valid.clone();
        bad_ver.version = 2;
        assert!(verify_frame(&bad_ver).is_err());

        let mut bad_sig = valid.clone();
        bad_sig.signature.0[0] ^= 0x01;
        assert!(verify_frame(&bad_sig).is_err());

        // Reject unsupported version in sign_frame and mismatched sender_sig_pk
        let bad_unsigned = UnsignedConclaveFrame {
            version: 2,
            vault_id: [0x11; 32],
            epoch: 1,
            seq_hint: 1,
            created_at_ms: 1_700_000_000_000,
            sender_sig_pk: sk.verifying_key().to_bytes(),
            payload: FramePayload::ProposalCancelled {
                proposal_id: [0x09; 32],
            },
        };
        assert!(sign_frame(bad_unsigned, &sk).is_err());

        let other_sk = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
        let mismatched_unsigned = UnsignedConclaveFrame {
            version: 1,
            vault_id: [0x11; 32],
            epoch: 1,
            seq_hint: 1,
            created_at_ms: 1_700_000_000_000,
            sender_sig_pk: other_sk.verifying_key().to_bytes(),
            payload: FramePayload::ProposalCancelled {
                proposal_id: [0x09; 32],
            },
        };
        assert!(sign_frame(mismatched_unsigned, &sk).is_err());
    }

    #[test]
    fn bucket_tier_selection_and_oversized_and_malformed_sealed_frames() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let key = [0x44; 32];

        // Generate pseudo-random incompressible payload large enough to cross 4 KiB into 16 KiB bucket
        let mut rng = rand::rngs::OsRng;
        let mut big_bytes = vec![0u8; 6_000];
        rng.fill_bytes(&mut big_bytes);
        let hex_payload: String = big_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let big_frame = sample_frame(
            FramePayload::SyncInfo {
                wallet_height: 42,
                info_hash: [0xAB; 32],
                info_hex: hex_payload,
            },
            &sk,
        );
        let sealed_big = seal_frame(&big_frame, &key, &mut rng).unwrap();
        assert_eq!(sealed_big.len(), 24 + 16_384 + 16);
        assert_eq!(
            unseal_frame(&sealed_big, &[0x11; 32], &key).unwrap(),
            big_frame
        );

        // Oversized frame > MAX_FRAME_DECOMPRESSED_BYTES rejected on seal_frame
        let oversized = sample_frame(
            FramePayload::SyncInfo {
                wallet_height: 1,
                info_hash: [0x01; 32],
                info_hex: "a".repeat(MAX_FRAME_DECOMPRESSED_BYTES + 100),
            },
            &sk,
        );
        assert!(matches!(
            seal_frame(&oversized, &key, &mut rng),
            Err(CryptoError::FrameTooLarge)
        ));

        // Truncated & non-bucket sealed inputs rejected cleanly
        assert!(unseal_frame(&sealed_big[..10], &[0x11; 32], &key).is_err());
        assert!(unseal_frame(&sealed_big[..sealed_big.len() - 1], &[0x11; 32], &key).is_err());

        // Inner vault_id mismatch even with matching AAD is rejected
        let valid_cbor = canonical_cbor(&big_frame).unwrap();
        let compressed = zstd::bulk::compress(&valid_cbor, 3).unwrap();
        let wrong_outer_vault = seal_raw_bytes_for_test(&[0x22; 32], &key, &compressed, false);
        assert!(matches!(
            unseal_frame(&wrong_outer_vault, &[0x22; 32], &key),
            Err(CryptoError::InvalidFrame(_))
        ));
    }

    #[test]
    fn rejects_oversized_decoder_window_even_for_small_output() {
        use std::io::Write;
        let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
        encoder
            .window_log(MAX_FRAME_DECOMPRESSED_BYTES.ilog2() + 1)
            .unwrap();
        encoder.write_all(b"small payload").unwrap();
        let compressed = encoder.finish().unwrap();
        let mut budget = usize::MAX;
        assert!(matches!(
            bounded_zstd_decompress(&compressed, &mut budget),
            Err(CryptoError::Decompression(_))
        ));
    }

    #[test]
    fn bounded_zstd_decompress_caps_capacity_at_max_and_rejects_overflow() {
        let mut budget = usize::MAX;
        let exact_max_raw = vec![0x5Au8; MAX_FRAME_DECOMPRESSED_BYTES];
        let compressed_exact = zstd::bulk::compress(&exact_max_raw, 3).unwrap();
        let decompressed = bounded_zstd_decompress(&compressed_exact, &mut budget).unwrap();
        assert_eq!(decompressed.len(), MAX_FRAME_DECOMPRESSED_BYTES);
        assert!(
            decompressed.capacity() <= MAX_FRAME_DECOMPRESSED_BYTES,
            "capacity {} exceeded MAX_FRAME_DECOMPRESSED_BYTES {}",
            decompressed.capacity(),
            MAX_FRAME_DECOMPRESSED_BYTES
        );

        let one_over_raw = vec![0x5Au8; MAX_FRAME_DECOMPRESSED_BYTES + 1];
        let compressed_over = zstd::bulk::compress(&one_over_raw, 3).unwrap();
        assert!(matches!(
            bounded_zstd_decompress(&compressed_over, &mut budget),
            Err(CryptoError::FrameTooLarge)
        ));

        // Valid near-4 MiB ConclaveFrame roundtrips cleanly
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let key = [0x44; 32];
        let max_frame = sample_frame(
            FramePayload::SyncInfo {
                wallet_height: 99,
                info_hash: [0xCD; 32],
                info_hex: "a".repeat(MAX_FRAME_DECOMPRESSED_BYTES - 512),
            },
            &sk,
        );
        let sealed = seal_frame(&max_frame, &key, &mut OsRng).unwrap();
        assert_eq!(unseal_frame(&sealed, &[0x11; 32], &key).unwrap(), max_frame);
    }
}
