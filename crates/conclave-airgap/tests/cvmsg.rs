use base64::{Engine as _, engine::general_purpose::STANDARD};
use conclave_airgap::cvmsg::{AirgapError, Bundle, decode, encode};
use proptest::prelude::*;

const MAX_BINARY: usize = 8 * 1024 * 1024;
const MAX_ARMOR: usize = 12 * 1024 * 1024;
const VAULT: [u8; 32] = [0x8c; 32];

fn checked(mut bytes: Vec<u8>) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"conclave.cvmsg-checksum.v1");
    hasher.update(&bytes);
    bytes.extend_from_slice(hasher.finalize().as_bytes());
    bytes
}

fn binary(count: u16, entries: &[u8]) -> Vec<u8> {
    let mut bytes = b"CVMSG\x01".to_vec();
    bytes.extend_from_slice(&VAULT);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(entries);
    checked(bytes)
}

fn armored(bytes: &[u8], version: &str, prefix: &str) -> Vec<u8> {
    format!(
        "-----BEGIN CONCLAVE MESSAGE-----\nVersion: {version}\nVault: {prefix}\n\n{}\n-----END CONCLAVE MESSAGE-----\n",
        STANDARD.encode(bytes)
    )
    .into_bytes()
}

proptest! {
    #[test]
    fn cvmsg_roundtrip(
        vault_id in any::<[u8; 32]>(),
        frames in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..1024), 1..16),
    ) {
        let bundle = Bundle { vault_id, frames };
        for armor in [false, true] {
            let bytes = encode(&bundle, armor).map_err(|error| TestCaseError::fail(error.to_string()))?;
            prop_assert_eq!(decode(&bytes), Ok(bundle.clone()));
        }
    }
}

#[test]
fn cvmsg_wire_vectors() -> Result<(), AirgapError> {
    let fixture = binary(2, &[0, 0, 0, 3, 0xff, 0x80, 0x25, 0, 0, 0, 1, 0]);
    let bundle = Bundle {
        vault_id: VAULT,
        frames: vec![vec![0xff, 0x80, 0x25], vec![0]],
    };
    assert_eq!(decode(&fixture)?, bundle);
    assert_eq!(encode(&bundle, false)?, fixture);
    let armor = armored(&fixture, "1", "8c8c8c8c8c8c8c8c");
    assert_eq!(decode(&armor)?, bundle);
    let armor_crlf = String::from_utf8_lossy(&armor).replace('\n', "\r\n");
    assert_eq!(decode(armor_crlf.as_bytes())?, bundle);
    let emitted = encode(&bundle, true)?;
    let text = String::from_utf8_lossy(&emitted);
    assert!(
        text.starts_with(
            "-----BEGIN CONCLAVE MESSAGE-----\nVersion: 1\nVault: 8c8c8c8c8c8c8c8c\n\n"
        )
    );
    Ok(())
}

#[test]
fn cvmsg_reject_binary() {
    let valid = binary(1, &[0, 0, 0, 1, 42]);
    for end in 0..valid.len() {
        assert!(decode(&valid[..end]).is_err(), "truncation at {end}");
    }

    let mut wrong_magic = valid[..valid.len() - 32].to_vec();
    wrong_magic[0] = b'X';
    assert!(decode(&checked(wrong_magic)).is_err());
    let mut wrong_version = valid[..valid.len() - 32].to_vec();
    wrong_version[5] = 2;
    assert!(decode(&checked(wrong_version)).is_err());

    let mut corrupt_checksum = valid.clone();
    let last = corrupt_checksum.len() - 1;
    corrupt_checksum[last] ^= 1;
    assert!(decode(&corrupt_checksum).is_err());

    let mut trailing = valid;
    trailing.push(0);
    assert!(decode(&trailing).is_err());
    assert!(decode(&binary(1, &[0, 0, 0, 1, 42, 0])).is_err());
    assert!(decode(&binary(1, &[0, 0, 0, 0])).is_err());
    assert!(decode(&binary(1, &u32::MAX.to_be_bytes())).is_err());
    assert!(decode(&binary(1, &[0, 0, 0, 2, 42])).is_err());
    assert!(decode(&binary(2, &[0, 0, 0, 1, 42, 0, 0, 0])).is_err());
}

#[test]
fn cvmsg_reject_armor() {
    let fixture = binary(1, &[0, 0, 0, 1, 42]);
    for (version, prefix) in [
        ("2", "8c8c8c8c8c8c8c8c"),
        ("1", "9c8c8c8c8c8c8c8c"),
        ("1", "8c8c8c8c8c8c8c"),
        ("1", "8c8c8c8c8c8c8c8z"),
    ] {
        assert!(decode(&armored(&fixture, version, prefix)).is_err());
    }

    let valid = armored(&fixture, "1", "8c8c8c8c8c8c8c8c");
    let text = String::from_utf8_lossy(&valid);
    for invalid in [
        format!("header\n{text}"),
        format!("{text}\n"),
        format!("{text}{text}"),
        text.replace("Version: 1\n", "Version: 1\nVersion: 1\n"),
        text.replace("Vault: ", "vault: "),
        text.replace("\n\n", "\n\n\n"),
        text.replace("Q1Z", "Q1!"),
        text.replace("\n-----END", "\n\n-----END"),
        text.replace("END CONCLAVE MESSAGE", "END OTHER MESSAGE"),
    ] {
        assert!(decode(invalid.as_bytes()).is_err());
    }
}

#[test]
fn cvmsg_frame_limits() -> Result<(), AirgapError> {
    let mut bundle = Bundle {
        vault_id: VAULT,
        frames: vec![vec![42]; 256],
    };
    let entries = [0, 0, 0, 1, 42];
    assert_eq!(decode(&binary(256, &entries.repeat(256)))?, bundle);
    assert_eq!(encode(&bundle, false)?, binary(256, &entries.repeat(256)));
    bundle.frames.push(vec![42]);
    assert!(encode(&bundle, false).is_err());
    assert!(decode(&binary(257, &entries.repeat(257))).is_err());
    bundle.frames.clear();
    assert!(encode(&bundle, false).is_err());
    assert!(decode(&binary(0, &[])).is_err());
    bundle.frames.push(Vec::new());
    assert!(encode(&bundle, false).is_err());
    Ok(())
}

#[test]
fn cvmsg_byte_limits() -> Result<(), AirgapError> {
    let mut bundle = Bundle {
        vault_id: VAULT,
        frames: vec![vec![42; MAX_BINARY - 40 - 4 - 32]],
    };
    let bytes = encode(&bundle, false)?;
    assert_eq!(bytes.len(), MAX_BINARY);
    assert_eq!(decode(&bytes)?, bundle);
    assert_eq!(decode(&encode(&bundle, true)?)?, bundle);

    // Insert line breaks into the Base64 body until the armored input is exactly 12 MiB.
    let armor = armored(&bytes, "1", "8c8c8c8c8c8c8c8c");
    let body = armor
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|offset| offset + 2)
        .ok_or(AirgapError::InvalidArmor)?;
    let extra_lines = MAX_ARMOR - armor.len();
    let mut exact_armor = armor[..body].to_vec();
    for chunk in armor[body..body + 4 * extra_lines].chunks_exact(4) {
        exact_armor.extend_from_slice(chunk);
        exact_armor.push(b'\n');
    }
    exact_armor.extend_from_slice(&armor[body + 4 * extra_lines..]);
    assert_eq!(exact_armor.len(), MAX_ARMOR);
    assert_eq!(decode(&exact_armor)?, bundle);
    exact_armor.insert(body - 1, b'\r');
    assert_eq!(exact_armor.len(), MAX_ARMOR + 1);
    assert_eq!(decode(&exact_armor), Err(AirgapError::ArmorTooLarge));

    bundle.frames[0].push(42);
    assert_eq!(encode(&bundle, false), Err(AirgapError::BundleTooLarge));
    assert_eq!(encode(&bundle, true), Err(AirgapError::BundleTooLarge));
    let mut entries = (bundle.frames[0].len() as u32).to_be_bytes().to_vec();
    entries.extend_from_slice(&bundle.frames[0]);
    let oversized = binary(1, &entries);
    assert_eq!(oversized.len(), MAX_BINARY + 1);
    assert_eq!(decode(&oversized), Err(AirgapError::BundleTooLarge));
    assert_eq!(
        decode(&armored(&oversized, "1", "8c8c8c8c8c8c8c8c")),
        Err(AirgapError::BundleTooLarge)
    );
    Ok(())
}
