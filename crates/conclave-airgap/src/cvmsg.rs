//! Bounded CVMSG v1 binary and ASCII-armored transport for opaque sealed frames.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use conclave_core::types::VaultId;

const MAGIC: &[u8; 6] = b"CVMSG\x01";
const HEADER_LEN: usize = 40;
const CHECKSUM_LEN: usize = 32;
const FRAME_LEN_BYTES: usize = 4;
const CHECKSUM_DOMAIN: &[u8] = b"conclave.cvmsg-checksum.v1";

const ARMOR_BEGIN: &str = "-----BEGIN CONCLAVE MESSAGE-----";
const ARMOR_END: &str = "-----END CONCLAVE MESSAGE-----";
const ARMOR_VERSION: &str = "Version: 1";
const ARMOR_VAULT: &str = "Vault: ";
const ARMOR_LINE_WIDTH: usize = 64;
const VAULT_PREFIX_LEN: usize = 8;

/// Maximum number of sealed frames in one bundle.
pub const MAX_FRAMES: usize = 256;
/// Maximum binary bundle size, including its header and checksum.
pub const MAX_BINARY_BYTES: usize = 8 * 1024 * 1024;
/// Maximum encoded armor size, including its headers and whitespace.
pub const MAX_ARMOR_BYTES: usize = 12 * 1024 * 1024;

/// A vault routing hint and its opaque sealed frames in delivery order.
#[derive(Clone, PartialEq, Eq)]
pub struct Bundle {
    pub vault_id: VaultId,
    pub frames: Vec<Vec<u8>>,
}

impl fmt::Debug for Bundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bundle")
            .field("frame_count", &self.frames.len())
            .finish_non_exhaustive()
    }
}

/// A malformed or oversized air-gap payload.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AirgapError {
    #[error("CVMSG bundle exceeds 8 MiB")]
    BundleTooLarge,
    #[error("CVMSG armor exceeds 12 MiB")]
    ArmorTooLarge,
    #[error("CVMSG bundle must contain 1 to 256 frames")]
    InvalidFrameCount,
    #[error("invalid CVMSG v1 binary header")]
    InvalidHeader,
    #[error("invalid CVMSG frame length or trailing bytes")]
    InvalidFrameLength,
    #[error("CVMSG checksum mismatch")]
    InvalidChecksum,
    #[error("invalid CVMSG v1 armor")]
    InvalidArmor,
    #[error("CVMSG armor vault prefix does not match binary header")]
    VaultPrefixMismatch,
    #[error("QR bundle exceeds 256 KiB, use a CVMSG file")]
    QrTooLarge,
    #[error("unsupported QR fragment size or count, use a CVMSG file")]
    QrFragmentLimit,
    #[error("invalid QR symbol or fountain data")]
    InvalidQr,
    #[error("QR symbol conflicts with the current transfer")]
    QrSessionMismatch,
}

/// Encode a bundle as CVMSG v1, with optional Base64 armor.
pub fn encode(bundle: &Bundle, armor: bool) -> Result<Vec<u8>, AirgapError> {
    let count = bundle.frames.len();
    validate_count(count)?;
    let size = bundle
        .frames
        .iter()
        .try_fold(HEADER_LEN + CHECKSUM_LEN, |size, frame| {
            if frame.is_empty() {
                return Err(AirgapError::InvalidFrameLength);
            }
            size.checked_add(FRAME_LEN_BYTES)
                .and_then(|size| size.checked_add(frame.len()))
                .filter(|&size| size <= MAX_BINARY_BYTES)
                .ok_or(AirgapError::BundleTooLarge)
        })?;

    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&bundle.vault_id);
    bytes.extend_from_slice(&(count as u16).to_be_bytes());
    for frame in &bundle.frames {
        bytes.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        bytes.extend_from_slice(frame);
    }
    bytes.extend_from_slice(checksum(&bytes).as_bytes());

    if armor {
        Ok(encode_armor(&bytes, &bundle.vault_id))
    } else {
        Ok(bytes)
    }
}

/// Decode and validate CVMSG v1 binary or armor, retaining frames as opaque bytes.
pub fn decode(input: &[u8]) -> Result<Bundle, AirgapError> {
    if input.starts_with(ARMOR_BEGIN.as_bytes()) {
        decode_armor(input)
    } else {
        decode_binary(input)
    }
}

pub(crate) fn decode_binary(bytes: &[u8]) -> Result<Bundle, AirgapError> {
    if bytes.len() > MAX_BINARY_BYTES {
        return Err(AirgapError::BundleTooLarge);
    }
    let (payload, trailer) = bytes
        .len()
        .checked_sub(CHECKSUM_LEN)
        .and_then(|end| bytes.split_at_checked(end))
        .ok_or(AirgapError::InvalidHeader)?;
    let (header, mut entries) = payload
        .split_first_chunk::<HEADER_LEN>()
        .filter(|(header, _)| header.starts_with(MAGIC))
        .ok_or(AirgapError::InvalidHeader)?;
    let count = usize::from(u16::from_be_bytes([header[38], header[39]]));
    validate_count(count)?;
    if checksum(payload).as_bytes() != trailer {
        return Err(AirgapError::InvalidChecksum);
    }

    let mut frames: [&[u8]; MAX_FRAMES] = [&[]; MAX_FRAMES];
    let frames = &mut frames[..count];
    for frame in frames.iter_mut() {
        let (length, rest) = entries
            .split_first_chunk::<FRAME_LEN_BYTES>()
            .ok_or(AirgapError::InvalidFrameLength)?;
        let length = usize::try_from(u32::from_be_bytes(*length))
            .ok()
            .filter(|&length| length > 0)
            .ok_or(AirgapError::InvalidFrameLength)?;
        (*frame, entries) = rest
            .split_at_checked(length)
            .ok_or(AirgapError::InvalidFrameLength)?;
    }
    if !entries.is_empty() {
        return Err(AirgapError::InvalidFrameLength);
    }

    let mut vault_id = VaultId::default();
    vault_id.copy_from_slice(&header[MAGIC.len()..38]);
    Ok(Bundle {
        vault_id,
        frames: frames.iter().map(|frame| frame.to_vec()).collect(),
    })
}

fn validate_count(count: usize) -> Result<(), AirgapError> {
    if (1..=MAX_FRAMES).contains(&count) {
        Ok(())
    } else {
        Err(AirgapError::InvalidFrameCount)
    }
}

fn checksum(bytes: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHECKSUM_DOMAIN);
    hasher.update(bytes);
    hasher.finalize()
}

fn encode_armor(bytes: &[u8], vault_id: &VaultId) -> Vec<u8> {
    let encoded = STANDARD.encode(bytes);
    let prefix = hex::encode(&vault_id[..VAULT_PREFIX_LEN]);
    let header = format!("{ARMOR_BEGIN}\n{ARMOR_VERSION}\n{ARMOR_VAULT}{prefix}\n\n");
    let mut armor = Vec::with_capacity(
        header.len()
            + encoded.len()
            + encoded.len().div_ceil(ARMOR_LINE_WIDTH)
            + ARMOR_END.len()
            + 1,
    );
    armor.extend_from_slice(header.as_bytes());
    for line in encoded.as_bytes().chunks(ARMOR_LINE_WIDTH) {
        armor.extend_from_slice(line);
        armor.push(b'\n');
    }
    armor.extend_from_slice(ARMOR_END.as_bytes());
    armor.push(b'\n');
    armor
}

fn decode_armor(input: &[u8]) -> Result<Bundle, AirgapError> {
    if input.len() > MAX_ARMOR_BYTES {
        return Err(AirgapError::ArmorTooLarge);
    }
    let text = std::str::from_utf8(input).map_err(|_| AirgapError::InvalidArmor)?;
    let mut lines = text.lines();
    if lines.next() != Some(ARMOR_BEGIN) || lines.next() != Some(ARMOR_VERSION) {
        return Err(AirgapError::InvalidArmor);
    }
    let displayed_prefix = lines
        .next()
        .and_then(|line| line.strip_prefix(ARMOR_VAULT))
        .ok_or(AirgapError::InvalidArmor)?;
    let mut prefix = [0; VAULT_PREFIX_LEN];
    hex::decode_to_slice(displayed_prefix, &mut prefix).map_err(|_| AirgapError::InvalidArmor)?;

    if lines.next() != Some("") || lines.next_back() != Some(ARMOR_END) {
        return Err(AirgapError::InvalidArmor);
    }
    let mut encoded_len = 0;
    let mut last_line = "";
    for line in lines.clone() {
        if line.is_empty() {
            return Err(AirgapError::InvalidArmor);
        }
        encoded_len += line.len();
        last_line = line;
    }
    if encoded_len == 0 || encoded_len % 4 != 0 {
        return Err(AirgapError::InvalidArmor);
    }
    // Line wrapping may split a Base64 quantum, including its padding.
    let padding = lines
        .clone()
        .rev()
        .flat_map(|line| line.bytes().rev())
        .take(2)
        .take_while(|&byte| byte == b'=')
        .count();
    let decoded_len = encoded_len / 4 * 3 - padding;
    if decoded_len > MAX_BINARY_BYTES {
        return Err(AirgapError::BundleTooLarge);
    }

    let mut bytes = vec![0; decoded_len];
    let decoded = if last_line.len() == encoded_len {
        STANDARD.decode_slice(last_line, &mut bytes)
    } else {
        let mut encoded = Vec::with_capacity(encoded_len);
        for line in lines {
            encoded.extend_from_slice(line.as_bytes());
        }
        STANDARD.decode_slice(encoded, &mut bytes)
    };
    if decoded.map_err(|_| AirgapError::InvalidArmor)? != decoded_len {
        return Err(AirgapError::InvalidArmor);
    }

    let bundle = decode_binary(&bytes)?;
    if bundle.vault_id[..VAULT_PREFIX_LEN] != prefix {
        return Err(AirgapError::VaultPrefixMismatch);
    }
    Ok(bundle)
}
