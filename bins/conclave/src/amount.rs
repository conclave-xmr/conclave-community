use conclave_core::types::Network;
use tiny_keccak::{Hasher, Keccak};

use crate::effects::AppError;

/// Number of atomic piconero in 1 XMR (`10^12`).
pub const PICONERO_PER_XMR: u64 = 1_000_000_000_000;

const MONERO_BASE58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const FULL_BLOCK_SIZE: usize = 8;
const FULL_ENCODED_BLOCK_SIZE: usize = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MoneroAddressKind {
    Standard,
    Integrated,
    Subaddress,
}

/// Parses a positive decimal XMR string into exact atomic piconero (`1 XMR = 10^12 piconero`).
///
/// Rejects zero amounts, negative/signed strings, non-decimal formats, excess precision
/// (`> 12` fractional digits), and `u64` piconero overflow without floating-point rounding.
pub fn parse_xmr(raw: &str) -> Result<u64, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "XMR amount must not be empty".into(),
        ));
    }
    if trimmed.starts_with('+') || trimmed.starts_with('-') {
        return Err(AppError::InvalidInput(
            "XMR amount must be an unsigned decimal number".into(),
        ));
    }

    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.contains('.') {
                return Err(AppError::InvalidInput(format!(
                    "malformed decimal XMR amount '{trimmed}'"
                )));
            }
            (w, f)
        }
        None => (trimmed, ""),
    };

    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(AppError::InvalidInput(format!(
            "XMR amount '{trimmed}' contains invalid non-digit characters"
        )));
    }

    if frac_str.len() > 12 {
        return Err(AppError::InvalidInput(format!(
            "XMR amount '{trimmed}' exceeds 12 decimal places (1 piconero precision)"
        )));
    }

    let whole: u64 = whole_str.parse().map_err(|_| {
        AppError::InvalidInput(format!("XMR amount '{trimmed}' overflows u64 piconero"))
    })?;
    let whole_pico = whole.checked_mul(PICONERO_PER_XMR).ok_or_else(|| {
        AppError::InvalidInput(format!("XMR amount '{trimmed}' overflows u64 piconero"))
    })?;

    let frac_pico = if frac_str.is_empty() {
        0
    } else {
        let frac_val: u64 = frac_str.parse().map_err(|_| {
            AppError::InvalidInput(format!("XMR amount '{trimmed}' overflows u64 piconero"))
        })?;
        let scale = 10u64.pow(u32::try_from(12 - frac_str.len()).unwrap_or(0));
        frac_val.checked_mul(scale).ok_or_else(|| {
            AppError::InvalidInput(format!("XMR amount '{trimmed}' overflows u64 piconero"))
        })?
    };

    let total = whole_pico.checked_add(frac_pico).ok_or_else(|| {
        AppError::InvalidInput(format!("XMR amount '{trimmed}' overflows u64 piconero"))
    })?;
    if total == 0 {
        return Err(AppError::InvalidInput(
            "XMR amount must be greater than zero".into(),
        ));
    }
    Ok(total)
}

/// Formats atomic piconero as an exact 12-decimal XMR string.
pub fn format_xmr(piconero: u64) -> String {
    let whole = piconero / PICONERO_PER_XMR;
    let frac = piconero % PICONERO_PER_XMR;
    format!("{whole}.{frac:012}")
}

/// Validates a Monero Base58 address's encoding, Keccak-256 checksum, payload length,
/// and network magic byte against `expected_network`.
pub fn validate_monero_address(address: &str, expected_network: Network) -> Result<(), AppError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "Monero destination address must not be empty".into(),
        ));
    }

    let decoded = decode_monero_base58(trimmed)?;
    if decoded.len() < 5 {
        return Err(AppError::InvalidInput(
            "Monero address payload too short".into(),
        ));
    }

    let (body, checksum) = decoded.split_at(decoded.len() - 4);
    let mut keccak = Keccak::v256();
    keccak.update(body);
    let mut digest = [0u8; 32];
    keccak.finalize(&mut digest);
    if &digest[..4] != checksum {
        return Err(AppError::InvalidInput(
            "Monero address checksum verification failed".into(),
        ));
    }

    let (actual_network, kind) = classify_network_prefix(body[0])?;
    let expected_len = match kind {
        MoneroAddressKind::Standard | MoneroAddressKind::Subaddress => 69,
        MoneroAddressKind::Integrated => 77,
    };
    if decoded.len() != expected_len {
        return Err(AppError::InvalidInput(format!(
            "Monero address decoded length {} does not match expected {expected_len} bytes",
            decoded.len()
        )));
    }
    if actual_network != expected_network {
        return Err(AppError::InvalidInput(format!(
            "Monero address network '{}' does not match vault network '{}'",
            actual_network.as_str(),
            expected_network.as_str()
        )));
    }
    Ok(())
}

fn classify_network_prefix(prefix: u8) -> Result<(Network, MoneroAddressKind), AppError> {
    match prefix {
        18 => Ok((Network::Mainnet, MoneroAddressKind::Standard)),
        19 => Ok((Network::Mainnet, MoneroAddressKind::Integrated)),
        42 => Ok((Network::Mainnet, MoneroAddressKind::Subaddress)),
        24 => Ok((Network::Stagenet, MoneroAddressKind::Standard)),
        25 => Ok((Network::Stagenet, MoneroAddressKind::Integrated)),
        36 => Ok((Network::Stagenet, MoneroAddressKind::Subaddress)),
        53 => Ok((Network::Testnet, MoneroAddressKind::Standard)),
        54 => Ok((Network::Testnet, MoneroAddressKind::Integrated)),
        63 => Ok((Network::Testnet, MoneroAddressKind::Subaddress)),
        other => Err(AppError::InvalidInput(format!(
            "unrecognized Monero address network prefix {other}"
        ))),
    }
}

fn decoded_block_size(encoded_len: usize) -> Option<usize> {
    match encoded_len {
        2 => Some(1),
        3 => Some(2),
        5 => Some(3),
        6 => Some(4),
        7 => Some(5),
        9 => Some(6),
        10 => Some(7),
        11 => Some(8),
        _ => None,
    }
}

fn decode_monero_base58(input: &str) -> Result<Vec<u8>, AppError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Err(AppError::InvalidInput(
            "empty Monero Base58 address".into(),
        ));
    }

    let full_blocks = bytes.len() / FULL_ENCODED_BLOCK_SIZE;
    let rem = bytes.len() % FULL_ENCODED_BLOCK_SIZE;
    let last_block_bytes = if rem == 0 {
        0
    } else {
        decoded_block_size(rem).ok_or_else(|| {
            AppError::InvalidInput("invalid Monero Base58 encoded length".into())
        })?
    };

    let mut out = Vec::with_capacity(full_blocks * FULL_BLOCK_SIZE + last_block_bytes);
    for chunk in bytes.chunks(FULL_ENCODED_BLOCK_SIZE) {
        let out_bytes = if chunk.len() == FULL_ENCODED_BLOCK_SIZE {
            FULL_BLOCK_SIZE
        } else {
            last_block_bytes
        };
        let mut val: u128 = 0;
        for &ch in chunk {
            let digit = MONERO_BASE58_ALPHABET
                .iter()
                .position(|&c| c == ch)
                .ok_or_else(|| {
                    AppError::InvalidInput("invalid Base58 character in Monero address".into())
                })?;
            val = val
                .checked_mul(58)
                .and_then(|v| v.checked_add(digit as u128))
                .ok_or_else(|| {
                    AppError::InvalidInput("Monero Base58 block arithmetic overflow".into())
                })?;
        }
        let max_val = if out_bytes == 8 {
            u128::from(u64::MAX)
        } else {
            (1u128 << (out_bytes * 8)) - 1
        };
        if val > max_val {
            return Err(AppError::InvalidInput(
                "Monero Base58 block value exceeds byte capacity".into(),
            ));
        }
        let be = val.to_be_bytes();
        out.extend_from_slice(&be[16 - out_bytes..]);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn encode_test_addr(prefix: u8, payload_len: usize, seed: u8) -> String {
        const BLOCK_ENC: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
        let mut raw = vec![seed; payload_len];
        raw[0] = prefix;
        let mut k = Keccak::v256();
        k.update(&raw);
        let mut digest = [0u8; 32];
        k.finalize(&mut digest);
        raw.extend_from_slice(&digest[..4]);

        let mut out = String::new();
        for chunk in raw.chunks(8) {
            let enc_len = BLOCK_ENC[chunk.len()];
            let mut val = 0u128;
            for &b in chunk {
                val = (val << 8) | u128::from(b);
            }
            let mut buf = vec!['1'; enc_len];
            for i in (0..enc_len).rev() {
                let rem = (val % 58) as usize;
                val /= 58;
                buf[i] = MONERO_BASE58_ALPHABET[rem] as char;
            }
            out.extend(buf);
        }
        out
    }

    #[test]
    fn parse_and_format_xmr_precision_and_bounds() {
        assert_eq!(parse_xmr("0.000000000001").unwrap(), 1);
        assert_eq!(parse_xmr("1").unwrap(), 1_000_000_000_000);
        assert_eq!(parse_xmr("1.5").unwrap(), 1_500_000_000_000);
        assert_eq!(parse_xmr("18446744.073709551615").unwrap(), u64::MAX);
        assert_eq!(format_xmr(1), "0.000000000001");
        assert_eq!(format_xmr(u64::MAX), "18446744.073709551615");

        assert!(parse_xmr("").is_err());
        assert!(parse_xmr("0").is_err());
        assert!(parse_xmr("0.000000000000").is_err());
        assert!(parse_xmr("0.0000000000001").is_err());
        assert!(parse_xmr("18446744.073709551616").is_err());
        assert!(parse_xmr("-0.1").is_err());
        assert!(parse_xmr("+1").is_err());
        assert!(parse_xmr(".5").is_err());
        assert!(parse_xmr("1.").is_err());
    }

    #[test]
    fn monero_address_validation_checks_checksum_kind_and_network() {
        // Real Monero mainnet addresses
        let mainnet_a = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        let mainnet_b = "48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD";
        validate_monero_address(mainnet_a, Network::Mainnet).unwrap();
        validate_monero_address(mainnet_b, Network::Mainnet).unwrap();
        assert!(validate_monero_address(mainnet_a, Network::Stagenet).is_err());
        assert!(validate_monero_address(mainnet_a, Network::Testnet).is_err());

        // Corrupted checksum
        let mut bad = mainnet_a.to_string();
        bad.pop();
        bad.push('B');
        assert!(validate_monero_address(&bad, Network::Mainnet).is_err());

        // Generated addresses across all 3 networks and 3 address types
        for (net, std_p, int_p, sub_p) in [
            (Network::Mainnet, 18, 19, 42),
            (Network::Stagenet, 24, 25, 36),
            (Network::Testnet, 53, 54, 63),
        ] {
            let s = encode_test_addr(std_p, 65, 0x11);
            let i = encode_test_addr(int_p, 73, 0x22);
            let u = encode_test_addr(sub_p, 65, 0x33);
            validate_monero_address(&s, net).unwrap();
            validate_monero_address(&i, net).unwrap();
            validate_monero_address(&u, net).unwrap();
        }
    }
}
