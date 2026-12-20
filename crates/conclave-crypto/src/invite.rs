use std::fmt;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use conclave_core::types::{Network, canonical_cbor};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use url::Url;

use crate::error::CryptoError;

/// Decoded vault invitation parameters shared via `conclave://join?...` URI or `cv1...` Bech32m token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteParams {
    pub version: u8,
    pub network: Network,
    pub threshold_m: u16,
    pub total_n: u16,
    pub room_seed: [u8; 32],
    pub relay_urls: Vec<String>,
    pub name: Option<String>,
    pub airgap_only: bool,
}

#[derive(Clone, Copy)]
struct SeedBytes([u8; 32]);

impl Serialize for SeedBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SeedBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeedVisitor;

        impl<'de> de::Visitor<'de> for SeedVisitor {
            type Value = SeedBytes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 32-byte CBOR byte string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 32] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                Ok(SeedBytes(arr))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                self.visit_bytes(&v)
            }
        }

        deserializer.deserialize_bytes(SeedVisitor)
    }
}

fn validate_relay_url(raw: &str) -> Result<(), CryptoError> {
    if !(raw.starts_with("wss://") || raw.starts_with("ws://")) {
        return Err(CryptoError::InvalidInvite(format!(
            "relay URL must start with wss:// or ws://: {raw}"
        )));
    }
    let parsed = Url::parse(raw)?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(CryptoError::InvalidInvite(format!(
            "relay URL missing host: {raw}"
        )));
    }
    Ok(())
}

fn set_unique<T>(slot: &mut Option<T>, key: &str, value: T) -> Result<(), CryptoError> {
    if slot.is_some() {
        return Err(CryptoError::InvalidInvite(format!(
            "duplicate query parameter: {key}"
        )));
    }
    *slot = Some(value);
    Ok(())
}

impl InviteParams {
    /// Validates all protocol bounds and relay formatting rules (`specs/03-crypto-and-envelopes.md` §3.1).
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.version != 1 {
            return Err(CryptoError::InvalidInvite(format!(
                "unsupported invite version: {}",
                self.version
            )));
        }
        if !(1..=16).contains(&self.total_n) {
            return Err(CryptoError::InvalidInvite(format!(
                "total_n must be in 1..=16, got {}",
                self.total_n
            )));
        }
        if !(1..=self.total_n).contains(&self.threshold_m) {
            return Err(CryptoError::InvalidInvite(format!(
                "threshold_m must be in 1..={}, got {}",
                self.total_n, self.threshold_m
            )));
        }
        if let Some(name) = self.name.as_ref().filter(|name| name.len() > 48) {
            return Err(CryptoError::InvalidInvite(format!(
                "invite name exceeds 48 bytes ({} bytes)",
                name.len()
            )));
        }
        if !self.airgap_only && self.relay_urls.is_empty() {
            return Err(CryptoError::InvalidInvite(
                "at least one relay URL is required unless airgap_only is true".into(),
            ));
        }
        for relay in &self.relay_urls {
            validate_relay_url(relay)?;
        }
        Ok(())
    }

    /// Encodes these invite parameters as a `conclave://join?...` URI.
    pub fn to_uri(&self) -> Result<String, CryptoError> {
        self.validate()?;
        let mut url = Url::parse("conclave://join")?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("v", &self.version.to_string());
            pairs.append_pair("net", self.network.as_str());
            pairs.append_pair("m", &self.threshold_m.to_string());
            pairs.append_pair("n", &self.total_n.to_string());
            let seed_b64 = URL_SAFE_NO_PAD.encode(self.room_seed);
            pairs.append_pair("seed", &seed_b64);
            for relay in &self.relay_urls {
                pairs.append_pair("r", relay);
            }
            if let Some(ref name) = self.name {
                pairs.append_pair("name", name);
            }
            if self.airgap_only {
                pairs.append_pair("airgap", "1");
            }
        }
        Ok(url.into())
    }

    /// Parses and validates a `conclave://join?...` URI.
    pub fn from_uri(uri: &str) -> Result<Self, CryptoError> {
        let url = Url::parse(uri.trim())?;
        if url.scheme() != "conclave" {
            return Err(CryptoError::InvalidInvite(format!(
                "expected scheme 'conclave', got '{}'",
                url.scheme()
            )));
        }
        if url.host_str() != Some("join") || !(url.path().is_empty() || url.path() == "/") {
            return Err(CryptoError::InvalidInvite(
                "URI authority/path must be conclave://join".into(),
            ));
        }

        let mut version: Option<u8> = None;
        let mut network: Option<Network> = None;
        let mut threshold_m: Option<u16> = None;
        let mut total_n: Option<u16> = None;
        let mut room_seed: Option<[u8; 32]> = None;
        let mut relay_urls: Vec<String> = Vec::new();
        let mut name: Option<String> = None;
        let mut airgap: Option<bool> = None;

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "v" => {
                    let parsed = v.parse::<u8>().map_err(|e| {
                        CryptoError::InvalidInvite(format!("invalid version 'v': {e}"))
                    })?;
                    set_unique(&mut version, "v", parsed)?;
                }
                "net" => {
                    let parsed = Network::from_str_name(&v).ok_or_else(|| {
                        CryptoError::InvalidInvite(format!("invalid network 'net': {v}"))
                    })?;
                    set_unique(&mut network, "net", parsed)?;
                }
                "m" => {
                    let parsed = v.parse::<u16>().map_err(|e| {
                        CryptoError::InvalidInvite(format!("invalid threshold 'm': {e}"))
                    })?;
                    set_unique(&mut threshold_m, "m", parsed)?;
                }
                "n" => {
                    let parsed = v.parse::<u16>().map_err(|e| {
                        CryptoError::InvalidInvite(format!("invalid total 'n': {e}"))
                    })?;
                    set_unique(&mut total_n, "n", parsed)?;
                }
                "seed" => {
                    let decoded = URL_SAFE_NO_PAD.decode(v.as_ref())?;
                    let seed_arr: [u8; 32] = decoded.try_into().map_err(|vec: Vec<u8>| {
                        CryptoError::InvalidInvite(format!(
                            "seed must be 32 bytes, got {}",
                            vec.len()
                        ))
                    })?;
                    set_unique(&mut room_seed, "seed", seed_arr)?;
                }
                "r" => {
                    relay_urls.push(v.into_owned());
                }
                "name" => {
                    set_unique(&mut name, "name", v.into_owned())?;
                }
                "airgap" => {
                    let flag = match v.as_ref() {
                        "1" | "true" => true,
                        "0" | "false" => false,
                        other => {
                            return Err(CryptoError::InvalidInvite(format!(
                                "invalid airgap flag: {other}"
                            )));
                        }
                    };
                    set_unique(&mut airgap, "airgap", flag)?;
                }
                _ => {}
            }
        }

        let params = Self {
            version: version
                .ok_or_else(|| CryptoError::InvalidInvite("missing 'v' parameter".into()))?,
            network: network
                .ok_or_else(|| CryptoError::InvalidInvite("missing 'net' parameter".into()))?,
            threshold_m: threshold_m
                .ok_or_else(|| CryptoError::InvalidInvite("missing 'm' parameter".into()))?,
            total_n: total_n
                .ok_or_else(|| CryptoError::InvalidInvite("missing 'n' parameter".into()))?,
            room_seed: room_seed
                .ok_or_else(|| CryptoError::InvalidInvite("missing 'seed' parameter".into()))?,
            relay_urls,
            name,
            airgap_only: airgap.unwrap_or(false),
        };
        params.validate()?;
        Ok(params)
    }

    /// Encodes `(v, net_u8, m, n, room_seed_bytes, relay_urls)` as canonical CBOR inside Bech32m `cv1...`.
    pub fn to_bech32m(&self) -> Result<String, CryptoError> {
        self.validate()?;
        let tuple = (
            self.version,
            self.network.as_u8(),
            self.threshold_m,
            self.total_n,
            SeedBytes(self.room_seed),
            &self.relay_urls,
        );
        let cbor = canonical_cbor(&tuple)?;
        let hrp = Hrp::parse("cv").map_err(|e| CryptoError::Bech32(e.to_string()))?;
        bech32::encode::<Bech32m>(hrp, &cbor).map_err(|e| CryptoError::Bech32(e.to_string()))
    }

    /// Decodes and validates a compact Bech32m `cv1...` invite token.
    pub fn from_bech32m(s: &str) -> Result<Self, CryptoError> {
        let checked = CheckedHrpstring::new::<Bech32m>(s.trim())
            .map_err(|e| CryptoError::Bech32(e.to_string()))?;
        let expected_hrp = Hrp::parse("cv").map_err(|e| CryptoError::Bech32(e.to_string()))?;
        if checked.hrp() != expected_hrp {
            return Err(CryptoError::Bech32(format!(
                "expected HRP 'cv', got '{}'",
                checked.hrp()
            )));
        }

        let cbor: Vec<u8> = checked.byte_iter().collect();
        let mut cursor = Cursor::new(&cbor);
        let (version, net_u8, threshold_m, total_n, seed_bytes, relay_urls): (
            u8,
            u8,
            u16,
            u16,
            SeedBytes,
            Vec<String>,
        ) = ciborium::from_reader(&mut cursor)
            .map_err(|e| CryptoError::Serialization(e.to_string()))?;
        if cursor.position() as usize != cbor.len() {
            return Err(CryptoError::Serialization(
                "trailing bytes after invite CBOR payload".into(),
            ));
        }

        let network = Network::from_u8(net_u8).ok_or_else(|| {
            CryptoError::InvalidInvite(format!("invalid network tag in Bech32m: {net_u8}"))
        })?;

        let params = Self {
            version,
            network,
            threshold_m,
            total_n,
            room_seed: seed_bytes.0,
            airgap_only: relay_urls.is_empty(),
            relay_urls,
            name: None,
        };
        params.validate()?;
        Ok(params)
    }

    /// Parses either a `conclave://join?...` URI or a `cv1...` Bech32m compact invite token.
    pub fn parse_any(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        if trimmed.starts_with("conclave://") {
            Self::from_uri(trimmed)
        } else if trimmed.starts_with("cv1") || trimmed.starts_with("CV1") {
            Self::from_bech32m(trimmed)
        } else {
            Err(CryptoError::InvalidInvite(
                "invite must start with 'conclave://' or 'cv1'".into(),
            ))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use conclave_core::types::Network;

    #[test]
    fn uri_and_bech32m_roundtrip_and_validation() {
        let params = InviteParams {
            version: 1,
            network: Network::Mainnet,
            threshold_m: 2,
            total_n: 3,
            room_seed: [0x55; 32],
            relay_urls: vec!["wss://nos.lol".into(), "ws://abc123.onion".into()],
            name: Some("Treasury".into()),
            airgap_only: false,
        };
        let uri = params.to_uri().unwrap();
        assert!(uri.starts_with("conclave://join?"));
        assert_eq!(InviteParams::parse_any(&uri).unwrap(), params);

        let cv = params.to_bech32m().unwrap();
        assert!(cv.starts_with("cv1"));
        // Bech32m tuple omits display name per spec 03 §3.2
        let decoded_cv = InviteParams::parse_any(&cv).unwrap();
        assert_eq!(decoded_cv.room_seed, params.room_seed);
        assert_eq!(decoded_cv.relay_urls, params.relay_urls);
        assert_eq!(decoded_cv.name, None);
        assert_eq!(decoded_cv.network, Network::Mainnet);
        assert_eq!(decoded_cv.threshold_m, 2);
        assert_eq!(decoded_cv.total_n, 3);
        assert!(!decoded_cv.airgap_only);

        let bad = InviteParams {
            threshold_m: 4,
            ..params.clone()
        };
        assert!(bad.validate().is_err());
        let long_name = InviteParams {
            name: Some("x".repeat(49)),
            ..params.clone()
        };
        assert!(long_name.validate().is_err());
        let no_relays = InviteParams {
            relay_urls: vec![],
            ..params
        };
        assert!(no_relays.validate().is_err());
    }

    #[test]
    fn airgap_and_edge_cases_validation() {
        let airgap = InviteParams {
            version: 1,
            network: Network::Stagenet,
            threshold_m: 1,
            total_n: 16,
            room_seed: [0xAB; 32],
            relay_urls: vec![],
            name: Some("x".repeat(48)),
            airgap_only: true,
        };
        let uri = airgap.to_uri().unwrap();
        assert_eq!(InviteParams::from_uri(&uri).unwrap(), airgap);

        let cv = airgap.to_bech32m().unwrap();
        let decoded = InviteParams::from_bech32m(&cv).unwrap();
        assert!(decoded.airgap_only);
        assert!(decoded.relay_urls.is_empty());
        assert_eq!(decoded.network, Network::Stagenet);

        // Uppercase Bech32m must also decode
        assert_eq!(
            InviteParams::parse_any(&cv.to_uppercase()).unwrap(),
            decoded
        );

        // Bad relay scheme
        let bad_relay = InviteParams {
            relay_urls: vec!["https://nos.lol".into()],
            ..airgap.clone()
        };
        assert!(bad_relay.validate().is_err());

        // Bad version / bounds
        assert!(
            InviteParams {
                version: 2,
                ..airgap.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            InviteParams {
                threshold_m: 0,
                ..airgap.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            InviteParams {
                total_n: 17,
                ..airgap
            }
            .validate()
            .is_err()
        );

        // Corrupted checksum & wrong HRP
        let mut bad_cv = cv;
        let last = bad_cv.pop().unwrap();
        bad_cv.push(if last == 'q' { 'p' } else { 'q' });
        assert!(InviteParams::from_bech32m(&bad_cv).is_err());

        let wrong_hrp =
            bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("ab").unwrap(), &[1, 2, 3])
                .unwrap();
        assert!(InviteParams::from_bech32m(&wrong_hrp).is_err());
    }
}
