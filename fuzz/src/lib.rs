#[cfg(test)]
mod cases;

use conclave_airgap::cvmsg;
use conclave_crypto::{frame::decode_format_sample, invite::InviteParams};

pub fn frame(bytes: &[u8]) -> bool {
    let vault = [1; 32];
    let Ok(value) = decode_format_sample(bytes, &vault) else {
        return false;
    };
    let plain = conclave_core::types::canonical_cbor(&value).unwrap();
    assert_eq!(decode_format_sample(&plain, &vault).unwrap(), value);
    true
}

pub fn invite(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(value) = InviteParams::parse_any(text) else {
        return false;
    };
    assert_eq!(
        InviteParams::parse_any(&value.to_uri().unwrap()).unwrap(),
        value
    );
    if !text.trim().starts_with("conclave://") {
        assert_eq!(
            InviteParams::parse_any(&value.to_bech32m().unwrap()).unwrap(),
            value
        );
    }
    true
}

pub fn cvmsg(bytes: &[u8]) -> bool {
    let Ok(value) = cvmsg::decode(bytes) else {
        return false;
    };
    for armor in [false, true] {
        assert_eq!(
            cvmsg::decode(&cvmsg::encode(&value, armor).unwrap()).unwrap(),
            value
        );
    }
    true
}

pub fn describe_transfer(bytes: &[u8]) -> bool {
    let Ok(json) = serde_json::from_slice(bytes) else {
        return false;
    };
    let Ok(value) = conclave_wallet::spend::parse_description(json) else {
        return false;
    };
    let sent: u128 = value
        .recipients
        .iter()
        .map(|(_, amount)| u128::from(*amount))
        .sum();
    assert_eq!(
        sent + u128::from(value.change_amount) + u128::from(value.fee),
        u128::from(value.amount_in)
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_cases() {
        for (target, name, bytes, accepted) in cases::inputs() {
            let check: fn(&[u8]) -> bool = match target {
                "frame" => frame,
                "invite" => invite,
                "cvmsg" => cvmsg,
                "describe_transfer" => describe_transfer,
                _ => unreachable!(),
            };
            assert_eq!(check(&bytes), accepted, "{target}/{name}");
        }
    }
}
