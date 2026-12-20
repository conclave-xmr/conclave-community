use conclave_airgap::cvmsg::{AirgapError, Bundle, decode, encode};
use conclave_core::types::{
    FramePayload, MemberIndex, Network, UnsignedConclaveFrame, canonical_cbor,
};
use conclave_crypto::{frame::sign_frame, invite::InviteParams};
use ed25519_dalek::SigningKey;

pub fn inputs() -> Vec<(&'static str, String, Vec<u8>, bool)> {
    let key = SigningKey::from_bytes(&[3; 32]);
    let frame = sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id: [1; 32],
            epoch: 1,
            seq_hint: 1,
            created_at_ms: 1,
            sender_sig_pk: key.verifying_key().to_bytes(),
            payload: FramePayload::RejectionSignal {
                proposal_id: [2; 32],
                rejector: MemberIndex(1),
                reason: "no".into(),
            },
        },
        &key,
    )
    .unwrap();
    let plain = canonical_cbor(&frame).unwrap();
    let compressed = zstd::bulk::compress(&plain, 3).unwrap();
    let invite = InviteParams {
        version: 1,
        network: Network::Mainnet,
        threshold_m: 2,
        total_n: 3,
        room_seed: [5; 32],
        relay_urls: vec!["wss://relay.invalid".into()],
        name: Some("Sample".into()),
        airgap_only: false,
    };
    let uri = invite.to_uri().unwrap();
    let bundle = Bundle {
        vault_id: [1; 32],
        frames: vec![vec![3, 4]],
    };
    let binary = encode(&bundle, false).unwrap();
    let mut count = binary.clone();
    count[38..40].copy_from_slice(&257u16.to_be_bytes());
    // The mutation also invalidates the checksum. Require rejection at the count check.
    assert!(matches!(
        decode(&count),
        Err(AirgapError::InvalidFrameCount)
    ));
    let json = r#"{"desc":[{"amount_in":10,"amount_out":9,"fee":1,"change_amount":2,"change_address":"a","unlock_time":0,"recipients":[{"address":"b","amount":7}]}]}"#;
    let mut cases = vec![];
    for (target, name, bytes) in [
        ("frame", "plain", plain),
        ("frame", "compressed", compressed),
        ("invite", "uri", uri.clone().into_bytes()),
        (
            "invite",
            "compact",
            invite.to_bech32m().unwrap().into_bytes(),
        ),
        ("cvmsg", "binary", binary),
        ("cvmsg", "armor", encode(&bundle, true).unwrap()),
        ("describe_transfer", "balanced", json.as_bytes().to_vec()),
    ] {
        cases.push((
            target,
            format!("{name}-short"),
            bytes[..bytes.len() / 2].to_vec(),
            false,
        ));
        cases.push((target, name.into(), bytes, true));
    }
    for (target, bytes) in [
        (
            "frame",
            zstd::bulk::compress(
                &vec![0; conclave_crypto::frame::MAX_FRAME_DECOMPRESSED_BYTES + 1],
                3,
            )
            .unwrap(),
        ),
        ("invite", uri.replace("m=2", "m=4").into_bytes()),
        ("cvmsg", count),
        ("describe_transfer", json.replace(":10", ":11").into_bytes()),
    ] {
        cases.push((target, "invalid".into(), bytes, false));
    }
    cases
}
