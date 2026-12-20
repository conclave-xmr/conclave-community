use conclave_airgap::{
    AirgapError,
    cvmsg::{Bundle, encode},
    qr_stream::{Decoder, Encoder},
};
use rand::{Rng, SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;

fn payload(size: usize, seed: u64) -> Result<Vec<u8>, AirgapError> {
    let mut frame = vec![0; size - 76];
    ChaCha8Rng::seed_from_u64(seed).fill(frame.as_mut_slice());
    encode(
        &Bundle {
            vault_id: [23; 32],
            frames: vec![frame],
        },
        false,
    )
}

// Blockchain Commons bc-ur, test_single_part_ur and test_ur_encoder (Wolf).
// https://github.com/BlockchainCommons/bc-ur/blob/master/test/test.cpp
const SINGLE: &str = "ur:bytes/hdeymejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtgwdpfnsboxgwlbaawzuefywkdplrsrjynbvygabwjldapfcsdwkbrkch";
const MULTI: [&str; 20] = [
    "ur:bytes/1-9/lpadascfadaxcywenbpljkhdcahkadaemejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtdkgslpgh",
    "ur:bytes/2-9/lpaoascfadaxcywenbpljkhdcagwdpfnsboxgwlbaawzuefywkdplrsrjynbvygabwjldapfcsgmghhkhstlrdcxaefz",
    "ur:bytes/3-9/lpaxascfadaxcywenbpljkhdcahelbknlkuejnbadmssfhfrdpsbiegecpasvssovlgeykssjykklronvsjksopdzmol",
    "ur:bytes/4-9/lpaaascfadaxcywenbpljkhdcasotkhemthydawydtaxneurlkosgwcekonertkbrlwmplssjtammdplolsbrdzcrtas",
    "ur:bytes/5-9/lpahascfadaxcywenbpljkhdcatbbdfmssrkzmcwnezelennjpfzbgmuktrhtejscktelgfpdlrkfyfwdajldejokbwf",
    "ur:bytes/6-9/lpamascfadaxcywenbpljkhdcackjlhkhybssklbwefectpfnbbectrljectpavyrolkzczcpkmwidmwoxkilghdsowp",
    "ur:bytes/7-9/lpatascfadaxcywenbpljkhdcavszmwnjkwtclrtvaynhpahrtoxmwvwatmedibkaegdosftvandiodagdhthtrlnnhy",
    "ur:bytes/8-9/lpayascfadaxcywenbpljkhdcadmsponkkbbhgsoltjntegepmttmoonftnbuoiyrehfrtsabzsttorodklubbuyaetk",
    "ur:bytes/9-9/lpasascfadaxcywenbpljkhdcajskecpmdckihdyhphfotjojtfmlnwmadspaxrkytbztpbauotbgtgtaeaevtgavtny",
    "ur:bytes/10-9/lpbkascfadaxcywenbpljkhdcahkadaemejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtwdkiplzs",
    "ur:bytes/11-9/lpbdascfadaxcywenbpljkhdcahelbknlkuejnbadmssfhfrdpsbiegecpasvssovlgeykssjykklronvsjkvetiiapk",
    "ur:bytes/12-9/lpbnascfadaxcywenbpljkhdcarllaluzmdmgstospeyiefmwejlwtpedamktksrvlcygmzemovovllarodtmtbnptrs",
    "ur:bytes/13-9/lpbtascfadaxcywenbpljkhdcamtkgtpknghchchyketwsvwgwfdhpgmgtylctotzopdrpayoschcmhplffziachrfgd",
    "ur:bytes/14-9/lpbaascfadaxcywenbpljkhdcapazewnvonnvdnsbyleynwtnsjkjndeoldydkbkdslgjkbbkortbelomueekgvstegt",
    "ur:bytes/15-9/lpbsascfadaxcywenbpljkhdcaynmhpddpzmversbdqdfyrehnqzlugmjzmnmtwmrouohtstgsbsahpawkditkckynwt",
    "ur:bytes/16-9/lpbeascfadaxcywenbpljkhdcawygekobamwtlihsnpalnsghenskkiynthdzotsimtojetprsttmukirlrsbtamjtpd",
    "ur:bytes/17-9/lpbyascfadaxcywenbpljkhdcamklgftaxykpewyrtqzhydntpnytyisincxmhtbceaykolduortotiaiaiafhiaoyce",
    "ur:bytes/18-9/lpbgascfadaxcywenbpljkhdcahkadaemejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtntwkbkwy",
    "ur:bytes/19-9/lpbwascfadaxcywenbpljkhdcadekicpaajootjzpsdrbalpeywllbdsnbinaerkurspbncxgslgftvtsrjtksplcpeo",
    "ur:bytes/20-9/lpbbascfadaxcywenbpljkhdcayapmrleeleaxpasfrtrdkncffwjyjzgyetdmlewtkpktgllepfrltataztksmhkbot",
];

#[test]
fn ur_vectors() -> Result<(), AirgapError> {
    // These contain ordinary CBOR byte strings. Both must survive native
    // integrity checks and fail specifically at the CVMSG header check.
    let mut decoder = Decoder::default();
    assert_eq!(decoder.push(SINGLE, 0), Err(AirgapError::InvalidHeader));
    let mut reconstructed = false;
    for part in MULTI.iter().skip(9).chain(&MULTI[..9]) {
        match decoder.push(&part.to_ascii_uppercase(), 1) {
            Ok(None) => {}
            Err(AirgapError::InvalidHeader) => {
                reconstructed = true;
                break;
            }
            _ => panic!("incompatible fountain framing"),
        }
    }
    assert!(reconstructed);

    // Verify all twenty parts including the mixed ones against the reference.
    let mut standard = ur::Decoder::default();
    for part in &MULTI[..9] {
        assert!(standard.receive(part).is_ok());
    }
    let Ok(Some(message)) = standard.message() else {
        panic!("missing vector")
    };
    assert!(message.starts_with(&[0x59, 1, 0]));
    let Ok(mut encoder) = ur::Encoder::bytes(&message, 30) else {
        panic!("invalid vector")
    };
    for expected in MULTI {
        assert!(encoder.next_part().is_ok_and(|part| part == expected));
    }

    let bytes = payload(512, 42)?;
    let single = Encoder::new(&bytes)?.next_part()?;
    assert!(single.starts_with("ur:bytes/") && single.matches('/').count() == 1);
    assert!(decoder.push(&single, 2)?.as_ref() == Some(&bytes));
    let mut encoder = Encoder::with_fragment_size(&bytes, 128)?;
    let mut standard = ur::Decoder::default();
    for _ in 0..encoder.fragment_count() {
        assert!(standard.receive(&encoder.next_part()?).is_ok());
    }
    let Ok(Some(message)) = standard.message() else {
        panic!("missing CVMSG")
    };
    assert!(message.starts_with(&[0x59, 2, 0]) && message[3..] == bytes);
    Ok(())
}

#[test]
fn qr_loss() -> Result<(), AirgapError> {
    for size in [300, 60 * 1024, 256 * 1024] {
        for seed in 0..100 {
            let bytes = payload(size, seed)?;
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let mut encoder = Encoder::new(&bytes)?;
            let blocks = size.div_ceil(800);
            assert_eq!(encoder.fragment_count(), blocks);
            let budget = 3 * blocks + 32;
            let start = rng.gen_range(1..=blocks);
            for _ in 0..start {
                encoder.next_part()?;
            }
            let mut frames = (start..budget)
                .map(|_| encoder.next_part())
                .collect::<Result<Vec<_>, _>>()?;
            frames.shuffle(&mut rng);
            frames.truncate(frames.len() * 85 / 100);
            let mut decoder = Decoder::default();
            let mut complete = false;
            for (i, part) in frames.into_iter().enumerate() {
                let now = i as u64 * 143;
                if i % 20 == 0 {
                    let mut corrupt = part;
                    // Substitute a valid Bytewords pair to hit its checksum.
                    let last = corrupt.len() - 2;
                    let replacement = if corrupt.ends_with("ae") { "ad" } else { "ae" };
                    corrupt.replace_range(last.., replacement);
                    assert!(decoder.push(&corrupt, now).is_err());
                    continue;
                }
                if let Some(decoded) = decoder.push(&part, now)? {
                    assert!(decoded == bytes);
                    complete = true;
                    break;
                }
                if i % 7 == 1 {
                    assert!(decoder.push(&part, now)?.is_none());
                }
            }
            assert!(complete, "size {size}, seed {seed}, budget {budget}");
        }
    }
    Ok(())
}

#[test]
fn qr_limits() -> Result<(), AirgapError> {
    let maximum = payload(256 * 1024, 42)?;
    assert!(Encoder::new(&maximum).is_ok());
    assert!(matches!(
        Encoder::new(&payload(maximum.len() + 1, 42)?),
        Err(AirgapError::QrTooLarge)
    ));
    assert!(Encoder::new(b"not CVMSG").is_err());
    for size in [0, 1, 801] {
        assert!(Encoder::with_fragment_size(&maximum, size).is_err());
    }

    let mut decoder = Decoder::default();
    for bad in [
        "ur:bytes/",
        "ur:bytes/0-1/ae",
        "ur:other/ae",
        "🌐",
        &"a".repeat(1 << 20),
    ] {
        assert!(decoder.push(bad, 0).is_err());
    }
    // Correct Bytewords CRC, hostile or inconsistent fountain metadata.
    for (seq, count, length, size) in [
        (0, 2, 100, 50),
        (1, 0, 100, 50),
        (1, u32::MAX, 100, 50),
        (1, 2, u32::MAX, 50),
        (1, 4097, 4097, 1),
        (1, 2, 1601, 801),
        (1, 2, 100, 1),
        (1, 2, 100, 51),
        (1, 328, 262150, 800),
    ] {
        let part = fountain(seq, count, length, 0, &vec![0; size]);
        assert!(
            decoder.push(&part, 0).is_err(),
            "seq {seq}, count {count}, length {length}, size {size}"
        );
    }
    let mut a = Encoder::new(&payload(1300, 1)?)?;
    let mut b = Encoder::new(&payload(1300, 2)?)?;
    let first = a.next_part()?;
    let foreign = b.next_part()?;
    let single = Encoder::new(&payload(300, 3)?)?.next_part()?;
    assert!(decoder.push(&first.replace("1-2/", "2-2/"), 0).is_err());
    assert!(decoder.push(&first, 0)?.is_none());
    assert!(decoder.push(&first.to_uppercase(), 40_000)?.is_none());
    for mixed in [&foreign, &single] {
        assert_eq!(
            decoder.push(mixed, 59_999),
            Err(AirgapError::QrSessionMismatch)
        );
    }
    assert!(decoder.push(&foreign, 60_000)?.is_none());
    assert!(decoder.push(&b.next_part()?, 60_001)? == Some(payload(1300, 2)?));

    // Native checksums are insufficient. Reject a bad inner CVMSG checksum
    // even when an independent producer encodes it as valid UR bytes.
    let mut damaged = payload(300, 4)?;
    damaged[100] ^= 1;
    let mut wrapped = vec![0x59, 0x01, 0x2c];
    wrapped.extend(damaged);
    let corrupt = ur::encode(&wrapped, &ur::Type::Bytes);
    assert!(matches!(
        decoder.push(&corrupt, 60_002),
        Err(AirgapError::InvalidChecksum)
    ));
    wrapped.push(0);
    let trailing = ur::encode(&wrapped, &ur::Type::Bytes);
    assert!(matches!(
        decoder.push(&trailing, 60_003),
        Err(AirgapError::InvalidQr)
    ));

    // Valid bytewords and a valid CVMSG. The wrong fountain CRC must still fail.
    let mut wrapped = vec![0x59, 0x05, 0x14];
    wrapped.extend(payload(1300, 4)?);
    wrapped.push(0);
    let head = fountain(1, 2, 1303, 0, &wrapped[..652]);
    assert!(decoder.push(&head, 60_004)?.is_none());
    wrapped[2] ^= 1;
    assert!(
        decoder
            .push(&fountain(1, 2, 1303, 0, &wrapped[..652]), 60_005)
            .is_err()
    );
    assert!(
        decoder
            .push(&fountain(2, 2, 1303, 0, &wrapped[652..]), 60_006)
            .is_err()
    );
    Ok(())
}

fn fountain(seq: u32, count: u32, len: u32, crc: u32, data: &[u8]) -> String {
    let mut bytes = vec![0x85];
    for n in [seq, count, len, crc] {
        bytes.push(0x1a);
        bytes.extend(n.to_be_bytes());
    }
    bytes.push(0x59);
    bytes.extend((data.len() as u16).to_be_bytes());
    bytes.extend(data);
    let body = ur::bytewords::encode(&bytes, ur::bytewords::Style::Minimal);
    format!("ur:bytes/{seq}-{count}/{body}")
}

#[test]
fn qr_peak_memory() -> Result<(), AirgapError> {
    // Largest accepted matrix, then release at full rank.
    let bytes = payload(256 * 1024 - 5, 7)?;
    let mut encoder = Encoder::with_fragment_size(&bytes, 64)?;
    assert_eq!(encoder.fragment_count(), 4096);
    let mut decoder = Decoder::default();
    for i in 1..4096 {
        assert!(decoder.push(&encoder.next_part()?, i)?.is_none());
    }
    assert_eq!(decoder.progress(), Some((4095, 4096)));
    // Exercise the maximum-size sampler and dependent equations too.
    let last = encoder.next_part()?;
    for i in 4096..4128 {
        if let Some(recovered) = decoder.push(&encoder.next_part()?, i)? {
            assert!(recovered == bytes);
            assert!(decoder.progress().is_none());
            return Ok(());
        }
        assert_eq!(decoder.progress(), Some((4095, 4096)));
    }
    assert!(decoder.push(&last, 4128)? == Some(bytes));
    assert!(decoder.progress().is_none());
    Ok(())
}
