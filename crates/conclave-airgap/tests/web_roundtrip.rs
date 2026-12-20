#![allow(clippy::unwrap_used)]
use conclave_airgap::{
    cvmsg::{Bundle, decode, encode},
    qr_stream::{Decoder, Encoder},
};
use rand::{Rng, SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;

#[test]
fn randomized_reordered_repeated_streams() {
    let mut rng = ChaCha8Rng::seed_from_u64(617);
    for _ in 0..32 {
        let bundle = Bundle {
            vault_id: rng.r#gen(),
            frames: (0..rng.gen_range(1..=8))
                .map(|_| {
                    let mut frame = vec![0; rng.gen_range(1..=4096)];
                    rng.fill(frame.as_mut_slice());
                    frame
                })
                .collect(),
        };
        let binary = encode(&bundle, false).unwrap();
        assert_eq!(decode(&encode(&bundle, true).unwrap()).unwrap(), bundle);
        let mut e = Encoder::with_fragment_size(&binary, 160).unwrap();
        let mut parts: Vec<_> = (0..e.fragment_count() + 5)
            .map(|_| e.next_part().unwrap())
            .collect();
        parts.extend_from_within(..);
        parts.shuffle(&mut rng);
        let mut d = Decoder::default();
        let result = parts
            .iter()
            .enumerate()
            .find_map(|(i, s)| d.push(s, i as u64).unwrap())
            .unwrap();
        assert_eq!(result, binary);
    }
}
