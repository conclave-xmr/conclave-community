use crate::wordlist::BIP39_ENGLISH;

/// Derives a deterministic 6-word BIP-39 English SAS fingerprint from a 32-byte `roster_hash`.
///
/// Extracts 6 big-endian 11-bit indices from the first 66 bits of `roster_hash`
/// and joins the corresponding words from [`BIP39_ENGLISH`] with `"-"` (`specs/03-crypto-and-envelopes.md` §3.3).
pub fn sas_from_roster_hash(roster_hash: &[u8; 32]) -> String {
    let mut words = [""; 6];
    for (word_idx, slot) in words.iter_mut().enumerate() {
        let bit_start = word_idx * 11;
        let mut index: usize = 0;
        for bit_offset in 0..11 {
            let bit_pos = bit_start + bit_offset;
            let byte = roster_hash[bit_pos / 8];
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            index = (index << 1) | usize::from(bit);
        }
        *slot = BIP39_ENGLISH[index];
    }
    words.join("-")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::wordlist::BIP39_ENGLISH;
    use std::collections::HashSet;

    #[test]
    fn sas_produces_six_deterministic_words_sensitive_to_single_bit() {
        let h1 = [0xAA; 32];
        let mut h2 = h1;
        h2[0] ^= 0x01;
        let s1 = sas_from_roster_hash(&h1);
        let s2 = sas_from_roster_hash(&h2);
        assert_eq!(s1.split('-').count(), 6);
        assert_eq!(s1, sas_from_roster_hash(&h1));
        assert_ne!(s1, s2);
    }

    #[test]
    fn sas_extracts_exact_6_by_11_bit_big_endian_indices_and_wordlist_is_valid() {
        assert_eq!(BIP39_ENGLISH.len(), 2048);
        let unique: HashSet<&str> = BIP39_ENGLISH.iter().copied().collect();
        assert_eq!(unique.len(), 2048);
        for w in BIP39_ENGLISH.windows(2) {
            assert!(
                w[0] < w[1],
                "wordlist not strictly sorted: {} >= {}",
                w[0],
                w[1]
            );
        }

        // All zero -> 6 * index 0 ("abandon")
        assert_eq!(
            sas_from_roster_hash(&[0x00; 32]),
            "abandon-abandon-abandon-abandon-abandon-abandon"
        );
        // All 0xFF -> 6 * index 2047 ("zoo")
        assert_eq!(sas_from_roster_hash(&[0xFF; 32]), "zoo-zoo-zoo-zoo-zoo-zoo");

        // First 66 bits encode indices [1, 2, 3, 4, 5, 6] big-endian across bytes 0..=8.
        let mut h = [0u8; 32];
        h[0..9].copy_from_slice(&[0x00, 0x20, 0x08, 0x01, 0x80, 0x40, 0x0A, 0x01, 0x80]);
        assert_eq!(
            sas_from_roster_hash(&h),
            "ability-able-about-above-absent-absorb"
        );
    }
}
