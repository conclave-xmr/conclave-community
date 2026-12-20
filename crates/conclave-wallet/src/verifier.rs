use conclave_core::types::{
    CanonicalSpendIntent, VaultId, VerifiedTransferSummary, compute_verified_intent_hash,
};

/// Configuration parameters for zero-trust [`TransferVerifier`] checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// Maximum allowed transaction fee in atomic piconero (default: `50_000_000_000` = 0.05 XMR).
    pub max_sane_fee_piconero: u64,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            max_sane_fee_piconero: 50_000_000_000,
        }
    }
}

/// Specific reason [`TransferVerifier::verify`] rejected a `describe_transfer` response.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerificationFailure {
    #[error("expected exactly 1 transaction in batch, got {0}")]
    BatchCountNotOne(usize),
    #[error("non-zero unlock_time rejected: {0}")]
    NonZeroUnlockTime(u64),
    #[error("change address mismatch: expected {expected}, got {actual}")]
    InvalidChangeAddress { expected: String, actual: String },
    #[error("recipient multiset does not match CanonicalSpendIntent")]
    RecipientMismatch,
    #[error("fee mismatch: expected {expected} piconero, got {actual} piconero")]
    FeeMismatch { expected: u64, actual: u64 },
    #[error("fee {fee} piconero exceeds sanity cap {cap} piconero")]
    FeeExceedsSanityCap { fee: u64, cap: u64 },
    #[error(
        "conservation violation: amount_in ({amount_in}) != amount_out ({amount_out}) + fee ({fee})"
    )]
    ConservationViolation {
        amount_in: u64,
        amount_out: u64,
        fee: u64,
    },
    #[error("verified intent hash does not match expected_intent_hash")]
    IntentHashMismatch,
}

/// Stateless zero-trust verifier enforced before proposal display and before `sign_multisig` (`INV-ZERO-TRUST-VERIFY`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TransferVerifier;

impl TransferVerifier {
    /// Enforces all six mandatory `describe_transfer` checks from `specs/04-wallet-backend.md` §4 in strict order.
    pub fn verify(
        vault_id: &VaultId,
        epoch: u64,
        vault_primary_address: &str,
        expected_intent: &CanonicalSpendIntent,
        expected_intent_hash: &[u8; 32],
        described: &[VerifiedTransferSummary],
        cfg: &VerifierConfig,
    ) -> Result<[u8; 32], VerificationFailure> {
        // 1. Single Transaction Set Constraint
        if described.len() != 1 {
            return Err(VerificationFailure::BatchCountNotOne(described.len()));
        }
        let summary = &described[0];

        // 2. Zero Timelock Enforcement
        if summary.unlock_time != 0 {
            return Err(VerificationFailure::NonZeroUnlockTime(summary.unlock_time));
        }

        // 3. Change Address Ownership Check
        if summary.change_amount > 0 && summary.change_address != vault_primary_address {
            return Err(VerificationFailure::InvalidChangeAddress {
                expected: vault_primary_address.to_string(),
                actual: summary.change_address.clone(),
            });
        }

        // 4. Recipient Multiset Exact Match
        let mut actual_recipients = summary.recipients.clone();
        actual_recipients.sort();
        let expected_recipients = expected_intent.clone().canonicalized().recipients;
        if actual_recipients != expected_recipients {
            return Err(VerificationFailure::RecipientMismatch);
        }

        // 5. Exact Fee, Sanity Cap & Checked Conservation Check
        if summary.fee != expected_intent.fee {
            return Err(VerificationFailure::FeeMismatch {
                expected: expected_intent.fee,
                actual: summary.fee,
            });
        }
        if summary.fee > cfg.max_sane_fee_piconero {
            return Err(VerificationFailure::FeeExceedsSanityCap {
                fee: summary.fee,
                cap: cfg.max_sane_fee_piconero,
            });
        }

        let mut recipient_sum: u64 = 0;
        for (_, amount) in &summary.recipients {
            recipient_sum = recipient_sum.checked_add(*amount).ok_or(
                VerificationFailure::ConservationViolation {
                    amount_in: summary.amount_in,
                    amount_out: u64::MAX,
                    fee: summary.fee,
                },
            )?;
        }
        let amount_out = recipient_sum.checked_add(summary.change_amount).ok_or(
            VerificationFailure::ConservationViolation {
                amount_in: summary.amount_in,
                amount_out: u64::MAX,
                fee: summary.fee,
            },
        )?;
        if amount_out.checked_add(summary.fee) != Some(summary.amount_in) {
            return Err(VerificationFailure::ConservationViolation {
                amount_in: summary.amount_in,
                amount_out,
                fee: summary.fee,
            });
        }

        // 6. Intent Hash Pinning
        let actual_hash = compute_verified_intent_hash(vault_id, epoch, summary)
            .map_err(|_| VerificationFailure::IntentHashMismatch)?;
        if actual_hash != *expected_intent_hash {
            return Err(VerificationFailure::IntentHashMismatch);
        }

        Ok(actual_hash)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use conclave_core::types::{
        CanonicalSpendIntent, MemberIndex, VaultId, VerifiedTransferSummary,
        compute_verified_intent_hash,
    };

    use super::*;

    fn test_vault_id() -> VaultId {
        [0x42; 32]
    }

    fn vault_primary_address() -> &'static str {
        "4VaultPrimaryAddress111111111111111111111111111111111111111111111111111111111111111111111111"
    }

    fn base_summary() -> VerifiedTransferSummary {
        VerifiedTransferSummary {
            recipients: vec![
                ("4RecipientB".to_string(), 200_000_000),
                ("4RecipientA".to_string(), 100_000_000),
            ],
            change_address: vault_primary_address().to_string(),
            change_amount: 50_000_000,
            fee: 10_000_000,
            unlock_time: 0,
            amount_in: 360_000_000,
            dummy_outputs: 0,
            payment_id: String::new(),
        }
    }

    fn base_intent(summary: &VerifiedTransferSummary) -> CanonicalSpendIntent {
        let mut eligible_signers = BTreeSet::new();
        eligible_signers.insert(MemberIndex(0));
        eligible_signers.insert(MemberIndex(1));
        CanonicalSpendIntent {
            recipients: summary.recipients.clone(),
            fee: summary.fee,
            change_address: summary.change_address.clone(),
            change_amount: summary.change_amount,
            unlock_time: summary.unlock_time,
            eligible_signers,
            encrypted_memo: Vec::new(),
        }
        .canonicalized()
    }

    #[test]
    fn valid_single_tx_summary_returns_expected_intent_hash() {
        let vault_id = test_vault_id();
        let epoch = 3;
        let summary = base_summary();
        let intent = base_intent(&summary);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();

        // Notice summary.recipients is in reverse order compared to intent.recipients (sorted).
        let got = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &expected_hash,
            &[summary],
            &VerifierConfig::default(),
        )
        .unwrap();

        assert_eq!(got, expected_hash);
    }

    #[test]
    fn rejects_empty_and_multi_tx_batches() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let summary = base_summary();
        let intent = base_intent(&summary);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();

        let err_empty = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &expected_hash,
            &[],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err_empty, VerificationFailure::BatchCountNotOne(0));

        let err_two = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &expected_hash,
            &[summary.clone(), summary],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err_two, VerificationFailure::BatchCountNotOne(2));
    }

    #[test]
    fn rejects_non_zero_unlock_time() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let mut summary = base_summary();
        summary.unlock_time = 500_000;
        let intent = base_intent(&summary);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();

        let err = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &expected_hash,
            &[summary],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err, VerificationFailure::NonZeroUnlockTime(500_000));
    }

    #[test]
    fn rejects_change_address_mismatch_when_change_is_positive() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let mut summary = base_summary();
        summary.change_amount = 1;
        summary.amount_in = 310_000_001;
        summary.change_address = "4AttackerChangeAddress".to_string();
        let intent = base_intent(&summary);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();

        let err = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &expected_hash,
            &[summary],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            VerificationFailure::InvalidChangeAddress {
                expected: vault_primary_address().to_string(),
                actual: "4AttackerChangeAddress".to_string(),
            }
        );
    }

    #[test]
    fn allows_empty_change_address_when_change_amount_is_zero() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let mut summary = base_summary();
        summary.change_amount = 0;
        summary.change_address = String::new();
        summary.amount_in = 310_000_000;
        let intent = base_intent(&summary);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();

        let got = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &expected_hash,
            &[summary],
            &VerifierConfig::default(),
        )
        .unwrap();
        assert_eq!(got, expected_hash);
    }

    #[test]
    fn rejects_swapped_extra_missing_recipient_or_altered_amount() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let base = base_summary();
        let intent = base_intent(&base);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &base).unwrap();

        // Swapped address
        let mut swapped = base.clone();
        swapped.recipients[0].0 = "4Attacker".to_string();
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[swapped],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::RecipientMismatch
        );

        // Extra recipient
        let mut extra = base.clone();
        extra.recipients.push(("4Extra".to_string(), 1));
        extra.amount_in += 1;
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[extra],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::RecipientMismatch
        );

        // Duplicate recipient inflation
        let mut duplicate = base.clone();
        duplicate.recipients.push(base.recipients[0].clone());
        duplicate.amount_in += base.recipients[0].1;
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[duplicate],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::RecipientMismatch
        );

        // Missing recipient
        let mut missing = base.clone();
        missing.recipients.pop();
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[missing],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::RecipientMismatch
        );

        // Altered amount
        let mut altered_amt = base;
        altered_amt.recipients[0].1 += 1;
        altered_amt.amount_in += 1;
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[altered_amt],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::RecipientMismatch
        );
    }

    #[test]
    fn rejects_fee_mismatch_and_fee_above_sanity_cap() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let base = base_summary();
        let intent = base_intent(&base);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &base).unwrap();

        // Fee mismatch
        let mut fee_mismatch = base.clone();
        fee_mismatch.fee += 1;
        fee_mismatch.amount_in += 1;
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[fee_mismatch],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::FeeMismatch {
                expected: base.fee,
                actual: base.fee + 1,
            }
        );

        // Fee exceeds sanity cap (default 50_000_000_000)
        let cfg = VerifierConfig::default();
        assert_eq!(cfg.max_sane_fee_piconero, 50_000_000_000);

        // Exact cap boundary must succeed
        let mut at_cap_summary = base.clone();
        at_cap_summary.fee = cfg.max_sane_fee_piconero;
        at_cap_summary.amount_in = 350_000_000 + at_cap_summary.fee;
        let at_cap_intent = base_intent(&at_cap_summary);
        let at_cap_hash = compute_verified_intent_hash(&vault_id, epoch, &at_cap_summary).unwrap();
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &at_cap_intent,
                &at_cap_hash,
                &[at_cap_summary],
                &cfg,
            )
            .unwrap(),
            at_cap_hash
        );

        let mut high_fee_summary = base;
        high_fee_summary.fee = cfg.max_sane_fee_piconero + 1;
        high_fee_summary.amount_in = 350_000_000 + high_fee_summary.fee;
        let high_fee_intent = base_intent(&high_fee_summary);
        let high_fee_hash =
            compute_verified_intent_hash(&vault_id, epoch, &high_fee_summary).unwrap();
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &high_fee_intent,
                &high_fee_hash,
                &[high_fee_summary],
                &cfg,
            )
            .unwrap_err(),
            VerificationFailure::FeeExceedsSanityCap {
                fee: cfg.max_sane_fee_piconero + 1,
                cap: cfg.max_sane_fee_piconero,
            }
        );
    }

    #[test]
    fn rejects_conservation_violation_and_u64_overflow() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let mut summary = base_summary();
        summary.amount_in += 1; // mismatch: 360_000_001 != 350_000_000 + 10_000_000
        let intent = base_intent(&summary);
        let expected_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();

        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &expected_hash,
                &[summary],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::ConservationViolation {
                amount_in: 360_000_001,
                amount_out: 350_000_000,
                fee: 10_000_000,
            }
        );

        // Overflowing recipient sum must NOT wrap around and pass conservation!
        let mut overflow_summary = base_summary();
        overflow_summary.recipients = vec![
            ("4AddrA".to_string(), u64::MAX),
            ("4AddrB".to_string(), 100),
        ];
        overflow_summary.change_amount = 0;
        overflow_summary.fee = 10;
        overflow_summary.amount_in = 109; // wrapped u64 sum + fee!
        let overflow_intent = base_intent(&overflow_summary);
        let overflow_hash =
            compute_verified_intent_hash(&vault_id, epoch, &overflow_summary).unwrap();

        let err = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &overflow_intent,
            &overflow_hash,
            &[overflow_summary],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            VerificationFailure::ConservationViolation { .. }
        ));

        // Overflowing recipient_sum + change_amount must NOT wrap around!
        let mut change_overflow = base_summary();
        change_overflow.recipients = vec![("4AddrA".to_string(), u64::MAX - 10)];
        change_overflow.change_amount = 20;
        change_overflow.fee = 5;
        change_overflow.amount_in = 14;
        let change_intent = base_intent(&change_overflow);
        let change_hash = compute_verified_intent_hash(&vault_id, epoch, &change_overflow).unwrap();
        let err_change = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &change_intent,
            &change_hash,
            &[change_overflow],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err_change,
            VerificationFailure::ConservationViolation { .. }
        ));

        // Overflowing amount_out + fee must NOT wrap around!
        let mut fee_overflow = base_summary();
        fee_overflow.recipients = vec![("4AddrA".to_string(), u64::MAX - 5)];
        fee_overflow.change_amount = 0;
        fee_overflow.fee = 10;
        fee_overflow.amount_in = 4;
        let fee_overflow_intent = base_intent(&fee_overflow);
        let fee_overflow_hash =
            compute_verified_intent_hash(&vault_id, epoch, &fee_overflow).unwrap();
        let err_fee_overflow = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &fee_overflow_intent,
            &fee_overflow_hash,
            &[fee_overflow],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err_fee_overflow,
            VerificationFailure::ConservationViolation { .. }
        ));
    }

    #[test]
    fn rejects_wrong_expected_intent_hash() {
        let vault_id = test_vault_id();
        let epoch = 1;
        let summary = base_summary();
        let intent = base_intent(&summary);
        let mut wrong_hash = compute_verified_intent_hash(&vault_id, epoch, &summary).unwrap();
        wrong_hash[0] ^= 0xFF;

        let err = TransferVerifier::verify(
            &vault_id,
            epoch,
            vault_primary_address(),
            &intent,
            &wrong_hash,
            &[summary],
            &VerifierConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err, VerificationFailure::IntentHashMismatch);
    }

    #[test]
    fn enforces_checks_in_strict_order() {
        let vault_id = test_vault_id();
        let epoch = 1;
        // Violates check 2 (unlock_time), check 3 (change_address), check 4 (recipients),
        // check 5 (fee + conservation), check 6 (hash). Must return Check 2 first!
        let mut summary = base_summary();
        summary.unlock_time = 42;
        summary.change_address = "4WrongChange".to_string();
        summary.recipients[0].1 += 999;
        summary.fee += 123;
        summary.amount_in = 1;
        let intent = base_intent(&base_summary());
        let wrong_hash = [0xAA; 32];

        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &wrong_hash,
                &[summary.clone()],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::NonZeroUnlockTime(42)
        );

        // Fix check 2 -> must return check 3 (InvalidChangeAddress)
        summary.unlock_time = 0;
        assert!(matches!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &wrong_hash,
                &[summary.clone()],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::InvalidChangeAddress { .. }
        ));

        // Fix check 3 -> must return check 4 (RecipientMismatch)
        summary.change_address = vault_primary_address().to_string();
        assert_eq!(
            TransferVerifier::verify(
                &vault_id,
                epoch,
                vault_primary_address(),
                &intent,
                &wrong_hash,
                &[summary],
                &VerifierConfig::default(),
            )
            .unwrap_err(),
            VerificationFailure::RecipientMismatch
        );
    }
}
