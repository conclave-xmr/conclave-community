use std::collections::BTreeSet;

use crate::types::{BatonCheckpoint, MemberIndex, VaultConfig};

/// Selects the next explicit baton lease holder from `eligible_remaining ∩ approved_members`.
pub fn next_lease_holder(
    eligible_remaining: &[MemberIndex],
    approved_members: &BTreeSet<MemberIndex>,
    now_ms: u64,
    cfg: &VaultConfig,
) -> Option<(MemberIndex, u64)> {
    let holder = eligible_remaining
        .iter()
        .copied()
        .filter(|member| approved_members.contains(member))
        .min()?;
    let lease_until_ms = now_ms.saturating_add(cfg.baton_lease_secs.saturating_mul(1_000));
    Some((holder, lease_until_ms))
}

/// Computes the exclusive active baton owner at `now_ms` using explicit leases and skew-guarded slots.
pub fn active_baton_owner(
    checkpoint: &BatonCheckpoint,
    eligible_remaining: &[MemberIndex],
    now_ms: u64,
    cfg: &VaultConfig,
) -> Option<MemberIndex> {
    if eligible_remaining.is_empty() {
        return None;
    }

    let guard_ms = cfg.clock_skew_guard_secs.saturating_mul(1_000);
    let slot_ms = cfg.baton_fallback_slot_secs.saturating_mul(1_000);

    if let Some((holder, lease_until_ms)) = checkpoint.assigned_next {
        if now_ms.saturating_add(guard_ms) < lease_until_ms {
            return eligible_remaining.contains(&holder).then_some(holder);
        }
    }

    let base_ms = checkpoint
        .assigned_next
        .map_or(checkpoint.emitted_at_ms, |(_, lease_until_ms)| {
            lease_until_ms
        });

    let elapsed = now_ms.checked_sub(base_ms)?;
    if elapsed < guard_ms {
        return None;
    }

    if slot_ms <= guard_ms.saturating_mul(2) {
        return None;
    }

    let slot_idx = elapsed / slot_ms;
    let offset_in_slot = elapsed % slot_ms;
    if offset_in_slot < guard_ms || offset_in_slot >= slot_ms - guard_ms {
        return None;
    }

    let len_u64 = u64::try_from(eligible_remaining.len()).ok()?;
    let owner_idx = usize::try_from(slot_idx % len_u64).ok()?;
    eligible_remaining.get(owner_idx).copied()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn baton_lease_exclusivity_and_fallback_dead_zone_skew() {
        let cfg = VaultConfig {
            baton_lease_secs: 120,
            baton_fallback_slot_secs: 60,
            clock_skew_guard_secs: 10,
            sync_collect_grace_ms: 3_000,
        };
        let eligible = vec![MemberIndex(1), MemberIndex(2)];
        let mut approved = BTreeSet::new();
        approved.insert(MemberIndex(2));

        let emitted_at_ms = 1_000_000;
        let (holder, lease_until_ms) =
            next_lease_holder(&eligible, &approved, emitted_at_ms, &cfg).unwrap();
        assert_eq!(holder, MemberIndex(2));
        assert_eq!(lease_until_ms, emitted_at_ms + 120_000);

        let cp = BatonCheckpoint {
            step: 1,
            signers: vec![MemberIndex(0)],
            txset_hex: "tx".into(),
            assigned_next: Some((holder, lease_until_ms)),
            emitted_at_ms,
        };

        // Explicit lease valid strictly before lease_until_ms - 10_000.
        assert_eq!(
            active_baton_owner(&cp, &eligible, emitted_at_ms, &cfg),
            Some(MemberIndex(2))
        );
        assert_eq!(
            active_baton_owner(&cp, &eligible, lease_until_ms - 10_001, &cfg),
            Some(MemberIndex(2))
        );

        // Dead-zone around lease expiry: [lease_until_ms - 10_000, lease_until_ms + 10_000).
        for t in [
            lease_until_ms - 10_000,
            lease_until_ms,
            lease_until_ms + 9_999,
        ] {
            assert_eq!(
                active_baton_owner(&cp, &eligible, t, &cfg),
                None,
                "expected None in lease dead-zone at t={t}"
            );
        }

        // Slotted fallback base_ms = lease_until_ms; slot 0 interior is [base + 10_000, base + 50_000).
        let base_ms = lease_until_ms;
        for t in [base_ms + 10_000, base_ms + 30_000, base_ms + 49_999] {
            assert_eq!(
                active_baton_owner(&cp, &eligible, t, &cfg),
                Some(MemberIndex(1)),
                "expected slot_0 in interior at t={t}"
            );
        }

        // Dead-zone between slot 0 and slot 1: [base + 50_000, base + 70_000).
        for t in [base_ms + 50_000, base_ms + 60_000, base_ms + 69_999] {
            assert_eq!(
                active_baton_owner(&cp, &eligible, t, &cfg),
                None,
                "expected None in slot boundary dead-zone at t={t}"
            );
        }

        // Slot 1 interior: [base + 70_000, base + 110_000).
        assert_eq!(
            active_baton_owner(&cp, &eligible, base_ms + 70_000, &cfg),
            Some(MemberIndex(2))
        );
        assert_eq!(
            active_baton_owner(&cp, &eligible, base_ms + 109_999, &cfg),
            Some(MemberIndex(2))
        );

        // With ±8_000 ms clock skew, two peers NEVER return different Some(p) at the same virtual instant.
        for virtual_t in (emitted_at_ms..=(base_ms + 240_000)).step_by(250) {
            let early = active_baton_owner(&cp, &eligible, virtual_t.saturating_sub(8_000), &cfg);
            let late = active_baton_owner(&cp, &eligible, virtual_t.saturating_add(8_000), &cfg);
            if let (Some(a), Some(b)) = (early, late) {
                assert_eq!(
                    a, b,
                    "baton ownership collision under ±8s skew at virtual_t={virtual_t}: {a} vs {b}"
                );
            }
        }

        // Without explicit lease, base_ms = emitted_at_ms.
        let cp_no_lease = BatonCheckpoint {
            assigned_next: None,
            ..cp.clone()
        };
        assert_eq!(
            active_baton_owner(&cp_no_lease, &eligible, emitted_at_ms + 9_999, &cfg),
            None
        );
        assert_eq!(
            active_baton_owner(&cp_no_lease, &eligible, emitted_at_ms + 10_000, &cfg),
            Some(MemberIndex(1))
        );
        for virtual_t in
            (emitted_at_ms.saturating_sub(10_000)..=(emitted_at_ms + 180_000)).step_by(250)
        {
            let early = active_baton_owner(
                &cp_no_lease,
                &eligible,
                virtual_t.saturating_sub(8_000),
                &cfg,
            );
            let late = active_baton_owner(
                &cp_no_lease,
                &eligible,
                virtual_t.saturating_add(8_000),
                &cfg,
            );
            if let (Some(a), Some(b)) = (early, late) {
                assert_eq!(a, b);
            }
        }

        // Non-eligible lease holder never owns lease, and cannot jump ahead before lease_until_ms + guard_ms.
        assert_eq!(
            active_baton_owner(&cp, &[MemberIndex(1)], emitted_at_ms + 5_000, &cfg),
            None
        );
        assert_eq!(
            active_baton_owner(&cp, &[MemberIndex(1)], base_ms + 10_000, &cfg),
            Some(MemberIndex(1))
        );

        // If slot_ms <= 2 * guard_ms, slotted fallback always returns None.
        let bad_slot_cfg = VaultConfig {
            baton_fallback_slot_secs: 20,
            clock_skew_guard_secs: 10,
            ..cfg
        };
        assert_eq!(
            active_baton_owner(
                &cp_no_lease,
                &eligible,
                emitted_at_ms + 10_500,
                &bad_slot_cfg
            ),
            None
        );
        assert_eq!(active_baton_owner(&cp, &[], emitted_at_ms, &cfg), None);
    }
}
