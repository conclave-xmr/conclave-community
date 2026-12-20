//! Simulation-only adapter. No RPC operation or real signature is performed.
use crate::backend::{SigningTopology, WalletBackend, WalletError};
use conclave_core::types::{LocalApprovalIntent, MemberIndex};

pub fn mock_token(
    wallet: &impl WalletBackend,
    member: MemberIndex,
    verified: &LocalApprovalIntent,
    approved: &LocalApprovalIntent,
) -> Result<String, WalletError> {
    if wallet.signing_topology() != SigningTopology::ParallelAggregation || verified != approved {
        return Err(WalletError::InvalidState(
            "parallel approval mismatch or unsupported topology".into(),
        ));
    }
    Ok(synthetic_digest(member, approved))
}

/// Deterministic consistency check only. These tokens provide no authentication.
pub fn matches_mock_token(
    token: &str,
    member: MemberIndex,
    expected: &LocalApprovalIntent,
) -> bool {
    token == synthetic_digest(member, expected)
}

fn synthetic_digest(member: MemberIndex, approved: &LocalApprovalIntent) -> String {
    let mut token = blake3::Hasher::new();
    token.update(b"simulation only");
    token.update(&member.0.to_be_bytes());
    token.update(&approved.vault_id);
    token.update(&approved.epoch.to_be_bytes());
    token.update(&approved.proposal_id);
    token.update(&approved.verified_intent_hash);
    token.finalize().to_hex().to_string()
}
