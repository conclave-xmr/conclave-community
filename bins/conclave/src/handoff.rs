//! Verify terminal signatures locally, before taking custody or reserving submission.
use crate::AppError;
use conclave_core::{
    hybrid::validate_handoff,
    types::{ActiveProposal, ConclaveFrame, FramePayload, VaultState},
};
use conclave_crypto::frame::verify_frame;
use conclave_wallet::{
    backend::WalletBackend,
    verifier::{TransferVerifier, VerifierConfig},
};

/// Requires exclusive wallet ownership. Allow the bounded CLI export to
/// finish so that the RPC child is reopened under the same vault lock.
pub async fn verify_handoff<W: WalletBackend>(
    wallet: &mut W,
    state: &VaultState,
    frame: &ConclaveFrame,
) -> Result<[u8; 32], AppError> {
    verify_with_config(wallet, state, frame, &VerifierConfig::default()).await
}

pub(crate) async fn verify_with_config<W: WalletBackend>(
    wallet: &mut W,
    state: &VaultState,
    frame: &ConclaveFrame,
    config: &VerifierConfig,
) -> Result<[u8; 32], AppError> {
    verify_frame(frame)?;
    let active = validate_handoff(state, frame)?;
    let FramePayload::TerminalHandoff(h) = &frame.payload else {
        return Err(AppError::Protocol("missing terminal handoff".into()));
    };
    let hash = verify_signed_set(wallet, state, active, &h.signed_txset_hex, config).await?;
    if hash != h.expected_hash {
        return Err(AppError::Protocol(
            "signed transaction hash mismatch".into(),
        ));
    }
    Ok(hash)
}

pub(crate) async fn verify_signed_set<W: WalletBackend>(
    wallet: &mut W,
    state: &VaultState,
    active: &ActiveProposal,
    set: &str,
    config: &VerifierConfig,
) -> Result<[u8; 32], AppError> {
    let address = state
        .vault_primary_address
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AppError::InvalidState("missing vault address".into()))?;
    let summary = wallet.describe_multisig_tx(set).await?;
    TransferVerifier::verify(
        &state.vault_id,
        state.current_epoch(),
        address,
        &active.intent,
        &active.verified_intent_hash,
        &[summary],
        config,
    )?;
    Ok(wallet.signed_tx_hash(set).await?)
}
