use std::future::Future;

use conclave_core::types::VerifiedTransferSummary;

/// Multisig signing workflow topology supported by a [`WalletBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningTopology {
    /// Current Monero CLSAG multisig: each signer wraps the prior signer's txset sequentially,
    /// and only co-signers whose sync info was imported (`eligible_signers`) may sign.
    SequentialBaton,
    /// Future FCMP++ / MuSig2-style multisig: co-signers can produce partial signatures/shares
    /// concurrently and aggregate them in any order.
    ParallelAggregation,
}

/// Snapshot of a wallet's multisig initialization and key-exchange readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigStatus {
    pub is_multisig: bool,
    pub kex_is_done: bool,
    pub ready: bool,
    pub threshold: u16,
    pub total: u16,
}

/// Output returned by a distributed key-generation step (`make_multisig` or `exchange_multisig_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexStepOutput {
    pub address: Option<String>,
    /// Non-empty when another round of peer key exchange is required.
    pub next_multisig_info: Option<String>,
    pub status: MultisigStatus,
}

/// Errors returned by [`WalletBackend`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wallet RPC error ({code}): {message}")]
    Rpc { code: i64, message: String },
    #[error("wallet RPC transport error: {0}")]
    Transport(String),
    #[error("wallet process unavailable: {0}")]
    ProcessUnavailable(String),
    #[error("wallet authentication error: {0}")]
    Auth(String),
    #[error("invalid wallet state: {0}")]
    InvalidState(String),
    #[error("invalid wallet RPC response: {0}")]
    InvalidResponse(String),
    #[error("insufficient unlocked balance: need {needed} piconero, have {available} piconero")]
    InsufficientUnlockedBalance { needed: u64, available: u64 },
    #[error("wallet verification failed: {0}")]
    Verification(#[from] crate::verifier::VerificationFailure),
    #[error("unsupported wallet operation: {0}")]
    Unsupported(String),
    #[error("wallet backend error: {0}")]
    Backend(String),
}

/// FCMP++-ready non-custodial wallet backend abstraction (`INV-FCMP-READY`).
pub trait WalletBackend: Send + Sync {
    /// Returns whether this backend signs sequentially (`SequentialBaton`) or via parallel shares (`ParallelAggregation`).
    fn signing_topology(&self) -> SigningTopology;

    // --- Lifecycle & Status ---

    /// Creates a new encrypted vault wallet or opens an existing one for `vault_id`.
    fn create_or_open_vault_wallet(
        &self,
        vault_id: &[u8; 32],
    ) -> impl Future<Output = Result<(), WalletError>> + Send;

    /// Queries the wallet's current multisig status (`is_multisig`).
    fn multisig_status(&self) -> impl Future<Output = Result<MultisigStatus, WalletError>> + Send;

    /// Returns the vault wallet's primary Monero address.
    fn primary_address(&self) -> impl Future<Output = Result<String, WalletError>> + Send;

    /// Returns `(balance, unlocked_balance)` in atomic piconero.
    fn balance(&self) -> impl Future<Output = Result<(u64, u64), WalletError>> + Send;

    /// Refreshes the wallet against its daemon and returns the current blockchain height.
    fn refresh(&self) -> impl Future<Output = Result<u64, WalletError>> + Send;

    // --- Distributed Key Generation (DKG) ---

    /// Prepares a fresh wallet for multisig and returns its initial `multisig_info` string.
    fn prepare_multisig(&self) -> impl Future<Output = Result<String, WalletError>> + Send;

    /// Combines `peer_infos` with `threshold` to perform the first multisig KEX step.
    fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> impl Future<Output = Result<KexStepOutput, WalletError>> + Send;

    /// Advances an in-progress multisig key exchange with peer `multisig_info` payloads.
    fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> impl Future<Output = Result<KexStepOutput, WalletError>> + Send;

    // --- Output / Key-Image Synchronization ---

    /// Cross-wallet identity of locally known outputs, without refreshing.
    fn hybrid_output_fingerprint(
        &self,
    ) -> impl Future<Output = Result<[u8; 32], WalletError>> + Send {
        async {
            self.hybrid_output_view()
                .await
                .map(|(fingerprint, _)| fingerprint)
        }
    }

    /// Fingerprint and owned output count from the same local wallet read.
    fn hybrid_output_view(
        &self,
    ) -> impl Future<Output = Result<([u8; 32], u64), WalletError>> + Send {
        async { Err(WalletError::Unsupported("hybrid output view".into())) }
    }

    /// Export encrypted wallet outputs from the online output source.
    fn export_outputs(&self) -> impl Future<Output = Result<Vec<u8>, WalletError>> + Send {
        async { Err(WalletError::Unsupported("wallet output export".into())) }
    }

    /// Import a full encrypted snapshot and return the local hybrid fingerprint.
    fn import_outputs(
        &self,
        _data: &[u8],
    ) -> impl Future<Output = Result<[u8; 32], WalletError>> + Send {
        async { Err(WalletError::Unsupported("wallet output import".into())) }
    }

    /// Exports partial key-image sync info (`export_multisig_info`) for co-signers.
    fn export_sync_info(&self) -> impl Future<Output = Result<String, WalletError>> + Send;

    /// Imports peers' partial key-image sync info (`import_multisig_info`) and returns `n_outputs`.
    fn import_sync_info(
        &self,
        peer_infos: &[String],
    ) -> impl Future<Output = Result<u64, WalletError>> + Send;

    // --- Spending, Zero-Trust Verification & Signing ---

    /// Constructs an unsigned multisig transaction set (`do_not_relay = true`) and returns `multisig_txset` hex.
    fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        subtract_fee_from: &[u32],
    ) -> impl Future<Output = Result<String, WalletError>> + Send;

    /// Sweeps all unlocked outputs (`sweep_all`, `do_not_relay = true`) to `address` and returns `multisig_txset` hex.
    fn sweep(&self, address: &str) -> impl Future<Output = Result<String, WalletError>> + Send {
        let _ = address;
        async {
            Err(WalletError::Unsupported(
                "sweep is not supported by this wallet backend".into(),
            ))
        }
    }

    /// Parses `multisig_txset_hex` locally via `describe_transfer` for independent zero-trust verification.
    fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> impl Future<Output = Result<VerifiedTransferSummary, WalletError>> + Send;

    /// Signs `multisig_txset_hex` (`sign_multisig`) and returns `(updated_tx_data_hex, tx_hash_list)`.
    ///
    /// Callers MUST run [`crate::verifier::TransferVerifier::verify`] and record the durable
    /// `sign_once` guard prior to invoking this method.
    fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> impl Future<Output = Result<(String, Vec<String>), WalletError>> + Send;

    /// Derive the hash without submission. Exclusive access permits stopping
    /// and replacing the RPC child while the offline wallet CLI owns its files.
    fn signed_tx_hash(
        &mut self,
        _set: &str,
    ) -> impl Future<Output = Result<[u8; 32], WalletError>> + Send {
        async { Err(WalletError::Unsupported("signed transaction hash".into())) }
    }

    /// Broadcasts a fully signed multisig transaction (`submit_multisig`) and returns broadcast `tx_hash_list`.
    fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> impl Future<Output = Result<Vec<String>, WalletError>> + Send;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct DummyWallet;

    impl WalletBackend for DummyWallet {
        fn signing_topology(&self) -> SigningTopology {
            SigningTopology::SequentialBaton
        }

        async fn create_or_open_vault_wallet(
            &self,
            _vault_id: &[u8; 32],
        ) -> Result<(), WalletError> {
            Ok(())
        }

        async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
            Ok(MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold: 2,
                total: 3,
            })
        }

        async fn primary_address(&self) -> Result<String, WalletError> {
            Ok("4Dummy".to_string())
        }

        async fn balance(&self) -> Result<(u64, u64), WalletError> {
            Ok((1_000, 1_000))
        }

        async fn refresh(&self) -> Result<u64, WalletError> {
            Ok(100)
        }

        async fn prepare_multisig(&self) -> Result<String, WalletError> {
            Ok("MultisigInfo".to_string())
        }

        async fn make_multisig(
            &self,
            threshold: u16,
            _peer_infos: &[String],
        ) -> Result<KexStepOutput, WalletError> {
            Ok(KexStepOutput {
                address: None,
                next_multisig_info: Some("Round2".to_string()),
                status: MultisigStatus {
                    is_multisig: true,
                    kex_is_done: false,
                    ready: false,
                    threshold,
                    total: 3,
                },
            })
        }

        async fn exchange_multisig_keys(
            &self,
            _peer_infos: &[String],
        ) -> Result<KexStepOutput, WalletError> {
            Ok(KexStepOutput {
                address: Some("4Dummy".to_string()),
                next_multisig_info: None,
                status: MultisigStatus {
                    is_multisig: true,
                    kex_is_done: true,
                    ready: true,
                    threshold: 2,
                    total: 3,
                },
            })
        }

        async fn export_sync_info(&self) -> Result<String, WalletError> {
            Ok("sync_hex".to_string())
        }

        async fn import_sync_info(&self, _peer_infos: &[String]) -> Result<u64, WalletError> {
            Ok(2)
        }

        async fn construct_multisig_tx(
            &self,
            _destinations: &[(String, u64)],
            _subtract_fee_from: &[u32],
        ) -> Result<String, WalletError> {
            Ok("txset".to_string())
        }

        async fn describe_multisig_tx(
            &self,
            _multisig_txset_hex: &str,
        ) -> Result<VerifiedTransferSummary, WalletError> {
            Ok(VerifiedTransferSummary {
                recipients: vec![("4Dest".to_string(), 900)],
                change_address: "4Dummy".to_string(),
                change_amount: 90,
                fee: 10,
                unlock_time: 0,
                amount_in: 1_000,
                dummy_outputs: 0,
                payment_id: String::new(),
            })
        }

        async fn sign_multisig_tx(
            &self,
            multisig_txset_hex: &str,
        ) -> Result<(String, Vec<String>), WalletError> {
            Ok((
                format!("{multisig_txset_hex}_signed"),
                vec!["txid1".to_string()],
            ))
        }

        async fn submit_multisig_tx(
            &self,
            _signed_tx_data_hex: &str,
        ) -> Result<Vec<String>, WalletError> {
            Ok(vec!["txid1".to_string()])
        }
    }

    fn assert_wallet_backend_bounds<T: WalletBackend>(w: &T) -> SigningTopology {
        w.signing_topology()
    }

    #[test]
    fn wallet_backend_trait_compiles_and_is_send_sync() {
        let wallet = DummyWallet;
        assert_eq!(
            assert_wallet_backend_bounds(&wallet),
            SigningTopology::SequentialBaton
        );
        let fut = wallet.multisig_status();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let pinned = std::pin::pin!(fut);
        match pinned.poll(&mut cx) {
            std::task::Poll::Ready(res) => assert!(res.unwrap().ready),
            std::task::Poll::Pending => panic!("dummy future should resolve immediately"),
        }
    }
}
