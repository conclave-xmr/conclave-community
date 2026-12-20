use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use conclave_core::fsm::max_kex_rounds;

use crate::backend::{KexStepOutput, MultisigStatus, WalletError};
use crate::rpc_driver::{
    CreateWalletParams, EmptyParams, EmptyResponse, ExchangeMultisigKeysParams,
    ExportMultisigInfoResponse, GetAddressParams, GetAddressResponse, GetBalanceParams,
    GetBalanceResponse, GetHeightResponse, ImportMultisigInfoParams, ImportMultisigInfoResponse,
    IncomingTransfer, IncomingTransfersParams, IncomingTransfersResponse, IsMultisigResponse,
    KexResponse, MakeMultisigParams, OpenWalletParams, PrepareMultisigParams,
    PrepareMultisigResponse, RefreshParams, RefreshResponse,
};
use crate::supervisor::RpcWallet;

pub(crate) const VAULT_WALLET_FILENAME: &str = "vault_wallet";
const VAULT_WALLET_KEYS_FILENAME: &str = "vault_wallet.keys";
const WALLET_LANGUAGE: &str = "English";
const MAX_MULTISIG_PARTICIPANTS: u16 = 16;

/// Verifies that all co-signers reported an identical non-empty primary vault address.
pub fn verify_unanimous_addresses<'a>(addresses: &[&'a str]) -> Result<&'a str, WalletError> {
    let Some(&first) = addresses.first() else {
        return Err(WalletError::InvalidState(
            "cannot verify unanimous address over empty attestation list".into(),
        ));
    };
    if first.trim().is_empty() {
        return Err(WalletError::InvalidResponse(
            "empty primary address in unanimous attestation".into(),
        ));
    }
    for &addr in &addresses[1..] {
        if addr != first {
            return Err(WalletError::InvalidResponse(
                "primary address mismatch across co-signers".into(),
            ));
        }
    }
    Ok(first)
}

impl RpcWallet {
    /// Opens an existing encrypted `vault_wallet` or creates a new one only on confirmed absence.
    pub async fn create_or_open_vault_wallet(
        &self,
        vault_id: &[u8; 32],
    ) -> Result<(), WalletError> {
        {
            let state = self.setup_state().lock().await;
            if let Some(existing) = state.bound_vault_id {
                if &existing != vault_id {
                    return Err(WalletError::InvalidState(
                        "wallet already bound to a different vault_id".into(),
                    ));
                }
            }
        }

        let wallet_path = self.config().wallet_dir.join(VAULT_WALLET_FILENAME);
        let keys_path = self.config().wallet_dir.join(VAULT_WALLET_KEYS_FILENAME);

        let wallet_exists = inspect_wallet_file(&wallet_path)?;
        let keys_exists = inspect_wallet_file(&keys_path)?;

        if !wallet_exists && !keys_exists {
            let _: EmptyResponse = self
                .call(
                    "create_wallet",
                    CreateWalletParams {
                        filename: VAULT_WALLET_FILENAME,
                        password: self.wallet_password().as_str(),
                        language: WALLET_LANGUAGE,
                    },
                )
                .await?;
            set_private_file_mode_if_exists(&wallet_path)?;
            set_private_file_mode_if_exists(&keys_path)?;
        } else {
            self.open_existing_wallet().await?;
        }

        let mut state = self.setup_state().lock().await;
        if state.bound_vault_id.is_none() {
            state.bound_vault_id = Some(*vault_id);
            state.expected_config = None;
            state.kex_round = None;
        }
        Ok(())
    }

    pub(crate) async fn open_existing_wallet(&self) -> Result<(), WalletError> {
        let _: EmptyResponse = self
            .call(
                "open_wallet",
                OpenWalletParams {
                    filename: VAULT_WALLET_FILENAME,
                    password: self.wallet_password().as_str(),
                    autosave_current: true,
                },
            )
            .await?;
        let mut state = self.setup_state().lock().await;
        if state.kex_round == Some(1) {
            state.kex_round = None;
        }
        Ok(())
    }

    /// Queries the wallet's current multisig initialization and key-exchange readiness (`is_multisig`).
    pub async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        let resp: IsMultisigResponse = self.call("is_multisig", EmptyParams {}).await?;
        let mut state = self.setup_state().lock().await;

        let (threshold, total) = if !resp.multisig {
            (1, 2)
        } else if let Some((t, n)) = state.expected_config {
            (t, n)
        } else {
            (resp.threshold, resp.total)
        };

        let status = resp.into_status(threshold, total)?;
        if status.is_multisig && state.expected_config.is_none() {
            state.expected_config = Some((status.threshold, status.total));
        }
        Ok(status)
    }

    /// Queries the vault wallet's primary Monero address (`get_address`).
    pub async fn primary_address(&self) -> Result<String, WalletError> {
        let resp: GetAddressResponse = self
            .call(
                "get_address",
                GetAddressParams {
                    account_index: 0,
                    address_index: [0],
                },
            )
            .await?;
        if resp.address.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "wallet returned empty primary address".into(),
            ));
        }
        if let Some(entry) = resp.addresses.iter().find(|entry| entry.address_index == 0) {
            if entry.address != resp.address {
                return Err(WalletError::InvalidResponse(
                    "inconsistent primary address entry in get_address".into(),
                ));
            }
        }
        Ok(resp.address)
    }

    /// Returns `(balance, unlocked_balance)` for account 0 in atomic piconero (`get_balance`).
    pub async fn balance(&self) -> Result<(u64, u64), WalletError> {
        let resp: GetBalanceResponse = self
            .call(
                "get_balance",
                GetBalanceParams {
                    account_index: 0,
                    all_accounts: false,
                    strict: false,
                },
            )
            .await?;
        if resp.unlocked_balance > resp.balance {
            return Err(WalletError::InvalidResponse(
                "unlocked_balance exceeds total balance".into(),
            ));
        }
        Ok((resp.balance, resp.unlocked_balance))
    }

    /// Refreshes the wallet against its daemon (`refresh`) and returns the current height (`get_height`).
    pub async fn refresh(&self) -> Result<u64, WalletError> {
        let _refresh: RefreshResponse = self
            .call("refresh", RefreshParams { start_height: 0 })
            .await?;
        let height: GetHeightResponse = self.call("get_height", EmptyParams {}).await?;
        Ok(height.height)
    }

    /// Prepares a fresh wallet for experimental multisig and returns its initial `multisig_info` string.
    pub async fn prepare_multisig(&self) -> Result<String, WalletError> {
        let resp: PrepareMultisigResponse = self
            .call("prepare_multisig", PrepareMultisigParams::default())
            .await?;
        if resp.multisig_info.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "wallet returned empty prepare_multisig multisig_info".into(),
            ));
        }
        let mut state = self.setup_state().lock().await;
        state.kex_round = Some(1);
        Ok(resp.multisig_info)
    }

    /// Combines peer-only `peer_infos` with `threshold` for the first multisig KEX step.
    pub async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let total = validate_peer_infos(peer_infos)?;
        if threshold == 0 || threshold > total {
            return Err(WalletError::InvalidState(format!(
                "unsupported multisig threshold {threshold}-of-{total}"
            )));
        }

        // In v0.18.5.5 the experimental opt-in is in memory until make
        // writes the keys. A process restarted after round one must restore
        // that flag. Discard the first-round message, never publish it again.
        if self.setup_state().lock().await.kex_round.is_none() {
            self.prepare_multisig().await?;
        }

        let kex_resp: KexResponse = self
            .call(
                "make_multisig",
                MakeMultisigParams {
                    multisig_info: peer_infos,
                    threshold,
                    password: self.wallet_password().as_str(),
                },
            )
            .await?;
        let status_resp: IsMultisigResponse = self.call("is_multisig", EmptyParams {}).await?;
        let primary = if status_resp.ready {
            Some(self.primary_address().await?)
        } else {
            None
        };
        let step = kex_resp.into_step(status_resp, threshold, total, primary.as_deref())?;

        let mut state = self.setup_state().lock().await;
        state.expected_config = Some((threshold, total));
        state.kex_round = Some(2);
        Ok(step)
    }

    /// Advances an in-progress multisig key exchange with peer-only `multisig_info` payloads.
    pub async fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let total = validate_peer_infos(peer_infos)?;

        let cached_config = {
            let state = self.setup_state().lock().await;
            state.expected_config
        };

        let (threshold, expected_total) = match cached_config {
            Some((t, n)) => {
                if total != n {
                    return Err(WalletError::InvalidState(
                        "peer_infos count does not match vault participant count".into(),
                    ));
                }
                (t, n)
            }
            None => {
                let pre: IsMultisigResponse = self.call("is_multisig", EmptyParams {}).await?;
                let (t, n) = (pre.threshold, pre.total);
                let status = pre.into_status(t, n)?;
                if !status.is_multisig || status.ready || n != total {
                    return Err(WalletError::InvalidState(
                        "wallet is not in an active multisig KEX state".into(),
                    ));
                }
                (t, n)
            }
        };

        let next_round = {
            let state = self.setup_state().lock().await;
            state.kex_round.unwrap_or(2).saturating_add(1)
        };
        let max_rounds = max_kex_rounds(threshold, expected_total);
        if next_round > max_rounds {
            return Err(WalletError::InvalidState(format!(
                "multisig KEX exceeded max_kex_rounds ({max_rounds})"
            )));
        }

        let kex_resp: KexResponse = self
            .call(
                "exchange_multisig_keys",
                ExchangeMultisigKeysParams {
                    multisig_info: peer_infos,
                    password: self.wallet_password().as_str(),
                    force_update_use_with_caution: false,
                },
            )
            .await?;
        let status_resp: IsMultisigResponse = self.call("is_multisig", EmptyParams {}).await?;
        let primary = if status_resp.ready {
            Some(self.primary_address().await?)
        } else {
            None
        };
        let step =
            kex_resp.into_step(status_resp, threshold, expected_total, primary.as_deref())?;

        let mut state = self.setup_state().lock().await;
        state.expected_config = Some((threshold, expected_total));
        state.kex_round = Some(next_round);
        Ok(step)
    }

    /// Exports partial key-image sync info (`export_multisig_info`) for co-signers.
    pub async fn export_sync_info(&self) -> Result<String, WalletError> {
        let resp: ExportMultisigInfoResponse =
            self.call("export_multisig_info", EmptyParams {}).await?;
        if resp.info.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "wallet returned empty export_multisig_info payload".into(),
            ));
        }
        Ok(resp.info)
    }

    /// Imports peers' partial key-image sync info (`import_multisig_info`), refreshes, and returns `n_outputs`.
    pub async fn import_sync_info(&self, peer_infos: &[String]) -> Result<u64, WalletError> {
        if peer_infos.is_empty() || peer_infos.iter().any(|info| info.trim().is_empty()) {
            return Err(WalletError::InvalidState(
                "import_sync_info requires non-empty peer payloads".into(),
            ));
        }
        let resp: ImportMultisigInfoResponse = self
            .call(
                "import_multisig_info",
                ImportMultisigInfoParams {
                    info: peer_infos,
                    refresh_after_import: !self.is_offline(),
                },
            )
            .await?;
        if !self.is_offline() {
            self.refresh().await?;
        }
        Ok(resp.n_outputs)
    }

    /// Computes a deterministic BLAKE3 fingerprint over sorted stable owned-output identities.
    ///
    /// Excludes mutable fields (`spent`, `key_image`, `frozen`, `unlocked`, and unlock height).
    pub async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        if self.is_offline() {
            return self.hybrid_output_fingerprint().await;
        }
        Ok(fingerprint_outputs(&self.incoming_transfers().await?))
    }

    pub(crate) async fn incoming_transfers(&self) -> Result<Vec<IncomingTransfer>, WalletError> {
        let resp: IncomingTransfersResponse = self
            .call(
                "incoming_transfers",
                IncomingTransfersParams {
                    transfer_type: "all",
                    account_index: 0,
                },
            )
            .await?;
        Ok(resp.transfers)
    }
}

fn validate_peer_infos(peer_infos: &[String]) -> Result<u16, WalletError> {
    if peer_infos.is_empty() || peer_infos.iter().any(|info| info.trim().is_empty()) {
        return Err(WalletError::InvalidState(
            "multisig KEX requires non-empty peer_infos".into(),
        ));
    }
    let total = u16::try_from(peer_infos.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| WalletError::InvalidState("multisig participant count overflow".into()))?;
    if !(2..=MAX_MULTISIG_PARTICIPANTS).contains(&total) {
        return Err(WalletError::InvalidState(format!(
            "unsupported multisig participant count {total}"
        )));
    }
    Ok(total)
}

fn inspect_wallet_file(path: &Path) -> Result<bool, WalletError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WalletError::InvalidState(
                    "vault wallet entry must be a regular non-symlink file".into(),
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(WalletError::Io(err)),
    }
}

fn set_private_file_mode_if_exists(path: &Path) -> Result<(), WalletError> {
    #[cfg(unix)]
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WalletError::InvalidState(
                    "vault wallet entry must be a regular non-symlink file".into(),
                ));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(WalletError::Io(err)),
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn fingerprint_outputs(transfers: &[IncomingTransfer]) -> [u8; 32] {
    let mut keys: Vec<(u64, u64, &str, &str, u32, u32, u64)> = transfers
        .iter()
        .map(|t| {
            (
                t.block_height,
                t.global_index,
                t.tx_hash.as_str(),
                t.pubkey.as_str(),
                t.subaddr_index.major,
                t.subaddr_index.minor,
                t.amount,
            )
        })
        .collect();
    keys.sort_unstable();

    let mut hasher = blake3::Hasher::new_derive_key("conclave.wallet.output-fingerprint.v1");
    hasher.update(&(keys.len() as u64).to_le_bytes());
    for (block_height, global_index, tx_hash, pubkey, major, minor, amount) in keys {
        hasher.update(&(tx_hash.len() as u64).to_le_bytes());
        hasher.update(tx_hash.as_bytes());
        hasher.update(&(pubkey.len() as u64).to_le_bytes());
        hasher.update(pubkey.as_bytes());
        hasher.update(&amount.to_le_bytes());
        hasher.update(&global_index.to_le_bytes());
        hasher.update(&block_height.to_le_bytes());
        hasher.update(&major.to_le_bytes());
        hasher.update(&minor.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}
