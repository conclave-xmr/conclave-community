use conclave_core::types::VerifiedTransferSummary;
use serde_json::{Map, Value};

use crate::backend::{KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError};
use crate::rpc_driver::{
    DescribeTransferParams, SignMultisigResponse, SubmitMultisigResponse, SweepAllParams,
    SweepAllResponse, TransferDestinationParam, TransferParams, TransferResponse, TxDataHexParams,
};
use crate::supervisor::RpcWallet;
use crate::verifier::VerificationFailure;

/// Parses a `describe_transfer` JSON-RPC result into a single [`VerifiedTransferSummary`].
///
/// Rejects empty or multi-transaction `desc` batches before selecting an element, requires all
/// critical fields with exact integer amounts, preserves duplicated destinations, and enforces
/// checked conservation (`amount_in == amount_out + fee` and
/// `sum(recipients) + change_amount == amount_out`).
pub fn parse_description(value: Value) -> Result<VerifiedTransferSummary, WalletError> {
    let obj = value.as_object().ok_or_else(|| {
        WalletError::InvalidResponse("describe_transfer response must be a JSON object".into())
    })?;
    let desc = obj.get("desc").and_then(Value::as_array).ok_or_else(|| {
        WalletError::InvalidResponse("describe_transfer response missing desc array".into())
    })?;

    if desc.len() != 1 {
        return Err(WalletError::Verification(
            VerificationFailure::BatchCountNotOne(desc.len()),
        ));
    }

    let entry = desc[0].as_object().ok_or_else(|| {
        WalletError::InvalidResponse("describe_transfer entry must be a JSON object".into())
    })?;

    let amount_in = require_u64(entry, "amount_in")?;
    let amount_out = require_u64(entry, "amount_out")?;
    let fee = require_u64(entry, "fee")?;
    let unlock_time = require_u64(entry, "unlock_time")?;
    let change_amount = require_u64(entry, "change_amount")?;
    let change_address = require_str(entry, "change_address")?.to_string();

    if change_amount > 0 && change_address.trim().is_empty() {
        return Err(WalletError::InvalidResponse(
            "describe_transfer entry has positive change_amount with empty change_address".into(),
        ));
    }

    let raw_recipients = entry
        .get("recipients")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            WalletError::InvalidResponse("describe_transfer entry missing recipients array".into())
        })?;

    let mut recipients = Vec::with_capacity(raw_recipients.len());
    for item in raw_recipients {
        let rec_obj = item.as_object().ok_or_else(|| {
            WalletError::InvalidResponse("describe_transfer recipient must be a JSON object".into())
        })?;
        let address = require_str(rec_obj, "address")?;
        if address.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "describe_transfer recipient address must not be empty".into(),
            ));
        }
        let amount = require_u64(rec_obj, "amount")?;
        recipients.push((address.to_string(), amount));
    }

    let dummy_outputs = match entry.get("dummy_outputs") {
        None => 0,
        Some(val) => {
            let n = val.as_u64().ok_or_else(|| {
                WalletError::InvalidResponse(
                    "describe_transfer entry has invalid dummy_outputs".into(),
                )
            })?;
            u32::try_from(n).map_err(|_| {
                WalletError::InvalidResponse(
                    "describe_transfer dummy_outputs exceeds u32 range".into(),
                )
            })?
        }
    };

    let payment_id = match entry.get("payment_id") {
        None => String::new(),
        Some(val) => val
            .as_str()
            .ok_or_else(|| {
                WalletError::InvalidResponse(
                    "describe_transfer entry has non-string payment_id".into(),
                )
            })?
            .to_string(),
    };

    let mut recipient_sum: u64 = 0;
    for (_, amount) in &recipients {
        recipient_sum = recipient_sum
            .checked_add(*amount)
            .ok_or(WalletError::Verification(
                VerificationFailure::ConservationViolation {
                    amount_in,
                    amount_out: u64::MAX,
                    fee,
                },
            ))?;
    }
    let computed_out =
        recipient_sum
            .checked_add(change_amount)
            .ok_or(WalletError::Verification(
                VerificationFailure::ConservationViolation {
                    amount_in,
                    amount_out: u64::MAX,
                    fee,
                },
            ))?;
    if computed_out != amount_out || amount_out.checked_add(fee) != Some(amount_in) {
        return Err(WalletError::Verification(
            VerificationFailure::ConservationViolation {
                amount_in,
                amount_out,
                fee,
            },
        ));
    }

    Ok(VerifiedTransferSummary {
        recipients,
        change_address,
        change_amount,
        fee,
        unlock_time,
        amount_in,
        dummy_outputs,
        payment_id,
    })
}

fn require_u64(obj: &Map<String, Value>, field: &str) -> Result<u64, WalletError> {
    obj.get(field).and_then(Value::as_u64).ok_or_else(|| {
        WalletError::InvalidResponse(format!("describe_transfer missing or invalid {field}"))
    })
}

fn require_str<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str, WalletError> {
    obj.get(field).and_then(Value::as_str).ok_or_else(|| {
        WalletError::InvalidResponse(format!("describe_transfer missing or invalid {field}"))
    })
}

impl RpcWallet {
    /// Constructs an unsigned multisig transaction set (`do_not_relay = true`, `get_tx_hex = false`)
    /// and returns `multisig_txset` hex without relaying.
    pub async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        subtract_fee_from: &[u32],
    ) -> Result<String, WalletError> {
        if destinations.is_empty() {
            return Err(WalletError::InvalidState(
                "construct_multisig_tx requires at least one destination".into(),
            ));
        }
        for (address, _) in destinations {
            if address.trim().is_empty() {
                return Err(WalletError::InvalidState(
                    "destination address must not be empty".into(),
                ));
            }
        }
        for &idx in subtract_fee_from {
            let Ok(i) = usize::try_from(idx) else {
                return Err(WalletError::InvalidState(
                    "subtract_fee_from index out of bounds".into(),
                ));
            };
            if i >= destinations.len() {
                return Err(WalletError::InvalidState(
                    "subtract_fee_from index out of bounds".into(),
                ));
            }
        }

        let dest_params: Vec<TransferDestinationParam<'_>> = destinations
            .iter()
            .map(|(address, amount)| TransferDestinationParam {
                address: address.as_str(),
                amount: *amount,
            })
            .collect();

        let resp: TransferResponse = self
            .call(
                "transfer",
                TransferParams {
                    destinations: dest_params,
                    account_index: 0,
                    subtract_fee_from_outputs: subtract_fee_from,
                    unlock_time: 0,
                    get_tx_key: false,
                    do_not_relay: true,
                    get_tx_hex: false,
                    get_tx_metadata: false,
                },
            )
            .await?;

        if !resp.tx_hash.trim().is_empty() || !resp.tx_blob.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "transfer unexpectedly returned relayed transaction data".into(),
            ));
        }
        if resp.multisig_txset.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "transfer returned empty multisig_txset".into(),
            ));
        }

        Ok(resp.multisig_txset)
    }

    /// Sweeps all unlocked outputs in account 0 to `address` (`do_not_relay = true`) and
    /// returns `multisig_txset` hex.
    pub async fn sweep(&self, address: &str) -> Result<String, WalletError> {
        if address.trim().is_empty() {
            return Err(WalletError::InvalidState(
                "sweep destination address must not be empty".into(),
            ));
        }

        let resp: SweepAllResponse = self
            .call(
                "sweep_all",
                SweepAllParams {
                    address,
                    account_index: 0,
                    outputs: 1,
                    unlock_time: 0,
                    get_tx_keys: false,
                    do_not_relay: true,
                    get_tx_hex: false,
                    get_tx_metadata: false,
                },
            )
            .await?;

        if !resp.tx_hash_list.is_empty() || !resp.tx_blob_list.is_empty() {
            return Err(WalletError::InvalidResponse(
                "sweep_all unexpectedly returned relayed transaction data".into(),
            ));
        }
        if !resp.amount_list.is_empty() && resp.amount_list.len() != 1 {
            return Err(WalletError::Verification(
                VerificationFailure::BatchCountNotOne(resp.amount_list.len()),
            ));
        }
        if !resp.fee_list.is_empty() && resp.fee_list.len() != 1 {
            return Err(WalletError::Verification(
                VerificationFailure::BatchCountNotOne(resp.fee_list.len()),
            ));
        }
        if resp.multisig_txset.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "sweep_all returned empty multisig_txset".into(),
            ));
        }

        Ok(resp.multisig_txset)
    }

    /// Parses `multisig_txset_hex` locally via `describe_transfer` for independent verification.
    pub async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        if multisig_txset_hex.trim().is_empty() {
            return Err(WalletError::InvalidState(
                "multisig_txset_hex must not be empty".into(),
            ));
        }

        let value: Value = self
            .call(
                "describe_transfer",
                DescribeTransferParams {
                    multisig_txset: multisig_txset_hex,
                },
            )
            .await?;
        parse_description(value)
    }

    /// Signs `multisig_txset_hex` (`sign_multisig`) and returns `(updated_tx_data_hex, tx_hash_list)`.
    ///
    /// Callers MUST run [`crate::verifier::TransferVerifier::verify`] and record the durable
    /// `sign_once` guard prior to invoking this method.
    pub async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError> {
        if multisig_txset_hex.trim().is_empty() {
            return Err(WalletError::InvalidState(
                "multisig_txset_hex must not be empty".into(),
            ));
        }

        let resp: SignMultisigResponse = self
            .call(
                "sign_multisig",
                TxDataHexParams {
                    tx_data_hex: multisig_txset_hex,
                },
            )
            .await?;

        if resp.tx_data_hex.trim().is_empty() {
            return Err(WalletError::InvalidResponse(
                "sign_multisig returned empty tx_data_hex".into(),
            ));
        }
        if resp.tx_hash_list.iter().any(|h| h.trim().is_empty()) {
            return Err(WalletError::InvalidResponse(
                "sign_multisig returned empty transaction hash".into(),
            ));
        }

        Ok((resp.tx_data_hex, resp.tx_hash_list))
    }

    /// Broadcasts a fully signed multisig transaction (`submit_multisig`) and returns `tx_hash_list`.
    pub async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError> {
        if signed_tx_data_hex.trim().is_empty() {
            return Err(WalletError::InvalidState(
                "signed_tx_data_hex must not be empty".into(),
            ));
        }

        let resp: SubmitMultisigResponse = self
            .call(
                "submit_multisig",
                TxDataHexParams {
                    tx_data_hex: signed_tx_data_hex,
                },
            )
            .await?;

        if resp.tx_hash_list.is_empty() || resp.tx_hash_list.iter().any(|h| h.trim().is_empty()) {
            return Err(WalletError::InvalidResponse(
                "submit_multisig returned empty tx_hash_list".into(),
            ));
        }

        Ok(resp.tx_hash_list)
    }
}

impl WalletBackend for RpcWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }

    async fn create_or_open_vault_wallet(&self, vault_id: &[u8; 32]) -> Result<(), WalletError> {
        RpcWallet::create_or_open_vault_wallet(self, vault_id).await
    }

    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        RpcWallet::multisig_status(self).await
    }

    async fn primary_address(&self) -> Result<String, WalletError> {
        RpcWallet::primary_address(self).await
    }

    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        RpcWallet::balance(self).await
    }

    async fn refresh(&self) -> Result<u64, WalletError> {
        RpcWallet::refresh(self).await
    }

    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        RpcWallet::prepare_multisig(self).await
    }

    async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        RpcWallet::make_multisig(self, threshold, peer_infos).await
    }

    async fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        RpcWallet::exchange_multisig_keys(self, peer_infos).await
    }

    async fn hybrid_output_view(&self) -> Result<([u8; 32], u64), WalletError> {
        RpcWallet::hybrid_output_view(self).await
    }

    async fn export_outputs(&self) -> Result<Vec<u8>, WalletError> {
        self.export_output_data().await
    }

    async fn import_outputs(&self, data: &[u8]) -> Result<[u8; 32], WalletError> {
        self.import_output_data(data).await
    }

    async fn signed_tx_hash(&mut self, set: &str) -> Result<[u8; 32], WalletError> {
        self.derive_signed_hash(set).await
    }

    async fn export_sync_info(&self) -> Result<String, WalletError> {
        RpcWallet::export_sync_info(self).await
    }

    async fn import_sync_info(&self, peer_infos: &[String]) -> Result<u64, WalletError> {
        RpcWallet::import_sync_info(self, peer_infos).await
    }

    async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        subtract_fee_from: &[u32],
    ) -> Result<String, WalletError> {
        RpcWallet::construct_multisig_tx(self, destinations, subtract_fee_from).await
    }

    async fn sweep(&self, address: &str) -> Result<String, WalletError> {
        RpcWallet::sweep(self, address).await
    }

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        RpcWallet::describe_multisig_tx(self, multisig_txset_hex).await
    }

    async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError> {
        RpcWallet::sign_multisig_tx(self, multisig_txset_hex).await
    }

    async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError> {
        RpcWallet::submit_multisig_tx(self, signed_tx_data_hex).await
    }
}
