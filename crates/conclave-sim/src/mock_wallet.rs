use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use conclave_core::types::{MemberIndex, Network, VerifiedTransferSummary, canonical_cbor};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use serde::{Deserialize, Serialize};

const DEFAULT_MOCK_FEE_PICONERO: u64 = 15_000_000;
const KEX_BLOB_PREFIX: &str = "MultisigV1:";

/// Simulated unspent transaction output tracked on [`MockLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockUtxo {
    pub id: u64,
    pub address: String,
    pub amount: u64,
    pub unlock_height: u64,
    pub spent_by_tx: Option<String>,
    pub key_image: [u8; 32],
}

/// Record of a multisig transaction broadcast to [`MockLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockSubmittedTx {
    pub tx_hash: String,
    pub vault_id: [u8; 32],
    pub epoch: u64,
    pub signer_wallets: Vec<u64>,
    pub signer_members: Vec<MemberIndex>,
    pub input_utxo_ids: Vec<u64>,
    pub summary: VerifiedTransferSummary,
}

#[derive(Debug)]
struct MockLedgerInner {
    blockchain_height: u64,
    next_utxo_id: u64,
    next_wallet_id: u64,
    utxos: BTreeMap<u64, MockUtxo>,
    submitted_tx_hashes: Vec<String>,
    submitted_txs: Vec<MockSubmittedTx>,
    sign_calls: BTreeMap<(MemberIndex, u64), usize>,
}

/// Shared deterministic simulated Monero blockchain ledger used across all nodes in a simulation.
#[derive(Debug, Clone)]
pub struct MockLedger {
    inner: Arc<Mutex<MockLedgerInner>>,
}

impl Default for MockLedger {
    fn default() -> Self {
        Self::new(100)
    }
}

impl MockLedger {
    /// Creates a fresh [`MockLedger`] starting at `initial_height`.
    pub fn new(initial_height: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockLedgerInner {
                blockchain_height: initial_height,
                next_utxo_id: 1,
                next_wallet_id: 1,
                utxos: BTreeMap::new(),
                submitted_tx_hashes: Vec::new(),
                submitted_txs: Vec::new(),
                sign_calls: BTreeMap::new(),
            })),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MockLedgerInner>, WalletError> {
        self.inner
            .lock()
            .map_err(|_| WalletError::Backend("MockLedger mutex poisoned".into()))
    }

    /// Returns the current simulated blockchain height.
    pub fn blockchain_height(&self) -> u64 {
        match self.inner.lock() {
            Ok(guard) => guard.blockchain_height,
            Err(poisoned) => poisoned.into_inner().blockchain_height,
        }
    }

    /// Advances the simulated blockchain height by `count` blocks.
    pub fn mine_blocks(&self, count: u64) -> u64 {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.blockchain_height = guard.blockchain_height.saturating_add(count);
        guard.blockchain_height
    }

    /// Mints a new unlocked UTXO to `address` for `amount_piconero` and mines one block.
    pub fn fund_vault(&self, address: &str, amount_piconero: u64) -> MockUtxo {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.blockchain_height = guard.blockchain_height.saturating_add(1);
        let id = guard.next_utxo_id;
        guard.next_utxo_id = id.saturating_add(1);
        let key_image = derive_key_image(id);
        let utxo = MockUtxo {
            id,
            address: address.to_owned(),
            amount: amount_piconero,
            unlock_height: guard.blockchain_height,
            spent_by_tx: None,
            key_image,
        };
        guard.utxos.insert(id, utxo.clone());
        utxo
    }

    /// Returns all currently unspent UTXOs belonging to `address`.
    pub fn unspent_utxos_for(&self, address: &str) -> Vec<MockUtxo> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .utxos
            .values()
            .filter(|u| u.address == address && u.spent_by_tx.is_none())
            .cloned()
            .collect()
    }

    /// Returns `(total_balance, unlocked_balance)` in atomic piconero for `address`.
    pub fn balance_for(&self, address: &str) -> (u64, u64) {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut total = 0u64;
        let mut unlocked = 0u64;
        for u in guard.utxos.values() {
            if u.address == address && u.spent_by_tx.is_none() {
                total = total.saturating_add(u.amount);
                if u.unlock_height <= guard.blockchain_height {
                    unlocked = unlocked.saturating_add(u.amount);
                }
            }
        }
        (total, unlocked)
    }

    /// Returns all submitted transaction hashes in broadcast order.
    pub fn submitted_tx_hashes(&self) -> Vec<String> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.submitted_tx_hashes.clone()
    }

    /// Returns detailed records of all submitted transactions.
    pub fn submitted_txs(&self) -> Vec<MockSubmittedTx> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.submitted_txs.clone()
    }

    /// Returns a snapshot of `(MemberIndex, epoch) -> sign_count`.
    pub fn sign_calls(&self) -> BTreeMap<(MemberIndex, u64), usize> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.sign_calls.clone()
    }

    /// Returns how many times `member` signed in `epoch`.
    pub fn sign_calls_for(&self, member: MemberIndex, epoch: u64) -> usize {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.sign_calls.get(&(member, epoch)).copied().unwrap_or(0)
    }

    /// Asserts that no `(MemberIndex, epoch)` has ever recorded more than 1 signing call.
    pub fn assert_sign_once_invariant(&self) {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (&(member, epoch), &count) in &guard.sign_calls {
            if count > 1 {
                panic!(
                    "INV-SIGN-ONCE VIOLATION: member {member} signed {count} times in epoch {epoch}"
                );
            }
        }
    }

    fn allocate_wallet_id(&self) -> Result<u64, WalletError> {
        let mut guard = self.lock()?;
        let id = guard.next_wallet_id;
        guard.next_wallet_id = id.saturating_add(1);
        Ok(id)
    }

    fn record_sign_call(
        &self,
        member: Option<MemberIndex>,
        epoch: u64,
        honest: bool,
    ) -> Result<(), WalletError> {
        let Some(member_idx) = member else {
            return Ok(());
        };
        let mut guard = self.lock()?;
        let count = guard.sign_calls.entry((member_idx, epoch)).or_insert(0);
        *count = count.saturating_add(1);
        if honest && *count > 1 {
            let observed = *count;
            drop(guard);
            panic!(
                "INV-SIGN-ONCE VIOLATION: honest node {member_idx} signed {observed} times in epoch {epoch}"
            );
        }
        Ok(())
    }

    fn apply_submitted_tx(&self, txset: &MockTxSet) -> Result<Vec<String>, WalletError> {
        let mut guard = self.lock()?;
        let current_height = guard.blockchain_height;
        if txset.input_utxo_ids.is_empty() {
            return Err(WalletError::InvalidState(
                "cannot submit transaction with no input UTXOs".into(),
            ));
        }

        for &utxo_id in &txset.input_utxo_ids {
            let Some(utxo) = guard.utxos.get(&utxo_id) else {
                return Err(WalletError::Rpc {
                    code: -1,
                    message: format!("unknown input UTXO {utxo_id}"),
                });
            };
            if utxo.spent_by_tx.is_some() {
                return Err(WalletError::Rpc {
                    code: -2,
                    message: format!("input UTXO {utxo_id} already spent (double spend)"),
                });
            }
            if utxo.unlock_height > current_height {
                return Err(WalletError::InsufficientUnlockedBalance {
                    needed: txset.amount_in,
                    available: 0,
                });
            }
        }

        let tx_hash = txset.tx_hash()?;
        for &utxo_id in &txset.input_utxo_ids {
            if let Some(utxo) = guard.utxos.get_mut(&utxo_id) {
                utxo.spent_by_tx = Some(tx_hash.clone());
            }
        }

        guard.blockchain_height = guard.blockchain_height.saturating_add(1);
        let new_height = guard.blockchain_height;

        if txset.change_amount > 0 {
            let change_id = guard.next_utxo_id;
            guard.next_utxo_id = change_id.saturating_add(1);
            guard.utxos.insert(
                change_id,
                MockUtxo {
                    id: change_id,
                    address: txset.change_address.clone(),
                    amount: txset.change_amount,
                    unlock_height: new_height,
                    spent_by_tx: None,
                    key_image: derive_key_image(change_id),
                },
            );
        }

        guard.submitted_tx_hashes.push(tx_hash.clone());
        guard.submitted_txs.push(MockSubmittedTx {
            tx_hash: tx_hash.clone(),
            vault_id: txset.vault_id,
            epoch: txset.epoch,
            signer_wallets: txset.signers.clone(),
            signer_members: txset.signer_members.clone(),
            input_utxo_ids: txset.input_utxo_ids.clone(),
            summary: txset.summary(),
        });

        Ok(vec![tx_hash])
    }
}

/// Realistic serialized representation of a Monero `multisig_txset` used by [`MockMoneroWallet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockTxSet {
    pub txset_id: [u8; 32],
    pub vault_id: [u8; 32],
    pub epoch: u64,
    pub step: u16,
    pub signers: Vec<u64>,
    pub signer_members: Vec<MemberIndex>,
    pub eligible_wallet_ids: BTreeSet<u64>,
    pub wrap_chain: Vec<[u8; 32]>,
    pub input_utxo_ids: Vec<u64>,
    pub recipients: Vec<(String, u64)>,
    pub change_address: String,
    pub change_amount: u64,
    pub fee: u64,
    pub unlock_time: u64,
    pub amount_in: u64,
    pub dummy_outputs: u32,
    pub payment_id: String,
}

impl MockTxSet {
    /// Serializes this txset as canonical CBOR and encodes it as a lowercase hex string.
    pub fn encode_hex(&self) -> Result<String, WalletError> {
        let bytes =
            canonical_cbor(self).map_err(|e| WalletError::Backend(e.to_string()))?;
        Ok(hex_encode(&bytes))
    }

    /// Decodes a hex-encoded canonical CBOR [`MockTxSet`].
    pub fn decode_hex(hex_str: &str) -> Result<Self, WalletError> {
        let bytes = hex_decode(hex_str)?;
        let mut cursor = Cursor::new(&bytes);
        let txset: Self = ciborium::from_reader(&mut cursor)
            .map_err(|e| WalletError::InvalidResponse(format!("invalid txset CBOR: {e}")))?;
        if usize::try_from(cursor.position()) != Ok(bytes.len()) {
            return Err(WalletError::InvalidResponse(
                "trailing bytes in multisig_txset".into(),
            ));
        }
        Ok(txset)
    }

    /// Builds the [`VerifiedTransferSummary`] described by this txset.
    pub fn summary(&self) -> VerifiedTransferSummary {
        VerifiedTransferSummary {
            recipients: self.recipients.clone(),
            change_address: self.change_address.clone(),
            change_amount: self.change_amount,
            fee: self.fee,
            unlock_time: self.unlock_time,
            amount_in: self.amount_in,
            dummy_outputs: self.dummy_outputs,
            payment_id: self.payment_id.clone(),
        }
    }

    /// Computes the summary digest bound into each sequential wrap tag.
    pub fn summary_digest(&self) -> Result<[u8; 32], WalletError> {
        let summary_cbor = canonical_cbor(&self.summary())
            .map_err(|e| WalletError::Backend(e.to_string()))?;
        let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-txset-summary.v1");
        hasher.update(&self.vault_id);
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&summary_cbor);
        Ok(hasher.finalize().into())
    }

    /// Computes a deterministic 64-hex transaction ID for this txset.
    pub fn tx_hash(&self) -> Result<String, WalletError> {
        let summary_digest = self.summary_digest()?;
        let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-tx-hash.v1");
        hasher.update(&self.txset_id);
        hasher.update(&self.vault_id);
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&summary_digest);
        for id in &self.input_utxo_ids {
            hasher.update(&id.to_be_bytes());
        }
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(hex_encode(&digest))
    }

    /// Verifies strict sequential wrapping across `signers` and `wrap_chain`.
    pub fn verify_wrap_chain(&self) -> Result<(), WalletError> {
        if self.step == 0 {
            return Err(WalletError::InvalidResponse(
                "multisig_txset step cannot be 0".into(),
            ));
        }
        let expected_len = usize::from(self.step);
        if self.signers.len() != expected_len || self.wrap_chain.len() != expected_len {
            return Err(WalletError::InvalidResponse(format!(
                "sequential wrap chain length mismatch at step {}",
                self.step
            )));
        }

        let summary_digest = self.summary_digest()?;
        let mut seen_signers = BTreeSet::new();
        let mut prev_tag = [0u8; 32];
        for (idx, (&signer_id, &tag)) in self.signers.iter().zip(&self.wrap_chain).enumerate() {
            if !seen_signers.insert(signer_id) {
                return Err(WalletError::InvalidState(
                    "duplicate signer in sequential multisig_txset".into(),
                ));
            }
            if !self.eligible_wallet_ids.contains(&signer_id) {
                return Err(WalletError::InvalidState(format!(
                    "signer wallet {signer_id} is not in proposer's eligible_signers"
                )));
            }
            let step_num = u16::try_from(idx + 1)
                .map_err(|_| WalletError::InvalidResponse("step overflow".into()))?;
            let expected_tag = compute_wrap_tag(
                &prev_tag,
                step_num,
                signer_id,
                &self.txset_id,
                &summary_digest,
            );
            if tag != expected_tag {
                return Err(WalletError::InvalidState(format!(
                    "broken sequential multisig_txset wrap tag at step {step_num}"
                )));
            }
            prev_tag = tag;
        }
        Ok(())
    }

    /// Appends a sequential signature step for `signer_wallet_id`, returning the updated txset.
    pub fn wrap_with_signer(
        mut self,
        signer_wallet_id: u64,
        member_index: Option<MemberIndex>,
    ) -> Result<Self, WalletError> {
        self.verify_wrap_chain()?;
        if self.signers.contains(&signer_wallet_id) {
            return Err(WalletError::InvalidState(
                "wallet already signed this multisig_txset".into(),
            ));
        }
        if !self.eligible_wallet_ids.contains(&signer_wallet_id) {
            return Err(WalletError::InvalidState(format!(
                "wallet {signer_wallet_id} not in proposer's imported eligible_signers"
            )));
        }
        let next_step = self
            .step
            .checked_add(1)
            .ok_or_else(|| WalletError::InvalidState("step overflow".into()))?;
        let summary_digest = self.summary_digest()?;
        let prev_tag = self.wrap_chain.last().copied().unwrap_or([0u8; 32]);
        let next_tag = compute_wrap_tag(
            &prev_tag,
            next_step,
            signer_wallet_id,
            &self.txset_id,
            &summary_digest,
        );
        self.step = next_step;
        self.signers.push(signer_wallet_id);
        if let Some(idx) = member_index {
            self.signer_members.push(idx);
        }
        self.wrap_chain.push(next_tag);
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MockKexBlob {
    vault_id: [u8; 32],
    round: u8,
    wallet_id: u64,
    threshold: Option<u16>,
    total: Option<u16>,
    material: [u8; 32],
}

impl MockKexBlob {
    fn encode(&self) -> Result<String, WalletError> {
        let bytes =
            canonical_cbor(self).map_err(|e| WalletError::Backend(e.to_string()))?;
        Ok(format!("{KEX_BLOB_PREFIX}{}", hex_encode(&bytes)))
    }

    fn decode(raw: &str) -> Result<Self, WalletError> {
        let Some(rest) = raw.strip_prefix(KEX_BLOB_PREFIX) else {
            return Err(WalletError::InvalidResponse(
                "invalid KEX multisig_info prefix".into(),
            ));
        };
        let bytes = hex_decode(rest)?;
        let mut cursor = Cursor::new(&bytes);
        let blob: Self = ciborium::from_reader(&mut cursor)
            .map_err(|e| WalletError::InvalidResponse(format!("invalid KEX CBOR: {e}")))?;
        if usize::try_from(cursor.position()) != Ok(bytes.len()) {
            return Err(WalletError::InvalidResponse(
                "trailing bytes in KEX multisig_info".into(),
            ));
        }
        Ok(blob)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MockSyncInfo {
    vault_id: [u8; 32],
    wallet_id: u64,
    member_index: Option<MemberIndex>,
    wallet_height: u64,
    utxo_ids: BTreeSet<u64>,
}

impl MockSyncInfo {
    fn encode_hex(&self) -> Result<String, WalletError> {
        let bytes =
            canonical_cbor(self).map_err(|e| WalletError::Backend(e.to_string()))?;
        Ok(hex_encode(&bytes))
    }

    fn decode_hex(hex_str: &str) -> Result<Self, WalletError> {
        let bytes = hex_decode(hex_str)?;
        let mut cursor = Cursor::new(&bytes);
        let info: Self = ciborium::from_reader(&mut cursor)
            .map_err(|e| WalletError::InvalidResponse(format!("invalid SyncInfo CBOR: {e}")))?;
        if usize::try_from(cursor.position()) != Ok(bytes.len()) {
            return Err(WalletError::InvalidResponse(
                "trailing bytes in SyncInfo".into(),
            ));
        }
        Ok(info)
    }
}

#[derive(Debug, Clone)]
enum KexStage {
    Closed,
    Opened,
    Prepared {
        r1_material: [u8; 32],
    },
    Exchanging {
        current_round: u8,
        threshold: u16,
        total: u16,
        transcript: [u8; 32],
    },
    Ready {
        threshold: u16,
        total: u16,
        primary_address: String,
    },
}

#[derive(Debug)]
struct MockWalletInner {
    wallet_id: u64,
    network: Network,
    honest: bool,
    member_index: Option<MemberIndex>,
    current_epoch: u64,
    vault_id: Option<[u8; 32]>,
    kex_stage: KexStage,
    fee_piconero: u64,
    next_tx_nonce: u64,
    known_height: u64,
    known_utxos: BTreeSet<u64>,
    imported_peer_utxos: BTreeMap<u64, BTreeSet<u64>>,
    signed_txset_ids: BTreeSet<[u8; 32]>,
}

/// Stateful in-memory Monero multisig wallet implementing [`WalletBackend`].
///
/// Faithfully models `monero-wallet-rpc` DKG round counts `(N - M + 1)`, KEX blob
/// verification, partial key-image sync sets (`eligible_signers`), strict sequential
/// `multisig_txset` wrapping, `describe_multisig_tx` decoding, and panics on `INV-SIGN-ONCE`.
#[derive(Debug, Clone)]
pub struct MockMoneroWallet {
    pub(crate) topology: SigningTopology,
    offline: bool,
    ledger: MockLedger,
    inner: Arc<Mutex<MockWalletInner>>,
}

impl MockMoneroWallet {
    /// Creates a new [`MockMoneroWallet`] connected to `ledger` on `network`.
    pub fn new(ledger: MockLedger, network: Network) -> Result<Self, WalletError> {
        Self::with_mode(ledger, network, false)
    }

    pub(crate) fn with_mode(
        ledger: MockLedger,
        network: Network,
        offline: bool,
    ) -> Result<Self, WalletError> {
        let wallet_id = ledger.allocate_wallet_id()?;
        Ok(Self {
            offline,
            topology: SigningTopology::SequentialBaton,
            ledger,
            inner: Arc::new(Mutex::new(MockWalletInner {
                wallet_id,
                network,
                honest: true,
                member_index: None,
                current_epoch: 0,
                vault_id: None,
                kex_stage: KexStage::Closed,
                fee_piconero: DEFAULT_MOCK_FEE_PICONERO,
                next_tx_nonce: 1,
                known_height: 0,
                known_utxos: BTreeSet::new(),
                imported_peer_utxos: BTreeMap::new(),
                signed_txset_ids: BTreeSet::new(),
            })),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MockWalletInner>, WalletError> {
        self.inner
            .lock()
            .map_err(|_| WalletError::Backend("MockMoneroWallet mutex poisoned".into()))
    }

    /// Returns this wallet's unique simulator identifier.
    pub fn wallet_id(&self) -> u64 {
        match self.inner.lock() {
            Ok(g) => g.wallet_id,
            Err(poisoned) => poisoned.into_inner().wallet_id,
        }
    }

    /// Marks this wallet as honest (`true`, default) or Byzantine (`false`).
    pub fn set_honest(&self, honest: bool) {
        if let Ok(mut g) = self.inner.lock() {
            g.honest = honest;
        }
    }

    /// Binds this wallet's canonical [`MemberIndex`] once the vault roster locks.
    pub fn set_member_index(&self, index: MemberIndex) {
        if let Ok(mut g) = self.inner.lock() {
            g.member_index = Some(index);
        }
    }

    /// Updates this wallet's tracked active spend epoch.
    pub fn set_epoch(&self, epoch: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.current_epoch = epoch;
        }
    }

    /// Overrides the fixed transaction fee in piconero used by `construct_multisig_tx`.
    pub fn set_fee_piconero(&self, fee: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.fee_piconero = fee;
        }
    }

    /// Refreshes against [`MockLedger`] and returns `(height, newly_discovered_unspent_outputs)`.
    pub fn refresh_with_new_outputs(&self) -> Result<(u64, bool), WalletError> {
        if self.offline {
            return Err(WalletError::Unsupported("offline refresh".into()));
        }
        let height = self.ledger.blockchain_height();
        let mut guard = self.lock()?;
        guard.known_height = height;
        let primary_address = match &guard.kex_stage {
            KexStage::Ready {
                primary_address, ..
            } => Some(primary_address.clone()),
            _ => None,
        };
        let Some(addr) = primary_address else {
            return Ok((height, false));
        };
        let current_ids: BTreeSet<u64> = self
            .ledger
            .unspent_utxos_for(&addr)
            .into_iter()
            .map(|u| u.id)
            .collect();
        let has_new = current_ids.iter().any(|id| !guard.known_utxos.contains(id));
        guard.known_utxos = current_ids;
        Ok((height, has_new))
    }

    /// Returns the set of unspent UTXO IDs currently known to this wallet.
    pub fn known_utxo_ids(&self) -> BTreeSet<u64> {
        match self.inner.lock() {
            Ok(g) => g.known_utxos.clone(),
            Err(poisoned) => poisoned.into_inner().known_utxos.clone(),
        }
    }

    /// Returns how many distinct peer wallets have imported sync info covering all of this wallet's
    /// currently known unspent UTXOs.
    pub fn synced_peer_count_for_current_utxos(&self) -> usize {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .imported_peer_utxos
            .values()
            .filter(|peer_utxos| guard.known_utxos.iter().all(|id| peer_utxos.contains(id)))
            .count()
    }

    /// Constructs a [`MockTxSet`] directly with custom fields (used by simulator/Byzantine injectors).
    #[allow(clippy::too_many_arguments)]
    pub fn build_custom_txset(
        &self,
        epoch: u64,
        recipients: Vec<(String, u64)>,
        change_address: String,
        change_amount: u64,
        fee: u64,
        unlock_time: u64,
        eligible_wallet_ids: BTreeSet<u64>,
        input_utxo_ids: Vec<u64>,
        amount_in: u64,
    ) -> Result<MockTxSet, WalletError> {
        let mut guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet has no vault_id".into()))?;
        let nonce = guard.next_tx_nonce;
        guard.next_tx_nonce = nonce.saturating_add(1);

        let mut id_hasher = blake3::Hasher::new_derive_key("conclave.mock-txset-id.v1");
        id_hasher.update(&vault_id);
        id_hasher.update(&epoch.to_be_bytes());
        id_hasher.update(&guard.wallet_id.to_be_bytes());
        id_hasher.update(&nonce.to_be_bytes());
        let txset_id: [u8; 32] = id_hasher.finalize().into();

        let signer_members = guard.member_index.into_iter().collect();
        let mut eligible = eligible_wallet_ids;
        eligible.insert(guard.wallet_id);

        let mut txset = MockTxSet {
            txset_id,
            vault_id,
            epoch,
            step: 1,
            signers: vec![guard.wallet_id],
            signer_members,
            eligible_wallet_ids: eligible,
            wrap_chain: Vec::new(),
            input_utxo_ids,
            recipients,
            change_address,
            change_amount,
            fee,
            unlock_time,
            amount_in,
            dummy_outputs: 0,
            payment_id: String::new(),
        };
        let summary_digest = txset.summary_digest()?;
        let tag = compute_wrap_tag(
            &[0u8; 32],
            1,
            guard.wallet_id,
            &txset.txset_id,
            &summary_digest,
        );
        txset.wrap_chain.push(tag);
        Ok(txset)
    }

    /// Builds a custom `MultisigV1:` KEX payload with deterministic `material_salt` (used by Byzantine injectors).
    pub fn build_custom_kex_blob(
        &self,
        round: u8,
        threshold: Option<u16>,
        total: Option<u16>,
        material_salt: u8,
    ) -> Result<String, WalletError> {
        let guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet has no vault_id".into()))?;
        let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-kex-custom.v1");
        hasher.update(&vault_id);
        hasher.update(&[round, material_salt]);
        hasher.update(&guard.wallet_id.to_be_bytes());
        let material: [u8; 32] = hasher.finalize().into();

        MockKexBlob {
            vault_id,
            round,
            wallet_id: guard.wallet_id,
            threshold,
            total,
            material,
        }
        .encode()
    }
}

impl WalletBackend for MockMoneroWallet {
    fn signing_topology(&self) -> SigningTopology {
        self.topology
    }

    async fn create_or_open_vault_wallet(&self, vault_id: &[u8; 32]) -> Result<(), WalletError> {
        let mut guard = self.lock()?;
        if let Some(existing) = guard.vault_id {
            if &existing != vault_id {
                return Err(WalletError::InvalidState(
                    "wallet already bound to a different vault_id".into(),
                ));
            }
            return Ok(());
        }
        guard.vault_id = Some(*vault_id);
        guard.kex_stage = KexStage::Opened;
        Ok(())
    }

    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        let guard = self.lock()?;
        let status = match &guard.kex_stage {
            KexStage::Closed | KexStage::Opened | KexStage::Prepared { .. } => MultisigStatus {
                is_multisig: false,
                kex_is_done: false,
                ready: false,
                threshold: 0,
                total: 0,
            },
            KexStage::Exchanging {
                threshold, total, ..
            } => MultisigStatus {
                is_multisig: true,
                kex_is_done: false,
                ready: false,
                threshold: *threshold,
                total: *total,
            },
            KexStage::Ready {
                threshold, total, ..
            } => MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold: *threshold,
                total: *total,
            },
        };
        Ok(status)
    }

    async fn primary_address(&self) -> Result<String, WalletError> {
        let guard = self.lock()?;
        match &guard.kex_stage {
            KexStage::Ready {
                primary_address, ..
            } => Ok(primary_address.clone()),
            _ => Err(WalletError::InvalidState(
                "primary_address unavailable before DKG completes".into(),
            )),
        }
    }

    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        let addr = self.primary_address().await?;
        Ok(self.ledger.balance_for(&addr))
    }

    async fn refresh(&self) -> Result<u64, WalletError> {
        let (height, _) = self.refresh_with_new_outputs()?;
        Ok(height)
    }

    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        let mut guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
        if !matches!(guard.kex_stage, KexStage::Opened) {
            return Err(WalletError::InvalidState(
                "prepare_multisig requires unopened multisig stage".into(),
            ));
        }

        let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-kex-r1.v1");
        hasher.update(&vault_id);
        hasher.update(&guard.wallet_id.to_be_bytes());
        let r1_material: [u8; 32] = hasher.finalize().into();

        let blob = MockKexBlob {
            vault_id,
            round: 1,
            wallet_id: guard.wallet_id,
            threshold: None,
            total: None,
            material: r1_material,
        };
        let encoded = blob.encode()?;
        guard.kex_stage = KexStage::Prepared { r1_material };
        Ok(encoded)
    }

    async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let mut guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
        let r1_material = match guard.kex_stage {
            KexStage::Prepared { r1_material } => r1_material,
            _ => {
                return Err(WalletError::InvalidState(
                    "make_multisig called outside Prepared round 1".into(),
                ));
            }
        };

        let total_usize = peer_infos.len().saturating_add(1);
        let total = u16::try_from(total_usize)
            .map_err(|_| WalletError::InvalidState("participant count overflow".into()))?;
        if threshold == 0 || threshold > total || total > 16 {
            return Err(WalletError::InvalidState(format!(
                "invalid multisig threshold {threshold}-of-{total}"
            )));
        }

        let mut participants = BTreeMap::new();
        participants.insert(guard.wallet_id, r1_material);
        for raw in peer_infos {
            let blob = MockKexBlob::decode(raw)?;
            if blob.round != 1 {
                return Err(WalletError::InvalidState(format!(
                    "make_multisig expected round 1 KEX blob, got round {}",
                    blob.round
                )));
            }
            if blob.vault_id != vault_id {
                return Err(WalletError::InvalidState(
                    "peer KEX blob vault_id mismatch".into(),
                ));
            }
            if blob.wallet_id == guard.wallet_id || participants.contains_key(&blob.wallet_id) {
                return Err(WalletError::InvalidState(
                    "duplicate or self KEX blob in make_multisig".into(),
                ));
            }
            participants.insert(blob.wallet_id, blob.material);
        }

        let transcript = combine_kex_transcript(&vault_id, 2, &[0u8; 32], &participants);
        if total == 1 {
            let addr = derive_multisig_address(guard.network, &vault_id, threshold, total, &transcript);
            guard.kex_stage = KexStage::Ready {
                threshold,
                total,
                primary_address: addr.clone(),
            };
            return Ok(KexStepOutput {
                address: Some(addr),
                next_multisig_info: None,
                status: MultisigStatus {
                    is_multisig: true,
                    kex_is_done: true,
                    ready: true,
                    threshold,
                    total,
                },
            });
        }

        let next_material = derive_round_material(&vault_id, 2, guard.wallet_id, &transcript);
        let next_blob = MockKexBlob {
            vault_id,
            round: 2,
            wallet_id: guard.wallet_id,
            threshold: Some(threshold),
            total: Some(total),
            material: next_material,
        }
        .encode()?;

        guard.kex_stage = KexStage::Exchanging {
            current_round: 2,
            threshold,
            total,
            transcript,
        };

        Ok(KexStepOutput {
            address: None,
            next_multisig_info: Some(next_blob),
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: false,
                ready: false,
                threshold,
                total,
            },
        })
    }

    async fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let mut guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
        let (current_round, threshold, total, prev_transcript) = match guard.kex_stage {
            KexStage::Exchanging {
                current_round,
                threshold,
                total,
                transcript,
            } => (current_round, threshold, total, transcript),
            _ => {
                return Err(WalletError::InvalidState(
                    "exchange_multisig_keys called outside Exchanging phase".into(),
                ));
            }
        };

        let expected_peers = usize::from(total.saturating_sub(1));
        if peer_infos.len() != expected_peers {
            return Err(WalletError::InvalidState(format!(
                "exchange_multisig_keys expected {expected_peers} peer blobs, got {}",
                peer_infos.len()
            )));
        }

        let own_material =
            derive_round_material(&vault_id, current_round, guard.wallet_id, &prev_transcript);
        let mut participants = BTreeMap::new();
        participants.insert(guard.wallet_id, own_material);

        for raw in peer_infos {
            let blob = MockKexBlob::decode(raw)?;
            if blob.round != current_round {
                return Err(WalletError::InvalidState(format!(
                    "exchange_multisig_keys expected round {current_round} KEX blob, got round {}",
                    blob.round
                )));
            }
            if blob.vault_id != vault_id {
                return Err(WalletError::InvalidState(
                    "peer KEX blob vault_id mismatch".into(),
                ));
            }
            if blob.threshold != Some(threshold) || blob.total != Some(total) {
                return Err(WalletError::InvalidState(
                    "peer KEX blob threshold/total mismatch".into(),
                ));
            }
            if blob.wallet_id == guard.wallet_id || participants.contains_key(&blob.wallet_id) {
                return Err(WalletError::InvalidState(
                    "duplicate or self KEX blob in exchange_multisig_keys".into(),
                ));
            }
            participants.insert(blob.wallet_id, blob.material);
        }

        let next_round = current_round.saturating_add(1);
        let next_transcript =
            combine_kex_transcript(&vault_id, next_round, &prev_transcript, &participants);
        // Total KEX rounds for multiple participants, including M = N:
        // round 1 (prepare) + round 2 (make) + (N - M + 1) rounds of exchange_multisig_keys = (N - M) + 3.
        let final_round = u8::try_from(total.saturating_sub(threshold))
            .unwrap_or(u8::MAX - 3)
            .saturating_add(3);

        if next_round >= final_round {
            let addr = derive_multisig_address(
                guard.network,
                &vault_id,
                threshold,
                total,
                &next_transcript,
            );
            guard.kex_stage = KexStage::Ready {
                threshold,
                total,
                primary_address: addr.clone(),
            };
            return Ok(KexStepOutput {
                address: Some(addr),
                next_multisig_info: None,
                status: MultisigStatus {
                    is_multisig: true,
                    kex_is_done: true,
                    ready: true,
                    threshold,
                    total,
                },
            });
        }

        let next_material =
            derive_round_material(&vault_id, next_round, guard.wallet_id, &next_transcript);
        let next_blob = MockKexBlob {
            vault_id,
            round: next_round,
            wallet_id: guard.wallet_id,
            threshold: Some(threshold),
            total: Some(total),
            material: next_material,
        }
        .encode()?;

        guard.kex_stage = KexStage::Exchanging {
            current_round: next_round,
            threshold,
            total,
            transcript: next_transcript,
        };

        Ok(KexStepOutput {
            address: None,
            next_multisig_info: Some(next_blob),
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: false,
                ready: false,
                threshold,
                total,
            },
        })
    }

    async fn hybrid_output_view(&self) -> Result<([u8; 32], u64), WalletError> {
        let ids = self.known_utxo_ids();
        let bytes = canonical_cbor(&ids).map_err(|e| WalletError::Backend(e.to_string()))?;
        Ok((*blake3::hash(&bytes).as_bytes(), ids.len() as u64))
    }

    async fn export_outputs(&self) -> Result<Vec<u8>, WalletError> {
        canonical_cbor(&self.known_utxo_ids()).map_err(|e| WalletError::Backend(e.to_string()))
    }

    async fn import_outputs(&self, data: &[u8]) -> Result<[u8; 32], WalletError> {
        let ids = ciborium::from_reader(data).map_err(|e| WalletError::Backend(e.to_string()))?;
        self.lock()?.known_utxos = ids;
        self.hybrid_output_fingerprint().await
    }

    async fn export_sync_info(&self) -> Result<String, WalletError> {
        let mut guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
        let primary_address = match &guard.kex_stage {
            KexStage::Ready {
                primary_address, ..
            } => primary_address.clone(),
            _ => {
                return Err(WalletError::InvalidState(
                    "export_sync_info requires completed DKG".into(),
                ));
            }
        };

        if !self.offline {
            let height = self.ledger.blockchain_height();
            guard.known_utxos = self
                .ledger
                .unspent_utxos_for(&primary_address)
                .into_iter()
                .filter(|u| u.unlock_height <= height)
                .map(|u| u.id)
                .collect();
            guard.known_height = height;
        }

        let info = MockSyncInfo {
            vault_id,
            wallet_id: guard.wallet_id,
            member_index: guard.member_index,
            wallet_height: guard.known_height,
            utxo_ids: guard.known_utxos.clone(),
        };
        info.encode_hex()
    }

    async fn import_sync_info(&self, peer_infos: &[String]) -> Result<u64, WalletError> {
        let mut guard = self.lock()?;
        let vault_id = guard
            .vault_id
            .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
        if !matches!(guard.kex_stage, KexStage::Ready { .. }) {
            return Err(WalletError::InvalidState(
                "import_sync_info requires completed DKG".into(),
            ));
        }

        let mut total_imported = guard.known_utxos.len() as u64;
        for raw in peer_infos {
            let info = MockSyncInfo::decode_hex(raw)?;
            if info.vault_id != vault_id {
                return Err(WalletError::InvalidState(
                    "SyncInfo vault_id mismatch".into(),
                ));
            }
            if info.wallet_id == guard.wallet_id {
                return Err(WalletError::InvalidState(
                    "cannot import own SyncInfo".into(),
                ));
            }
            total_imported =
                total_imported.min(u64::try_from(info.utxo_ids.len()).unwrap_or(u64::MAX));
            guard
                .imported_peer_utxos
                .entry(info.wallet_id)
                .or_default()
                .extend(info.utxo_ids);
        }

        Ok(total_imported)
    }

    async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        subtract_fee_from: &[u32],
    ) -> Result<String, WalletError> {
        if destinations.is_empty() {
            return Err(WalletError::InvalidState(
                "construct_multisig_tx requires at least one destination".into(),
            ));
        }

        let ledger_height = self.ledger.blockchain_height();
        let (
            vault_id,
            primary_address,
            threshold,
            fee,
            wallet_id,
            member_index,
            honest,
            epoch,
            imported_peer_utxos,
        ) = {
            let guard = self.lock()?;
            let vault_id = guard
                .vault_id
                .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
            let (threshold, primary_address) = match &guard.kex_stage {
                KexStage::Ready {
                    threshold,
                    primary_address,
                    ..
                } => (*threshold, primary_address.clone()),
                _ => {
                    return Err(WalletError::InvalidState(
                        "construct_multisig_tx requires completed DKG".into(),
                    ));
                }
            };
            (
                vault_id,
                primary_address,
                threshold,
                guard.fee_piconero,
                guard.wallet_id,
                guard.member_index,
                guard.honest,
                guard.current_epoch,
                guard.imported_peer_utxos.clone(),
            )
        };

        let mut dest_sum = 0u64;
        for (_, amt) in destinations {
            dest_sum = dest_sum
                .checked_add(*amt)
                .ok_or_else(|| WalletError::InvalidState("destination sum overflow".into()))?;
        }

        let mut recipients = destinations.to_vec();
        let needed = if subtract_fee_from.is_empty() {
            dest_sum
                .checked_add(fee)
                .ok_or_else(|| WalletError::InvalidState("total spend overflow".into()))?
        } else {
            let idx = usize::try_from(subtract_fee_from[0])
                .map_err(|_| WalletError::InvalidState("invalid subtract_fee_from index".into()))?;
            let target = recipients.get_mut(idx).ok_or_else(|| {
                WalletError::InvalidState("subtract_fee_from index out of bounds".into())
            })?;
            target.1 = target.1.checked_sub(fee).ok_or_else(|| {
                WalletError::InvalidState("destination smaller than fee for subtract_fee_from".into())
            })?;
            dest_sum
        };

        let available_utxos: Vec<MockUtxo> = self
            .ledger
            .unspent_utxos_for(&primary_address)
            .into_iter()
            .filter(|u| u.unlock_height <= ledger_height)
            .collect();
        let total_available: u64 = available_utxos
            .iter()
            .fold(0u64, |acc, u| acc.saturating_add(u.amount));
        if total_available < needed {
            return Err(WalletError::InsufficientUnlockedBalance {
                needed,
                available: total_available,
            });
        }

        let mut selected_ids = Vec::new();
        let mut amount_in = 0u64;
        for u in &available_utxos {
            selected_ids.push(u.id);
            amount_in = amount_in.saturating_add(u.amount);
            if amount_in >= needed {
                break;
            }
        }

        let change_amount = amount_in - needed;
        let change_address = if change_amount > 0 {
            primary_address
        } else {
            String::new()
        };

        let mut eligible_wallet_ids = BTreeSet::new();
        eligible_wallet_ids.insert(wallet_id);
        for (peer_wallet_id, peer_utxos) in &imported_peer_utxos {
            if selected_ids.iter().all(|id| peer_utxos.contains(id)) {
                eligible_wallet_ids.insert(*peer_wallet_id);
            }
        }
        if eligible_wallet_ids.len() < usize::from(threshold) {
            return Err(WalletError::InvalidState(format!(
                "insufficient synced co-signers for selected UTXOs: have {}, need {threshold}",
                eligible_wallet_ids.len()
            )));
        }

        self.ledger.record_sign_call(member_index, epoch, honest)?;
        let txset = self.build_custom_txset(
            epoch,
            recipients,
            change_address,
            change_amount,
            fee,
            0,
            eligible_wallet_ids,
            selected_ids,
            amount_in,
        )?;
        {
            let mut guard = self.lock()?;
            guard.signed_txset_ids.insert(txset.txset_id);
            let _ = vault_id;
        }
        txset.encode_hex()
    }

    async fn sweep(&self, address: &str) -> Result<String, WalletError> {
        if address.trim().is_empty() {
            return Err(WalletError::InvalidState(
                "sweep destination address must not be empty".into(),
            ));
        }

        let ledger_height = self.ledger.blockchain_height();
        let (
            _vault_id,
            primary_address,
            threshold,
            fee,
            wallet_id,
            member_index,
            honest,
            epoch,
            imported_peer_utxos,
        ) = {
            let guard = self.lock()?;
            let vault_id = guard
                .vault_id
                .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
            let (threshold, primary_address) = match &guard.kex_stage {
                KexStage::Ready {
                    threshold,
                    primary_address,
                    ..
                } => (*threshold, primary_address.clone()),
                _ => {
                    return Err(WalletError::InvalidState(
                        "sweep requires completed DKG".into(),
                    ));
                }
            };
            (
                vault_id,
                primary_address,
                threshold,
                guard.fee_piconero,
                guard.wallet_id,
                guard.member_index,
                guard.honest,
                guard.current_epoch,
                guard.imported_peer_utxos.clone(),
            )
        };

        let available_utxos: Vec<MockUtxo> = self
            .ledger
            .unspent_utxos_for(&primary_address)
            .into_iter()
            .filter(|u| u.unlock_height <= ledger_height)
            .collect();
        let mut selected_ids = Vec::with_capacity(available_utxos.len());
        let mut amount_in = 0u64;
        for u in &available_utxos {
            selected_ids.push(u.id);
            amount_in = amount_in
                .checked_add(u.amount)
                .ok_or_else(|| WalletError::InvalidState("sweep amount overflow".into()))?;
        }
        if selected_ids.is_empty() || amount_in <= fee {
            return Err(WalletError::InsufficientUnlockedBalance {
                needed: fee.saturating_add(1),
                available: amount_in,
            });
        }
        let swept_amount = amount_in - fee;

        let mut eligible_wallet_ids = BTreeSet::new();
        eligible_wallet_ids.insert(wallet_id);
        for (peer_wallet_id, peer_utxos) in &imported_peer_utxos {
            if selected_ids.iter().all(|id| peer_utxos.contains(id)) {
                eligible_wallet_ids.insert(*peer_wallet_id);
            }
        }
        if eligible_wallet_ids.len() < usize::from(threshold) {
            return Err(WalletError::InvalidState(format!(
                "insufficient synced co-signers for selected UTXOs: have {}, need {threshold}",
                eligible_wallet_ids.len()
            )));
        }

        self.ledger.record_sign_call(member_index, epoch, honest)?;
        let txset = self.build_custom_txset(
            epoch,
            vec![(address.to_string(), swept_amount)],
            String::new(),
            0,
            fee,
            0,
            eligible_wallet_ids,
            selected_ids,
            amount_in,
        )?;
        {
            let mut guard = self.lock()?;
            guard.signed_txset_ids.insert(txset.txset_id);
        }
        txset.encode_hex()
    }

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        let txset = MockTxSet::decode_hex(multisig_txset_hex)?;
        txset.verify_wrap_chain()?;
        Ok(txset.summary())
    }

    async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError> {
        let txset = MockTxSet::decode_hex(multisig_txset_hex)?;
        txset.verify_wrap_chain()?;

        let (vault_id, threshold, wallet_id, member_index, honest, already_signed_txset) = {
            let guard = self.lock()?;
            let vault_id = guard
                .vault_id
                .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
            let threshold = match guard.kex_stage {
                KexStage::Ready { threshold, .. } => threshold,
                _ => {
                    return Err(WalletError::InvalidState(
                        "sign_multisig_tx requires completed DKG".into(),
                    ));
                }
            };
            (
                vault_id,
                threshold,
                guard.wallet_id,
                guard.member_index,
                guard.honest,
                guard.signed_txset_ids.contains(&txset.txset_id),
            )
        };

        if txset.vault_id != vault_id {
            return Err(WalletError::InvalidState(
                "multisig_txset vault_id mismatch".into(),
            ));
        }
        if txset.step >= threshold {
            return Err(WalletError::InvalidState(
                "multisig_txset already meets signing threshold".into(),
            ));
        }
        if !txset.eligible_wallet_ids.contains(&wallet_id) {
            return Err(WalletError::InvalidState(format!(
                "signer wallet {wallet_id} not in proposer's imported eligible_signers"
            )));
        }
        if txset.signers.contains(&wallet_id) || already_signed_txset {
            return Err(WalletError::InvalidState(
                "wallet already signed this multisig_txset".into(),
            ));
        }

        self.ledger
            .record_sign_call(member_index, txset.epoch, honest)?;

        let updated = txset.wrap_with_signer(wallet_id, member_index)?;
        let tx_hash = updated.tx_hash()?;
        let encoded = updated.encode_hex()?;
        {
            let mut guard = self.lock()?;
            guard.signed_txset_ids.insert(updated.txset_id);
        }
        Ok((encoded, vec![tx_hash]))
    }

    async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError> {
        let txset = MockTxSet::decode_hex(signed_tx_data_hex)?;
        txset.verify_wrap_chain()?;

        let (vault_id, threshold) = {
            let guard = self.lock()?;
            let vault_id = guard
                .vault_id
                .ok_or_else(|| WalletError::InvalidState("wallet not opened".into()))?;
            let threshold = match guard.kex_stage {
                KexStage::Ready { threshold, .. } => threshold,
                _ => {
                    return Err(WalletError::InvalidState(
                        "submit_multisig_tx requires completed DKG".into(),
                    ));
                }
            };
            (vault_id, threshold)
        };

        if txset.vault_id != vault_id {
            return Err(WalletError::InvalidState(
                "multisig_txset vault_id mismatch".into(),
            ));
        }
        if txset.signers.len() < usize::from(threshold) {
            return Err(WalletError::InvalidState(format!(
                "multisig_txset has {} signers, requires {threshold}",
                txset.signers.len()
            )));
        }

        self.ledger.apply_submitted_tx(&txset)
    }
}

fn derive_key_image(utxo_id: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-key-image.v1");
    hasher.update(&utxo_id.to_be_bytes());
    hasher.finalize().into()
}

fn combine_kex_transcript(
    vault_id: &[u8; 32],
    next_round: u8,
    prev_transcript: &[u8; 32],
    participants: &BTreeMap<u64, [u8; 32]>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-kex-transcript.v1");
    hasher.update(vault_id);
    hasher.update(&[next_round]);
    hasher.update(prev_transcript);
    for (&wallet_id, material) in participants {
        hasher.update(&wallet_id.to_be_bytes());
        hasher.update(material);
    }
    hasher.finalize().into()
}

fn derive_round_material(
    vault_id: &[u8; 32],
    round: u8,
    wallet_id: u64,
    transcript: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-kex-round.v1");
    hasher.update(vault_id);
    hasher.update(&[round]);
    hasher.update(&wallet_id.to_be_bytes());
    hasher.update(transcript);
    hasher.finalize().into()
}

fn derive_multisig_address(
    network: Network,
    vault_id: &[u8; 32],
    threshold: u16,
    total: u16,
    transcript: &[u8; 32],
) -> String {
    const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let prefix = match network {
        Network::Mainnet => '4',
        Network::Stagenet => '5',
        Network::Testnet => '9',
    };
    let mut seed = *blake3::Hasher::new_derive_key("conclave.mock-address.v1")
        .update(&[network.as_u8()])
        .update(vault_id)
        .update(&threshold.to_be_bytes())
        .update(&total.to_be_bytes())
        .update(transcript)
        .finalize()
        .as_bytes();

    let mut out = String::with_capacity(95);
    out.push(prefix);
    for i in 0..94usize {
        if i % 32 == 0 && i > 0 {
            seed = *blake3::hash(&seed).as_bytes();
        }
        let byte = seed[i % 32];
        let ch = BASE58_ALPHABET[usize::from(byte) % BASE58_ALPHABET.len()] as char;
        out.push(ch);
    }
    out
}

fn compute_wrap_tag(
    prev_tag: &[u8; 32],
    step: u16,
    signer_wallet_id: u64,
    txset_id: &[u8; 32],
    summary_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.mock-tx-wrap.v1");
    hasher.update(prev_tag);
    hasher.update(&step.to_be_bytes());
    hasher.update(&signer_wallet_id.to_be_bytes());
    hasher.update(txset_id);
    hasher.update(summary_digest);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[usize::from(b >> 4)] as char);
        s.push(LUT[usize::from(b & 0x0F)] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, WalletError> {
    if s.len() % 2 != 0 {
        return Err(WalletError::InvalidResponse(
            "odd-length hex string".into(),
        ));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, WalletError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(WalletError::InvalidResponse("invalid hex character".into())),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    async fn setup_dkg_wallets(m: u16, n: u16, vault_id: [u8; 32]) -> (MockLedger, Vec<MockMoneroWallet>) {
        let ledger = MockLedger::new(100);
        let mut wallets = Vec::new();
        for i in 0..n {
            let w = MockMoneroWallet::new(ledger.clone(), Network::Stagenet).unwrap();
            w.create_or_open_vault_wallet(&vault_id).await.unwrap();
            w.set_member_index(MemberIndex(i));
            w.set_epoch(1);
            wallets.push(w);
        }

        let mut r1 = Vec::new();
        for w in &wallets {
            r1.push(w.prepare_multisig().await.unwrap());
        }

        let mut round_blobs = Vec::new();
        for (i, w) in wallets.iter().enumerate() {
            let peers: Vec<String> = r1
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, s)| s.clone())
                .collect();
            let out = w.make_multisig(m, &peers).await.unwrap();
            if n == 1 {
                assert!(out.status.ready);
                assert!(out.next_multisig_info.is_none());
            } else {
                assert!(!out.status.ready);
                round_blobs.push(out.next_multisig_info.unwrap());
            }
        }

        if n > 1 {
            let expected_exchange_rounds = usize::from(n - m + 1);
            for ex_round in 0..expected_exchange_rounds {
                let mut next_blobs = Vec::new();
                for (i, w) in wallets.iter().enumerate() {
                    let peers: Vec<String> = round_blobs
                        .iter()
                        .enumerate()
                        .filter(|&(j, _)| j != i)
                        .map(|(_, s)| s.clone())
                        .collect();
                    let out = w.exchange_multisig_keys(&peers).await.unwrap();
                    if ex_round + 1 == expected_exchange_rounds {
                        assert!(out.status.ready, "must become ready on exact round N-M+1");
                        assert!(out.next_multisig_info.is_none());
                    } else {
                        assert!(!out.status.ready, "must not finish DKG prematurely");
                        next_blobs.push(out.next_multisig_info.unwrap());
                    }
                }
                round_blobs = next_blobs;
            }
        }

        let expected_addr = wallets[0].primary_address().await.unwrap();
        for w in &wallets {
            assert_eq!(w.primary_address().await.unwrap(), expected_addr);
        }

        (ledger, wallets)
    }

    #[tokio::test]
    async fn dkg_enforces_exact_rounds_and_rejects_mismatched_kex_blobs() {
        let _ = setup_dkg_wallets(1, 1, [0x04; 32]).await;
        let _ = setup_dkg_wallets(1, 2, [0x05; 32]).await;
        let (_ledger_22, _w22) = setup_dkg_wallets(2, 2, [0x01; 32]).await;
        let (_ledger_23, _w23) = setup_dkg_wallets(2, 3, [0x02; 32]).await;
        let (_ledger_35, w35) = setup_dkg_wallets(3, 5, [0x03; 32]).await;

        // Extra exchange_multisig_keys after ready fails.
        assert!(matches!(
            w35[0].exchange_multisig_keys(&[]).await,
            Err(WalletError::InvalidState(_))
        ));

        // Out-of-round KEX blob passed to make_multisig or exchange_multisig_keys fails.
        let ledger = MockLedger::new(100);
        let a = MockMoneroWallet::new(ledger.clone(), Network::Stagenet).unwrap();
        let b = MockMoneroWallet::new(ledger.clone(), Network::Stagenet).unwrap();
        let c = MockMoneroWallet::new(ledger.clone(), Network::Stagenet).unwrap();
        let other = MockMoneroWallet::new(ledger, Network::Stagenet).unwrap();
        a.create_or_open_vault_wallet(&[0x10; 32]).await.unwrap();
        b.create_or_open_vault_wallet(&[0x10; 32]).await.unwrap();
        c.create_or_open_vault_wallet(&[0x10; 32]).await.unwrap();
        other.create_or_open_vault_wallet(&[0x99; 32]).await.unwrap();

        let ra = a.prepare_multisig().await.unwrap();
        let rb = b.prepare_multisig().await.unwrap();
        let rc = c.prepare_multisig().await.unwrap();
        let rother = other.prepare_multisig().await.unwrap();

        // Wrong vault_id rejected
        assert!(a.make_multisig(2, &[rb.clone(), rother]).await.is_err());
        // Duplicate peer blob rejected
        assert!(a.make_multisig(2, &[rb.clone(), rb.clone()]).await.is_err());

        let out_a = a.make_multisig(2, &[rb.clone(), rc.clone()]).await.unwrap();
        let out_b = b.make_multisig(2, &[ra.clone(), rc.clone()]).await.unwrap();
        let out_c = c.make_multisig(2, &[ra.clone(), rb.clone()]).await.unwrap();
        // Out-of-round (round 1 blob passed to round 2 exchange) rejected
        assert!(a.exchange_multisig_keys(&[rb.clone(), rc.clone()]).await.is_err());
        // Wrong count rejected
        assert!(a.exchange_multisig_keys(&[out_b.next_multisig_info.clone().unwrap()]).await.is_err());
        let _ = (out_a, out_b, out_c);
    }

    #[tokio::test]
    async fn enforces_eligible_signers_sequential_wrapping_and_describe_decoding() {
        let (ledger, wallets) = setup_dkg_wallets(2, 3, [0x22; 32]).await;
        let addr = wallets[0].primary_address().await.unwrap();
        ledger.fund_vault(&addr, 5_000_000_000_000);

        let s0 = wallets[0].export_sync_info().await.unwrap();
        let s1 = wallets[1].export_sync_info().await.unwrap();
        let _s2 = wallets[2].export_sync_info().await.unwrap();

        // Only wallet 1 synced with wallet 0 (wallet 2 NOT imported into wallet 0!)
        wallets[0].import_sync_info(&[s1]).await.unwrap();
        wallets[1].import_sync_info(&[s0]).await.unwrap();

        let txset1 = wallets[0]
            .construct_multisig_tx(&[("5Dest".into(), 1_000_000_000_000)], &[])
            .await
            .unwrap();
        let summary = wallets[2].describe_multisig_tx(&txset1).await.unwrap();
        assert_eq!(summary.recipients, vec![("5Dest".into(), 1_000_000_000_000)]);
        assert_eq!(summary.change_address, addr);

        // Wallet 2 was NOT in proposer's imported eligible_signers -> sign_multisig_tx MUST fail!
        assert!(wallets[2].sign_multisig_tx(&txset1).await.is_err());
        // Wallet 1 WAS in eligible_signers -> succeeds!
        let (txset2, _) = wallets[1].sign_multisig_tx(&txset1).await.unwrap();

        // Trying to re-sign step 1 or submit step 1 fails.
        assert!(wallets[1].sign_multisig_tx(&txset1).await.is_err());
        assert!(wallets[0].submit_multisig_tx(&txset1).await.is_err());

        // Corrupted txset fails describe_multisig_tx.
        assert!(wallets[1].describe_multisig_tx("deadbeef").await.is_err());

        let hashes = wallets[1].submit_multisig_tx(&txset2).await.unwrap();
        assert_eq!(hashes.len(), 1);
        assert_eq!(ledger.submitted_tx_hashes(), hashes);
    }

    #[tokio::test]
    #[should_panic(expected = "INV-SIGN-ONCE VIOLATION")]
    async fn panics_when_honest_node_signs_twice_in_same_epoch() {
        let (ledger, wallets) = setup_dkg_wallets(2, 3, [0x33; 32]).await;
        let addr = wallets[0].primary_address().await.unwrap();
        ledger.fund_vault(&addr, 5_000_000_000_000);
        ledger.fund_vault(&addr, 5_000_000_000_000);

        let s0 = wallets[0].export_sync_info().await.unwrap();
        let s1 = wallets[1].export_sync_info().await.unwrap();
        let s2 = wallets[2].export_sync_info().await.unwrap();

        wallets[0].import_sync_info(&[s1.clone(), s2.clone()]).await.unwrap();
        wallets[2].import_sync_info(&[s0, s1]).await.unwrap();

        let tx_a = wallets[0]
            .construct_multisig_tx(&[("5DestA".into(), 1_000_000_000_000)], &[])
            .await
            .unwrap();
        let tx_b = wallets[2]
            .construct_multisig_tx(&[("5DestB".into(), 1_000_000_000_000)], &[])
            .await
            .unwrap();

        let _ = wallets[1].sign_multisig_tx(&tx_a).await.unwrap();
        let _ = wallets[1].sign_multisig_tx(&tx_b).await;
    }
}
