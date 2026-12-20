use std::collections::BTreeSet;
use std::fmt;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use conclave_core::types::{
    AuditEventKind, CanonicalSpendIntent, ConclaveFrame, LocalApprovalIntent, MsgId, ProposalId,
    VaultId, VaultState, canonical_cbor,
};
use redb::{Database, ReadableTable, Table, TableHandle};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroize;

use crate::at_rest::{MasterKey, VaultCipher, ensure_private_dir};
use crate::error::StoreError;
use crate::schema::{
    APPLIED_FRAMES, APPROVAL_INTENTS, AUDIT_LOG, AuditEntry, DRAFT_PROPOSALS, FSM_SNAPSHOT,
    FUTURE_FRAMES, OUTBOX, OutboxEntry, PENDING_EFFECT_RECORD_VERSION, PENDING_EFFECTS,
    PendingEffect, PendingEffectRecord, RELAY_WATERMARK_RECORD_VERSION, RELAY_WATERMARKS,
    RelayWatermarkRecord, SEEN_OUTER_EVENTS, SIGN_ONCE_GUARD, SignOnceRecord, VAULT_SECRETS,
    VaultSecrets, compute_audit_entry_hash,
};

#[path = "delivery.rs"]
mod delivery;
pub use delivery::{DeliveryOp, ImportReport};

const DB_FILENAME: &str = "state.redb";
const VAULT_SECRETS_KEY: &str = "identity";
const FSM_SNAPSHOT_KEY: u8 = 0;
const WATERMARK_KEY_DOMAIN: &str = "conclave.watermark-key.v1";

/// Outbound sealed-frame item queued inside a [`TransitionBatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxBatchItem {
    pub epoch: u64,
    pub recipient_nostr_pks: Vec<[u8; 32]>,
    pub sealed_frame: Vec<u8>,
    pub created_at_ms: u64,
}

/// Optional Phase 3 `INV-SIGN-ONCE` completion committed inside a [`TransitionBatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignOnceCompletion {
    pub epoch: u64,
    pub proposal_id: ProposalId,
    pub signed_txset_hex: String,
    pub tx_hashes: Vec<String>,
    pub completed_at_ms: u64,
}

/// Monotonic `(relay, mailbox)` EOSE watermark cursor update committed inside a [`TransitionBatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatermarkCursor {
    pub relay: String,
    pub mailbox: [u8; 32],
    pub watermark_unix_secs: u64,
    pub updated_at_ms: u64,
}

/// Atomic coordinator transition committed in a single `redb` write transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransitionBatch {
    pub snapshot: Option<VaultState>,
    pub seen_outer_events: Vec<([u8; 32], u64)>,
    pub applied_frames: Vec<(MsgId, u64)>,
    pub audit_events: Vec<(u64, AuditEventKind)>,
    pub approvals: Vec<LocalApprovalIntent>,
    pub drafts: Vec<CanonicalSpendIntent>,
    pub outbox: Vec<OutboxBatchItem>,
    pub delivery: Vec<DeliveryOp>,
    pub pending_effects: Vec<PendingEffect>,
    pub remove_outbox: Vec<u64>,
    pub remove_drafts: Vec<u64>,
    pub remove_pending_effects: Vec<[u8; 32]>,
    pub sign_once_completion: Option<SignOnceCompletion>,
    pub watermarks: Vec<WatermarkCursor>,
}

/// Encrypted ACID per-vault store backed by `redb` (`state.redb`).
#[derive(Debug)]
pub struct VaultStore {
    vault_id: VaultId,
    db_path: PathBuf,
    db: Database,
    cipher: VaultCipher,
    next_outbox_seq: AtomicU64,
    next_draft_id: AtomicU64,
    active_pending_epochs: Mutex<BTreeSet<u64>>,
}

impl VaultStore {
    /// Opens or creates `<vault_dir>/state.redb`, enforces `0700`/`0600` permissions, and initializes all schema tables.
    pub fn open(
        vault_dir: &Path,
        vault_id: VaultId,
        master_key: &MasterKey,
    ) -> Result<Self, StoreError> {
        ensure_private_dir(vault_dir)?;
        let db_path = vault_dir.join(DB_FILENAME);
        let pre_existing = check_existing_db_file(&db_path)?;
        let db = Database::create(&db_path).map_err(db_err)?;
        enforce_private_db_permissions(&db_path, pre_existing)?;

        let cipher = VaultCipher::for_vault(master_key, &vault_id);
        let (next_outbox_seq, next_draft_id) = init_all_tables(&db)?;

        Ok(Self {
            vault_id,
            db_path,
            db,
            cipher,
            next_outbox_seq: AtomicU64::new(next_outbox_seq),
            next_draft_id: AtomicU64::new(next_draft_id),
            active_pending_epochs: Mutex::new(BTreeSet::new()),
        })
    }

    /// Opens an ephemeral in-memory encrypted `redb` store for fast deterministic chaos simulations.
    pub fn open_in_memory(vault_id: VaultId, master_key: &MasterKey) -> Result<Self, StoreError> {
        let backend = redb::backends::InMemoryBackend::new();
        let db = Database::builder()
            .create_with_backend(backend)
            .map_err(db_err)?;
        let cipher = VaultCipher::for_vault(master_key, &vault_id);
        let (next_outbox_seq, next_draft_id) = init_all_tables(&db)?;

        Ok(Self {
            vault_id,
            db_path: PathBuf::from(":memory:"),
            db,
            cipher,
            next_outbox_seq: AtomicU64::new(next_outbox_seq),
            next_draft_id: AtomicU64::new(next_draft_id),
            active_pending_epochs: Mutex::new(BTreeSet::new()),
        })
    }

    /// Returns the `VaultId` bound to this store's AEAD key.
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// Returns the filesystem path to `state.redb`.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Encrypts and persists `secrets` into `vault_secrets`.
    pub fn save_secrets(&self, secrets: &VaultSecrets) -> Result<(), StoreError> {
        let ct = self.seal_value(VAULT_SECRETS.name(), VAULT_SECRETS_KEY.as_bytes(), secrets)?;
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(VAULT_SECRETS).map_err(db_err)?;
            table
                .insert(VAULT_SECRETS_KEY, ct.as_slice())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Loads and decrypts `VaultSecrets` from `vault_secrets`, returning `None` if absent.
    pub fn load_secrets(&self) -> Result<Option<VaultSecrets>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(VAULT_SECRETS).map_err(db_err)?;
        match table.get(VAULT_SECRETS_KEY).map_err(db_err)? {
            Some(val) => {
                let secrets = self.open_value(
                    VAULT_SECRETS.name(),
                    VAULT_SECRETS_KEY.as_bytes(),
                    val.value(),
                )?;
                Ok(Some(secrets))
            }
            None => Ok(None),
        }
    }

    /// Encrypts and persists the latest `VaultState` snapshot into `fsm_snapshot`.
    pub fn save_fsm_snapshot(&self, state: &VaultState) -> Result<(), StoreError> {
        let ct = self.seal_value(FSM_SNAPSHOT.name(), &[FSM_SNAPSHOT_KEY], state)?;
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(FSM_SNAPSHOT).map_err(db_err)?;
            table
                .insert(&FSM_SNAPSHOT_KEY, ct.as_slice())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Loads and decrypts the latest `VaultState` snapshot from `fsm_snapshot`.
    pub fn load_fsm_snapshot(&self) -> Result<Option<VaultState>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(FSM_SNAPSHOT).map_err(db_err)?;
        match table.get(&FSM_SNAPSHOT_KEY).map_err(db_err)? {
            Some(val) => {
                let state =
                    self.open_value(FSM_SNAPSHOT.name(), &[FSM_SNAPSHOT_KEY], val.value())?;
                Ok(Some(state))
            }
            None => Ok(None),
        }
    }

    /// Encrypts and persists a `LocalApprovalIntent` keyed by `(epoch, proposal_id)`.
    pub fn save_approval_intent(&self, intent: &LocalApprovalIntent) -> Result<(), StoreError> {
        let aad_key = pair_aad_key(intent.epoch, &intent.proposal_id);
        let ct = self.seal_value(APPROVAL_INTENTS.name(), &aad_key, intent)?;
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(APPROVAL_INTENTS).map_err(db_err)?;
            table
                .insert((intent.epoch, &intent.proposal_id), ct.as_slice())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Loads and decrypts a `LocalApprovalIntent` for `(epoch, proposal_id)`.
    pub fn load_approval_intent(
        &self,
        epoch: u64,
        proposal_id: ProposalId,
    ) -> Result<Option<LocalApprovalIntent>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(APPROVAL_INTENTS).map_err(db_err)?;
        match table.get((epoch, &proposal_id)).map_err(db_err)? {
            Some(val) => {
                let aad_key = pair_aad_key(epoch, &proposal_id);
                let intent = self.open_value(APPROVAL_INTENTS.name(), &aad_key, val.value())?;
                Ok(Some(intent))
            }
            None => Ok(None),
        }
    }

    /// Records `msg_id` as applied at `applied_at_ms` in `applied_frames`.
    pub fn mark_applied_frame(&self, msg_id: MsgId, applied_at_ms: u64) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(APPLIED_FRAMES).map_err(db_err)?;
            table.insert(&msg_id, &applied_at_ms).map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Returns `true` if `msg_id` has been recorded in `applied_frames`.
    pub fn is_frame_applied(&self, msg_id: MsgId) -> Result<bool, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(APPLIED_FRAMES).map_err(db_err)?;
        Ok(table.get(&msg_id).map_err(db_err)?.is_some())
    }

    /// Records an outer Nostr event ID at `seen_at_secs` in `seen_outer_events`.
    pub fn mark_seen_outer_event(
        &self,
        outer_event_id: [u8; 32],
        seen_at_secs: u64,
    ) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(SEEN_OUTER_EVENTS).map_err(db_err)?;
            table
                .insert(&outer_event_id, &seen_at_secs)
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Returns `true` if `outer_event_id` has been recorded in `seen_outer_events`.
    pub fn is_outer_event_seen(&self, outer_event_id: [u8; 32]) -> Result<bool, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(SEEN_OUTER_EVENTS).map_err(db_err)?;
        Ok(table.get(&outer_event_id).map_err(db_err)?.is_some())
    }

    /// Atomically records both `outer_event_id` and `msg_id` as processed in a single write transaction.
    pub fn mark_seen_and_applied(
        &self,
        outer_event_id: [u8; 32],
        seen_at_secs: u64,
        msg_id: MsgId,
        applied_at_ms: u64,
    ) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut seen_tbl = write_txn.open_table(SEEN_OUTER_EVENTS).map_err(db_err)?;
            seen_tbl
                .insert(&outer_event_id, &seen_at_secs)
                .map_err(db_err)?;
            let mut applied_tbl = write_txn.open_table(APPLIED_FRAMES).map_err(db_err)?;
            applied_tbl
                .insert(&msg_id, &applied_at_ms)
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Encrypts and buffers an out-of-order `ConclaveFrame` under `(epoch_or_round, msg_id)`.
    pub fn put_future_frame(
        &self,
        epoch_or_round: u64,
        msg_id: MsgId,
        frame: &ConclaveFrame,
    ) -> Result<(), StoreError> {
        let aad_key = pair_aad_key(epoch_or_round, &msg_id);
        let ct = self.seal_value(FUTURE_FRAMES.name(), &aad_key, frame)?;
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(FUTURE_FRAMES).map_err(db_err)?;
            table
                .insert((epoch_or_round, &msg_id), ct.as_slice())
                .map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        Ok(())
    }

    /// Atomically decrypts and removes all buffered `ConclaveFrame`s for `epoch_or_round`.
    pub fn take_future_frames(
        &self,
        epoch_or_round: u64,
    ) -> Result<Vec<ConclaveFrame>, StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let frames = {
            let mut table = write_txn.open_table(FUTURE_FRAMES).map_err(db_err)?;
            let low = (epoch_or_round, &[0u8; 32]);
            let high = (epoch_or_round, &[0xFFu8; 32]);
            let mut frames = Vec::new();
            let mut keys_to_remove = Vec::new();
            {
                let range = table.range(low..=high).map_err(db_err)?;
                for item in range {
                    let (k_guard, v_guard) = item.map_err(db_err)?;
                    let (key_epoch, key_msg_id) = k_guard.value();
                    let aad_key = pair_aad_key(key_epoch, key_msg_id);
                    let frame: ConclaveFrame =
                        self.open_value(FUTURE_FRAMES.name(), &aad_key, v_guard.value())?;
                    frames.push(frame);
                    keys_to_remove.push(*key_msg_id);
                }
            }
            for msg_id in keys_to_remove {
                table.remove((epoch_or_round, &msg_id)).map_err(db_err)?;
            }
            frames
        };
        write_txn.commit().map_err(db_err)?;
        Ok(frames)
    }

    /// Enqueues an encrypted `OutboxEntry` and returns its assigned monotonic `seq`.
    pub fn enqueue_outbox(
        &self,
        epoch: u64,
        recipient_nostr_pks: Vec<[u8; 32]>,
        sealed_frame: Vec<u8>,
        created_at_ms: u64,
    ) -> Result<u64, StoreError> {
        let item = OutboxBatchItem {
            epoch,
            recipient_nostr_pks,
            sealed_frame,
            created_at_ms,
        };
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let (assigned_seq, next_seq_after) = {
            let mut outbox_tbl = write_txn.open_table(OUTBOX).map_err(db_err)?;
            let (seqs, next_after) =
                self.insert_outbox_entries(&mut outbox_tbl, std::slice::from_ref(&item))?;
            let seq = seqs
                .into_iter()
                .next()
                .ok_or_else(|| StoreError::Database("missing assigned outbox seq".into()))?;
            (seq, next_after)
        };
        write_txn.commit().map_err(db_err)?;
        self.next_outbox_seq
            .fetch_max(next_seq_after, Ordering::AcqRel);
        Ok(assigned_seq)
    }

    /// Enqueues a batch of encrypted `OutboxEntry` records in one write transaction.
    pub fn enqueue_outbox_batch(
        &self,
        epoch: u64,
        items: Vec<(Vec<[u8; 32]>, Vec<u8>)>,
        created_at_ms: u64,
    ) -> Result<Vec<u64>, StoreError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let batch_items: Vec<OutboxBatchItem> = items
            .into_iter()
            .map(|(recipient_nostr_pks, sealed_frame)| OutboxBatchItem {
                epoch,
                recipient_nostr_pks,
                sealed_frame,
                created_at_ms,
            })
            .collect();
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let (seqs, next_seq_after) = {
            let mut outbox_tbl = write_txn.open_table(OUTBOX).map_err(db_err)?;
            self.insert_outbox_entries(&mut outbox_tbl, &batch_items)?
        };
        write_txn.commit().map_err(db_err)?;
        self.next_outbox_seq
            .fetch_max(next_seq_after, Ordering::AcqRel);
        Ok(seqs)
    }

    /// Decrypts and returns all pending `OutboxEntry` items ordered by `seq`.
    pub fn list_outbox(&self) -> Result<Vec<OutboxEntry>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(OUTBOX).map_err(db_err)?;
        let entries = self.collect_u64_entries(&table, OUTBOX.name())?;
        Ok(entries.into_iter().map(|(_, entry)| entry).collect())
    }

    /// Removes the `OutboxEntry` at `seq`, returning `true` if an entry existed.
    pub fn remove_outbox(&self, seq: u64) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = write_txn.open_table(OUTBOX).map_err(db_err)?;
            table.remove(&seq).map_err(db_err)?.is_some()
        };
        write_txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// Removes multiple `OutboxEntry` records in one write transaction, returning the count removed.
    pub fn remove_outbox_batch(&self, seqs: &[u64]) -> Result<usize, StoreError> {
        if seqs.is_empty() {
            return Ok(0);
        }
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let mut removed = 0usize;
        {
            let mut table = write_txn.open_table(OUTBOX).map_err(db_err)?;
            for &seq in seqs {
                if table.remove(&seq).map_err(db_err)?.is_some() {
                    removed = removed.saturating_add(1);
                }
            }
        }
        write_txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// Encrypts and stashes a `CanonicalSpendIntent` draft, returning its assigned `draft_id`.
    pub fn stash_draft(&self, intent: &CanonicalSpendIntent) -> Result<u64, StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let (draft_id, next_after) = {
            let mut table = write_txn.open_table(DRAFT_PROPOSALS).map_err(db_err)?;
            let (ids, next_after) =
                self.insert_draft_entries(&mut table, std::slice::from_ref(intent))?;
            let id = ids
                .into_iter()
                .next()
                .ok_or_else(|| StoreError::Database("missing assigned draft_id".into()))?;
            (id, next_after)
        };
        write_txn.commit().map_err(db_err)?;
        self.next_draft_id.fetch_max(next_after, Ordering::AcqRel);
        Ok(draft_id)
    }

    /// Decrypts and returns all stashed `(draft_id, CanonicalSpendIntent)` entries ordered by `draft_id`.
    pub fn list_drafts(&self) -> Result<Vec<(u64, CanonicalSpendIntent)>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(DRAFT_PROPOSALS).map_err(db_err)?;
        self.collect_u64_entries(&table, DRAFT_PROPOSALS.name())
    }

    /// Removes a stashed draft at `draft_id`, returning `true` if an entry existed.
    pub fn remove_draft(&self, draft_id: u64) -> Result<bool, StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let removed = {
            let mut table = write_txn.open_table(DRAFT_PROPOSALS).map_err(db_err)?;
            table.remove(&draft_id).map_err(db_err)?.is_some()
        };
        write_txn.commit().map_err(db_err)?;
        Ok(removed)
    }

    /// Appends a hash-chained `AuditEntry` to `audit_log`.
    pub fn append_audit(
        &self,
        timestamp_ms: u64,
        kind: AuditEventKind,
    ) -> Result<AuditEntry, StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        let entry = {
            let mut table = write_txn.open_table(AUDIT_LOG).map_err(db_err)?;
            let event = [(timestamp_ms, kind)];
            let entries = self.insert_audit_entries(&mut table, &event)?;
            entries
                .into_iter()
                .next()
                .ok_or_else(|| StoreError::Database("missing appended audit entry".into()))?
        };
        write_txn.commit().map_err(db_err)?;
        Ok(entry)
    }

    /// Decrypts and returns all `AuditEntry` records ordered by `seq`.
    pub fn read_audit_log(&self) -> Result<Vec<AuditEntry>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(AUDIT_LOG).map_err(db_err)?;
        let entries = self.collect_u64_entries(&table, AUDIT_LOG.name())?;
        Ok(entries.into_iter().map(|(_, entry)| entry).collect())
    }

    /// Verifies sequence contiguity, `prev_entry_blake3` linkage, and `entry_blake3` across the full `audit_log`.
    pub fn verify_audit_chain(&self) -> Result<(), StoreError> {
        self.visit_audit_chain(|_| {}).map(|_| ())
    }

    /// Visit entries in one read snapshot. Discard all results on error.
    /// Returns the verified head (all zeroes for an empty history).
    pub fn visit_audit_chain(
        &self,
        mut visit: impl FnMut(AuditEntry),
    ) -> Result<[u8; 32], StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(AUDIT_LOG).map_err(db_err)?;
        let mut expected_seq = 1u64;
        let mut expected_prev = [0u8; 32];

        for item in table.iter().map_err(db_err)? {
            let (k_guard, v_guard) = item.map_err(db_err)?;
            let key_seq = k_guard.value();
            let entry: AuditEntry = self
                .open_value(AUDIT_LOG.name(), &key_seq.to_be_bytes(), v_guard.value())
                .map_err(|_| StoreError::InvalidAuditChain { seq: key_seq })?;
            if entry.seq != key_seq || entry.seq != expected_seq {
                return Err(StoreError::InvalidAuditChain { seq: key_seq });
            }
            if entry.prev_entry_blake3 != expected_prev {
                return Err(StoreError::InvalidAuditChain { seq: entry.seq });
            }
            let expected_hash = compute_audit_entry_hash(
                entry.seq,
                entry.timestamp_ms,
                &entry.kind,
                &entry.prev_entry_blake3,
            )?;
            if entry.entry_blake3 != expected_hash {
                return Err(StoreError::InvalidAuditChain { seq: entry.seq });
            }
            expected_prev = entry.entry_blake3;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(StoreError::InvalidAuditChain { seq: entry.seq })?;
            visit(entry);
        }
        Ok(expected_prev)
    }

    /// Returns the decrypted `SignOnceRecord` for `epoch`, or `None` if no signing RPC was reserved.
    pub fn sign_once_state(&self, epoch: u64) -> Result<Option<SignOnceRecord>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = read_txn.open_table(SIGN_ONCE_GUARD).map_err(db_err)?;
        match table.get(&epoch).map_err(db_err)? {
            Some(val) => {
                let record =
                    self.open_value(SIGN_ONCE_GUARD.name(), &epoch.to_be_bytes(), val.value())?;
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    /// Phase 1 (`INV-SIGN-ONCE`): durably commits `PendingRpc` before invoking any wallet signing RPC.
    ///
    /// Returns [`StoreError::AlreadySignedInEpoch`] if `Completed` or already reserved by this live handle,
    /// or [`StoreError::HaltedPendingRecovery`] if `PendingRpc` remains on disk from a prior crashed session.
    pub fn reserve_sign_once(
        &self,
        epoch: u64,
        proposal_id: ProposalId,
        input_txset_hash: [u8; 32],
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = write_txn.open_table(SIGN_ONCE_GUARD).map_err(db_err)?;
            let existing = table
                .get(&epoch)
                .map_err(db_err)?
                .map(|val| val.value().to_vec());
            if let Some(blob) = existing {
                let record: SignOnceRecord =
                    self.open_value(SIGN_ONCE_GUARD.name(), &epoch.to_be_bytes(), &blob)?;
                return match record {
                    SignOnceRecord::Completed { .. } => {
                        Err(StoreError::AlreadySignedInEpoch { epoch })
                    }
                    SignOnceRecord::PendingRpc { .. } => {
                        if self.lock_pending_epochs()?.contains(&epoch) {
                            Err(StoreError::AlreadySignedInEpoch { epoch })
                        } else {
                            Err(StoreError::HaltedPendingRecovery { epoch })
                        }
                    }
                };
            }

            let record = SignOnceRecord::PendingRpc {
                proposal_id,
                input_txset_hash,
                started_at_ms: now_ms,
            };
            let ct = self.seal_value(SIGN_ONCE_GUARD.name(), &epoch.to_be_bytes(), &record)?;
            table.insert(&epoch, ct.as_slice()).map_err(db_err)?;
        }
        write_txn.commit().map_err(db_err)?;
        self.lock_pending_epochs()?.insert(epoch);
        Ok(())
    }

    /// Phase 3 (`INV-SIGN-ONCE`): atomically commits `Completed`, `fsm_snapshot`, `outbox`, and `audit_log`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_sign_once(
        &self,
        epoch: u64,
        proposal_id: ProposalId,
        signed_txset_hex: String,
        tx_hashes: Vec<String>,
        now_ms: u64,
        new_state: &VaultState,
        outbox_payloads: Vec<(Vec<[u8; 32]>, Vec<u8>)>,
        audit_kind: AuditEventKind,
    ) -> Result<(), StoreError> {
        let outbox: Vec<OutboxBatchItem> = outbox_payloads
            .into_iter()
            .map(|(recipient_nostr_pks, sealed_frame)| OutboxBatchItem {
                epoch,
                recipient_nostr_pks,
                sealed_frame,
                created_at_ms: now_ms,
            })
            .collect();
        let audit_events = [(now_ms, audit_kind)];
        let completion = SignOnceCompletion {
            epoch,
            proposal_id,
            signed_txset_hex,
            tx_hashes,
            completed_at_ms: now_ms,
        };
        self.commit_transition_parts(
            Some(new_state),
            &[],
            &[],
            &audit_events,
            &[],
            &[],
            &outbox,
            &[],
            &[],
            &[],
            &[],
            Some(&completion),
            &[],
            &[],
        )
    }

    /// Atomically commits a coordinator [`TransitionBatch`] in a single `redb` write transaction.
    pub fn commit_transition(&self, batch: &TransitionBatch) -> Result<(), StoreError> {
        self.commit_transition_parts(
            batch.snapshot.as_ref(),
            &batch.seen_outer_events,
            &batch.applied_frames,
            &batch.audit_events,
            &batch.approvals,
            &batch.drafts,
            &batch.outbox,
            &batch.pending_effects,
            &batch.remove_outbox,
            &batch.remove_drafts,
            &batch.remove_pending_effects,
            batch.sign_once_completion.as_ref(),
            &batch.watermarks,
            &batch.delivery,
        )
    }

    /// Returns the durable monotonic EOSE watermark for `(relay, mailbox)`, if any.
    pub fn watermark(&self, relay: &str, mailbox: [u8; 32]) -> Result<Option<u64>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = match read_txn.open_table(RELAY_WATERMARKS) {
            Ok(tbl) => tbl,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => return Err(db_err(err)),
        };
        let db_key = self.watermark_db_key(relay, &mailbox);
        match table.get(&db_key).map_err(db_err)? {
            Some(val) => {
                let record: RelayWatermarkRecord =
                    self.open_value(RELAY_WATERMARKS.name(), &db_key, val.value())?;
                if record.version != RELAY_WATERMARK_RECORD_VERSION
                    || record.relay != relay
                    || record.mailbox != mailbox
                {
                    return Err(StoreError::InvalidKeyOrCorrupt);
                }
                Ok(Some(record.watermark_unix_secs))
            }
            None => Ok(None),
        }
    }

    /// Decrypts and returns all journaled [`PendingEffect`] records awaiting reconciliation.
    pub fn pending_effects(&self) -> Result<Vec<PendingEffect>, StoreError> {
        let read_txn = self.db.begin_read().map_err(db_err)?;
        let table = match read_txn.open_table(PENDING_EFFECTS) {
            Ok(tbl) => tbl,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(err) => return Err(db_err(err)),
        };
        let mut effects = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (k_guard, v_guard) = item.map_err(db_err)?;
            let key_id = k_guard.value();
            let record: PendingEffectRecord =
                self.open_value(PENDING_EFFECTS.name(), key_id, v_guard.value())?;
            if record.version != PENDING_EFFECT_RECORD_VERSION || &record.effect.id != key_id {
                return Err(StoreError::InvalidKeyOrCorrupt);
            }
            effects.push(record.effect);
        }
        effects.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(effects)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_transition_parts(
        &self,
        snapshot: Option<&VaultState>,
        seen_outer_events: &[([u8; 32], u64)],
        applied_frames: &[(MsgId, u64)],
        audit_events: &[(u64, AuditEventKind)],
        approvals: &[LocalApprovalIntent],
        drafts: &[CanonicalSpendIntent],
        outbox: &[OutboxBatchItem],
        pending_effects: &[PendingEffect],
        remove_outbox: &[u64],
        remove_drafts: &[u64],
        remove_pending_effects: &[[u8; 32]],
        sign_once_completion: Option<&SignOnceCompletion>,
        watermarks: &[WatermarkCursor],
        delivery: &[DeliveryOp],
    ) -> Result<(), StoreError> {
        let write_txn = self.db.begin_write().map_err(db_err)?;
        if !delivery.is_empty() {
            self.apply_delivery(&write_txn, delivery)?;
        }
        let (next_outbox_after, next_draft_after) = {
            if let Some(state) = snapshot {
                let state_ct = self.seal_value(FSM_SNAPSHOT.name(), &[FSM_SNAPSHOT_KEY], state)?;
                let mut fsm_tbl = write_txn.open_table(FSM_SNAPSHOT).map_err(db_err)?;
                fsm_tbl
                    .insert(&FSM_SNAPSHOT_KEY, state_ct.as_slice())
                    .map_err(db_err)?;
            }

            if !seen_outer_events.is_empty() {
                let mut seen_tbl = write_txn.open_table(SEEN_OUTER_EVENTS).map_err(db_err)?;
                for (outer_id, seen_at_secs) in seen_outer_events {
                    seen_tbl.insert(outer_id, seen_at_secs).map_err(db_err)?;
                }
            }

            if !applied_frames.is_empty() {
                let mut applied_tbl = write_txn.open_table(APPLIED_FRAMES).map_err(db_err)?;
                for (msg_id, applied_at_ms) in applied_frames {
                    applied_tbl
                        .insert(msg_id, applied_at_ms)
                        .map_err(db_err)?;
                }
            }

            if !approvals.is_empty() {
                let mut approval_tbl = write_txn.open_table(APPROVAL_INTENTS).map_err(db_err)?;
                for intent in approvals {
                    let aad_key = pair_aad_key(intent.epoch, &intent.proposal_id);
                    let ct = self.seal_value(APPROVAL_INTENTS.name(), &aad_key, intent)?;
                    approval_tbl
                        .insert((intent.epoch, &intent.proposal_id), ct.as_slice())
                        .map_err(db_err)?;
                }
            }

            let next_draft_after = if !drafts.is_empty() || !remove_drafts.is_empty() {
                let mut drafts_tbl = write_txn.open_table(DRAFT_PROPOSALS).map_err(db_err)?;
                let next_after = if drafts.is_empty() {
                    None
                } else {
                    let (_, next) = self.insert_draft_entries(&mut drafts_tbl, drafts)?;
                    Some(next)
                };
                for draft_id in remove_drafts {
                    drafts_tbl.remove(draft_id).map_err(db_err)?;
                }
                next_after
            } else {
                None
            };

            let next_outbox_after = if !outbox.is_empty() || !remove_outbox.is_empty() {
                let mut outbox_tbl = write_txn.open_table(OUTBOX).map_err(db_err)?;
                let next_after = if outbox.is_empty() {
                    None
                } else {
                    let (_, next) = self.insert_outbox_entries(&mut outbox_tbl, outbox)?;
                    Some(next)
                };
                for seq in remove_outbox {
                    outbox_tbl.remove(seq).map_err(db_err)?;
                }
                next_after
            } else {
                None
            };

            if !pending_effects.is_empty() || !remove_pending_effects.is_empty() {
                let mut pe_tbl = write_txn.open_table(PENDING_EFFECTS).map_err(db_err)?;
                for effect in pending_effects {
                    let record = PendingEffectRecord {
                        version: PENDING_EFFECT_RECORD_VERSION,
                        effect: effect.clone(),
                    };
                    let ct = self.seal_value(PENDING_EFFECTS.name(), &effect.id, &record)?;
                    pe_tbl.insert(&effect.id, ct.as_slice()).map_err(db_err)?;
                }
                for id in remove_pending_effects {
                    pe_tbl.remove(id).map_err(db_err)?;
                }
            }

            if !watermarks.is_empty() {
                let mut wm_tbl = write_txn.open_table(RELAY_WATERMARKS).map_err(db_err)?;
                for cursor in watermarks {
                    let db_key = self.watermark_db_key(&cursor.relay, &cursor.mailbox);
                    let existing_blob = wm_tbl
                        .get(&db_key)
                        .map_err(db_err)?
                        .map(|val| val.value().to_vec());
                    if let Some(blob) = existing_blob {
                        let existing: RelayWatermarkRecord =
                            self.open_value(RELAY_WATERMARKS.name(), &db_key, &blob)?;
                        if existing.version != RELAY_WATERMARK_RECORD_VERSION
                            || existing.relay != cursor.relay
                            || existing.mailbox != cursor.mailbox
                        {
                            return Err(StoreError::InvalidKeyOrCorrupt);
                        }
                        if cursor.watermark_unix_secs <= existing.watermark_unix_secs {
                            continue;
                        }
                    }
                    let record = RelayWatermarkRecord {
                        version: RELAY_WATERMARK_RECORD_VERSION,
                        relay: cursor.relay.clone(),
                        mailbox: cursor.mailbox,
                        watermark_unix_secs: cursor.watermark_unix_secs,
                        updated_at_ms: cursor.updated_at_ms,
                    };
                    let ct = self.seal_value(RELAY_WATERMARKS.name(), &db_key, &record)?;
                    wm_tbl.insert(&db_key, ct.as_slice()).map_err(db_err)?;
                }
            }

            if !audit_events.is_empty() {
                let mut audit_tbl = write_txn.open_table(AUDIT_LOG).map_err(db_err)?;
                self.insert_audit_entries(&mut audit_tbl, audit_events)?;
            }

            if let Some(comp) = sign_once_completion {
                let mut guard_tbl = write_txn.open_table(SIGN_ONCE_GUARD).map_err(db_err)?;
                let existing_bytes = guard_tbl
                    .get(&comp.epoch)
                    .map_err(db_err)?
                    .ok_or_else(|| {
                        StoreError::Database(format!(
                            "missing PendingRpc sign_once reservation for epoch {}",
                            comp.epoch
                        ))
                    })?
                    .value()
                    .to_vec();
                let existing: SignOnceRecord = self.open_value(
                    SIGN_ONCE_GUARD.name(),
                    &comp.epoch.to_be_bytes(),
                    &existing_bytes,
                )?;
                match existing {
                    SignOnceRecord::Completed { .. } => {
                        return Err(StoreError::AlreadySignedInEpoch { epoch: comp.epoch });
                    }
                    SignOnceRecord::PendingRpc {
                        proposal_id: pending_proposal_id,
                        ..
                    } => {
                        if pending_proposal_id != comp.proposal_id {
                            return Err(StoreError::Database(format!(
                                "sign_once proposal_id mismatch for epoch {}",
                                comp.epoch
                            )));
                        }
                    }
                }

                let completed = SignOnceRecord::Completed {
                    proposal_id: comp.proposal_id,
                    signed_txset_hex: comp.signed_txset_hex.clone(),
                    tx_hashes: comp.tx_hashes.clone(),
                    completed_at_ms: comp.completed_at_ms,
                };
                let guard_ct = self.seal_value(
                    SIGN_ONCE_GUARD.name(),
                    &comp.epoch.to_be_bytes(),
                    &completed,
                )?;
                guard_tbl
                    .insert(&comp.epoch, guard_ct.as_slice())
                    .map_err(db_err)?;
            }

            (next_outbox_after, next_draft_after)
        };

        write_txn.commit().map_err(db_err)?;

        if let Some(next_after) = next_outbox_after {
            self.next_outbox_seq
                .fetch_max(next_after, Ordering::AcqRel);
        }
        if let Some(next_after) = next_draft_after {
            self.next_draft_id
                .fetch_max(next_after, Ordering::AcqRel);
        }
        if let Some(comp) = sign_once_completion {
            self.lock_pending_epochs()?.remove(&comp.epoch);
        }
        Ok(())
    }

    fn watermark_db_key(&self, relay: &str, mailbox: &[u8; 32]) -> [u8; 32] {
        let relay_bytes = relay.as_bytes();
        let mut input = Vec::with_capacity(8 + relay_bytes.len() + 32);
        input.extend_from_slice(&(relay_bytes.len() as u64).to_be_bytes());
        input.extend_from_slice(relay_bytes);
        input.extend_from_slice(mailbox);
        self.cipher.blind_index(WATERMARK_KEY_DOMAIN, &input)
    }

    fn lock_pending_epochs(&self) -> Result<std::sync::MutexGuard<'_, BTreeSet<u64>>, StoreError> {
        self.active_pending_epochs
            .lock()
            .map_err(|_| StoreError::Database("sign_once_guard mutex poisoned".into()))
    }

    fn seal_value<T: Serialize>(
        &self,
        table_name: &str,
        key_bytes: &[u8],
        value: &T,
    ) -> Result<Vec<u8>, StoreError> {
        let mut pt = encode_cbor(value)?;
        let res = self.cipher.encrypt(table_name, key_bytes, &pt);
        pt.zeroize();
        res
    }

    fn open_value<T: DeserializeOwned>(
        &self,
        table_name: &str,
        key_bytes: &[u8],
        blob: &[u8],
    ) -> Result<T, StoreError> {
        let mut pt = self.cipher.decrypt(table_name, key_bytes, blob)?;
        let res = decode_cbor(&pt);
        pt.zeroize();
        res
    }

    fn collect_u64_entries<T: DeserializeOwned>(
        &self,
        table: &impl ReadableTable<u64, &'static [u8]>,
        table_name: &str,
    ) -> Result<Vec<(u64, T)>, StoreError> {
        let mut out = Vec::new();
        for item in table.iter().map_err(db_err)? {
            let (k_guard, v_guard) = item.map_err(db_err)?;
            let key = k_guard.value();
            let val: T = self.open_value(table_name, &key.to_be_bytes(), v_guard.value())?;
            out.push((key, val));
        }
        Ok(out)
    }

    fn insert_outbox_entries(
        &self,
        outbox_tbl: &mut Table<'_, u64, &'static [u8]>,
        items: &[OutboxBatchItem],
    ) -> Result<(Vec<u64>, u64), StoreError> {
        let last_seq = outbox_tbl
            .last()
            .map_err(db_err)?
            .map(|(k, _)| k.value())
            .unwrap_or(0);
        let min_next = last_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::Database("outbox sequence overflow".into()))?;
        let mut next_seq = self.next_outbox_seq.load(Ordering::Acquire).max(min_next);

        let mut assigned = Vec::with_capacity(items.len());
        for item in items {
            let seq = next_seq;
            next_seq = seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Database("outbox sequence overflow".into()))?;
            let entry = OutboxEntry {
                seq,
                epoch: item.epoch,
                recipient_nostr_pks: item.recipient_nostr_pks.clone(),
                sealed_frame: item.sealed_frame.clone(),
                created_at_ms: item.created_at_ms,
            };
            let ct = self.seal_value(OUTBOX.name(), &seq.to_be_bytes(), &entry)?;
            outbox_tbl.insert(&seq, ct.as_slice()).map_err(db_err)?;
            assigned.push(seq);
        }
        Ok((assigned, next_seq))
    }

    fn insert_draft_entries(
        &self,
        drafts_tbl: &mut Table<'_, u64, &'static [u8]>,
        intents: &[CanonicalSpendIntent],
    ) -> Result<(Vec<u64>, u64), StoreError> {
        let last_id = drafts_tbl
            .last()
            .map_err(db_err)?
            .map(|(k, _)| k.value())
            .unwrap_or(0);
        let min_next = last_id
            .checked_add(1)
            .ok_or_else(|| StoreError::Database("draft_id overflow".into()))?;
        let mut next_id = self.next_draft_id.load(Ordering::Acquire).max(min_next);

        let mut assigned = Vec::with_capacity(intents.len());
        for intent in intents {
            let draft_id = next_id;
            next_id = draft_id
                .checked_add(1)
                .ok_or_else(|| StoreError::Database("draft_id overflow".into()))?;
            let ct = self.seal_value(DRAFT_PROPOSALS.name(), &draft_id.to_be_bytes(), intent)?;
            drafts_tbl
                .insert(&draft_id, ct.as_slice())
                .map_err(db_err)?;
            assigned.push(draft_id);
        }
        Ok((assigned, next_id))
    }

    fn insert_audit_entries(
        &self,
        audit_tbl: &mut Table<'_, u64, &'static [u8]>,
        events: &[(u64, AuditEventKind)],
    ) -> Result<Vec<AuditEntry>, StoreError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let (mut next_seq, mut prev_entry_blake3) = match audit_tbl.last().map_err(db_err)? {
            Some((k_guard, v_guard)) => {
                let last_key = k_guard.value();
                let last_entry: AuditEntry =
                    self.open_value(AUDIT_LOG.name(), &last_key.to_be_bytes(), v_guard.value())?;
                if last_entry.seq != last_key {
                    return Err(StoreError::InvalidAuditChain { seq: last_key });
                }
                let next_seq = last_entry
                    .seq
                    .checked_add(1)
                    .ok_or(StoreError::InvalidAuditChain { seq: last_key })?;
                (next_seq, last_entry.entry_blake3)
            }
            None => (1u64, [0u8; 32]),
        };

        let mut inserted = Vec::with_capacity(events.len());
        for (timestamp_ms, kind) in events {
            let entry_blake3 =
                compute_audit_entry_hash(next_seq, *timestamp_ms, kind, &prev_entry_blake3)?;
            let entry = AuditEntry {
                seq: next_seq,
                timestamp_ms: *timestamp_ms,
                kind: kind.clone(),
                prev_entry_blake3,
                entry_blake3,
            };
            let ct = self.seal_value(AUDIT_LOG.name(), &next_seq.to_be_bytes(), &entry)?;
            audit_tbl
                .insert(&entry.seq, ct.as_slice())
                .map_err(db_err)?;
            prev_entry_blake3 = entry.entry_blake3;
            next_seq = next_seq
                .checked_add(1)
                .ok_or(StoreError::InvalidAuditChain { seq: entry.seq })?;
            inserted.push(entry);
        }
        Ok(inserted)
    }
}

fn check_existing_db_file(db_path: &Path) -> Result<bool, StoreError> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("expected regular database file at {}", db_path.display()),
                )
                .into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(StoreError::InsecurePermissions {
                        path: db_path.to_path_buf(),
                        mode,
                    });
                }
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StoreError::Io(e)),
    }
}

fn enforce_private_db_permissions(db_path: &Path, pre_existing: bool) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !pre_existing {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let meta = std::fs::symlink_metadata(db_path)?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("expected regular database file at {}", db_path.display()),
            )
            .into());
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(StoreError::InsecurePermissions {
                path: db_path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (db_path, pre_existing);
    }
    Ok(())
}

fn init_all_tables(db: &Database) -> Result<(u64, u64), StoreError> {
    let write_txn = db.begin_write().map_err(db_err)?;
    let (next_outbox_seq, next_draft_id) = {
        let _ = write_txn.open_table(VAULT_SECRETS).map_err(db_err)?;
        let _ = write_txn.open_table(FSM_SNAPSHOT).map_err(db_err)?;
        let _ = write_txn.open_table(SIGN_ONCE_GUARD).map_err(db_err)?;
        let _ = write_txn.open_table(APPROVAL_INTENTS).map_err(db_err)?;
        let _ = write_txn.open_table(APPLIED_FRAMES).map_err(db_err)?;
        let _ = write_txn.open_table(SEEN_OUTER_EVENTS).map_err(db_err)?;
        let _ = write_txn.open_table(FUTURE_FRAMES).map_err(db_err)?;
        let outbox_tbl = write_txn.open_table(OUTBOX).map_err(db_err)?;
        let drafts_tbl = write_txn.open_table(DRAFT_PROPOSALS).map_err(db_err)?;
        let _ = write_txn.open_table(AUDIT_LOG).map_err(db_err)?;
        let _ = write_txn.open_table(PENDING_EFFECTS).map_err(db_err)?;
        let _ = write_txn.open_table(RELAY_WATERMARKS).map_err(db_err)?;
        let _ = write_txn.open_table(crate::schema::DELIVERY_INDEX).map_err(db_err)?;
        let _ = write_txn.open_table(crate::schema::DELIVERY_FRAMES).map_err(db_err)?;
        let _ = write_txn.open_table(crate::schema::DELIVERY_USAGE).map_err(db_err)?;

        let outbox_next = outbox_tbl
            .last()
            .map_err(db_err)?
            .map(|(k, _)| k.value().saturating_add(1))
            .unwrap_or(1);
        let draft_next = drafts_tbl
            .last()
            .map_err(db_err)?
            .map(|(k, _)| k.value().saturating_add(1))
            .unwrap_or(1);
        (outbox_next, draft_next)
    };
    write_txn.commit().map_err(db_err)?;
    Ok((next_outbox_seq, next_draft_id))
}

fn pair_aad_key(first: u64, second: &[u8; 32]) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..8].copy_from_slice(&first.to_be_bytes());
    out[8..].copy_from_slice(second);
    out
}

fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
    canonical_cbor(value).map_err(|e| StoreError::Serialization(e.to_string()))
}

fn decode_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, StoreError> {
    let mut cursor = Cursor::new(bytes);
    let value =
        ciborium::from_reader(&mut cursor).map_err(|e| StoreError::Serialization(e.to_string()))?;
    if usize::try_from(cursor.position()) != Ok(bytes.len()) {
        return Err(StoreError::Serialization(
            "trailing bytes in CBOR payload".into(),
        ));
    }
    Ok(value)
}

fn db_err(err: impl fmt::Display) -> StoreError {
    StoreError::Database(err.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use conclave_core::types::{
        AuditEventKind, CanonicalSpendIntent, ConclaveFrame, FramePayload, LocalApprovalIntent,
        MemberIndex, MemberPublicKeys, Network, SignatureBytes, VaultConfig, VaultId, VaultState,
        canonical_cbor, compute_msg_id,
    };
    use redb::{ReadableTable, TableHandle};

    use crate::at_rest::{KdfParams, MasterKey, VaultCipher};
    use crate::error::StoreError;
    use crate::schema::{
        AUDIT_LOG, AuditEntry, DRAFT_PROPOSALS, FSM_SNAPSHOT, OutboxEntry, SignOnceRecord,
        VaultSecrets,
    };
    use crate::store::VaultStore;

    fn test_master_key(passphrase: &[u8]) -> MasterKey {
        let salt = [0x42u8; 32];
        MasterKey::derive_from_passphrase(passphrase, &salt, KdfParams::fast_for_tests()).unwrap()
    }

    fn test_vault_state(vault_id: VaultId, alias: &str, primary_addr: &str) -> VaultState {
        let keys = MemberPublicKeys {
            sig_pk: [0x11; 32],
            x25519_pk: [0x22; 32],
            nostr_pk: [0x33; 32],
        };
        let (mut state, _effects) = VaultState::new_initiator(
            vault_id,
            Network::Stagenet,
            2,
            3,
            1_000,
            keys,
            alias.to_string(),
            VaultConfig::default(),
        )
        .unwrap();
        state.vault_primary_address = Some(primary_addr.to_string());
        state
    }

    fn test_frame(vault_id: VaultId, epoch: u64, seq_hint: u64) -> ConclaveFrame {
        ConclaveFrame {
            version: 1,
            vault_id,
            epoch,
            seq_hint,
            created_at_ms: 10_000 + seq_hint,
            sender_sig_pk: [0x11; 32],
            payload: FramePayload::ProposalCancelled {
                proposal_id: [0x77; 32],
            },
            signature: SignatureBytes([0x55; 64]),
        }
    }

    fn test_spend_intent(addr: &str) -> CanonicalSpendIntent {
        let mut eligible = BTreeSet::new();
        eligible.insert(MemberIndex(0));
        eligible.insert(MemberIndex(1));
        CanonicalSpendIntent {
            recipients: vec![(addr.to_string(), 1_000_000_000_000)],
            fee: 20_000_000,
            change_address: addr.to_string(),
            change_amount: 500_000_000_000,
            unlock_time: 0,
            eligible_signers: eligible,
            encrypted_memo: b"secret-memo-bytes".to_vec(),
        }
    }

    #[test]
    fn persists_all_tables_encrypted_at_rest_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-a");
        let vault_id = [0xAA; 32];
        let mk = test_master_key(b"correct-horse-battery-staple");

        let secrets = VaultSecrets {
            room_seed: [0x12; 32],
            member_master_secret: [0x34; 32],
            wallet_password: "SUPER_SECRET_ALIAS_XYZ-wallet-pw".to_string(),
        };
        let state = test_vault_state(vault_id, "SUPER_SECRET_ALIAS_XYZ", "4DistinctMoneroAddr");
        let proposal_id = [0x99; 32];
        let approval_intent = LocalApprovalIntent {
            vault_id,
            epoch: 1,
            proposal_id,
            verified_intent_hash: [0x88; 32],
            approved_at_ms: 2_500,
        };
        let msg_id = [0x55; 32];
        let outer_event_id = [0x66; 32];
        let frame1 = test_frame(vault_id, 5, 1);
        let frame1_id = compute_msg_id(&frame1).unwrap();
        let frame2 = test_frame(vault_id, 5, 2);
        let frame2_id = compute_msg_id(&frame2).unwrap();
        let frame3 = test_frame(vault_id, 6, 3);
        let frame3_id = compute_msg_id(&frame3).unwrap();
        let draft = test_spend_intent("4DistinctMoneroAddr");

        let outbox_seq;
        let draft_id;
        {
            let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let dir_mode = std::fs::metadata(&vault_dir).unwrap().permissions().mode() & 0o777;
                let db_mode = std::fs::metadata(vault_dir.join("state.redb"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(dir_mode, 0o700);
                assert_eq!(db_mode, 0o600);
            }

            store.save_secrets(&secrets).unwrap();
            store.save_fsm_snapshot(&state).unwrap();
            store.save_approval_intent(&approval_intent).unwrap();
            store.mark_applied_frame(msg_id, 3_000).unwrap();
            store
                .mark_seen_outer_event(outer_event_id, 1_700_000)
                .unwrap();
            store.put_future_frame(5, frame1_id, &frame1).unwrap();
            store.put_future_frame(5, frame2_id, &frame2).unwrap();
            store.put_future_frame(6, frame3_id, &frame3).unwrap();
            outbox_seq = store
                .enqueue_outbox(
                    1,
                    vec![[0x21; 32], [0x22; 32]],
                    b"4DistinctMoneroAddr-frame".to_vec(),
                    4_000,
                )
                .unwrap();
            draft_id = store.stash_draft(&draft).unwrap();
            store
                .append_audit(1_000, AuditEventKind::VaultCreated)
                .unwrap();
            store
                .append_audit(
                    2_000,
                    AuditEventKind::VaultActivated {
                        address_blake3: [0xAB; 32],
                    },
                )
                .unwrap();
        }

        let raw_db_bytes = std::fs::read(vault_dir.join("state.redb")).unwrap();
        assert!(
            !raw_db_bytes
                .windows(b"SUPER_SECRET_ALIAS_XYZ".len())
                .any(|w| w == b"SUPER_SECRET_ALIAS_XYZ")
        );
        assert!(
            !raw_db_bytes
                .windows(b"4DistinctMoneroAddr".len())
                .any(|w| w == b"4DistinctMoneroAddr")
        );

        let wrong_mk = test_master_key(b"wrong-passphrase");
        let wrong_store = VaultStore::open(&vault_dir, vault_id, &wrong_mk).unwrap();
        assert!(matches!(
            wrong_store.load_secrets(),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
        drop(wrong_store);

        let wrong_vault_store = VaultStore::open(&vault_dir, [0x99; 32], &mk).unwrap();
        assert!(matches!(
            wrong_vault_store.load_secrets(),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
        drop(wrong_vault_store);

        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert_eq!(reopened.load_secrets().unwrap(), Some(secrets));
        assert_eq!(reopened.load_fsm_snapshot().unwrap(), Some(state));
        assert_eq!(
            reopened.load_approval_intent(1, proposal_id).unwrap(),
            Some(approval_intent)
        );
        assert_eq!(reopened.load_approval_intent(2, proposal_id).unwrap(), None);
        assert!(reopened.is_frame_applied(msg_id).unwrap());
        assert!(!reopened.is_frame_applied([0x00; 32]).unwrap());
        assert!(reopened.is_outer_event_seen(outer_event_id).unwrap());
        assert!(!reopened.is_outer_event_seen([0x00; 32]).unwrap());

        let taken_5 = reopened.take_future_frames(5).unwrap();
        assert_eq!(taken_5.len(), 2);
        assert!(taken_5.contains(&frame1));
        assert!(taken_5.contains(&frame2));
        assert!(reopened.take_future_frames(5).unwrap().is_empty());

        let taken_6 = reopened.take_future_frames(6).unwrap();
        assert_eq!(taken_6, vec![frame3]);

        let outbox = reopened.list_outbox().unwrap();
        assert_eq!(
            outbox,
            vec![OutboxEntry {
                seq: outbox_seq,
                epoch: 1,
                recipient_nostr_pks: vec![[0x21; 32], [0x22; 32]],
                sealed_frame: b"4DistinctMoneroAddr-frame".to_vec(),
                created_at_ms: 4_000,
            }]
        );
        assert!(reopened.remove_outbox(outbox_seq).unwrap());
        assert!(!reopened.remove_outbox(outbox_seq).unwrap());
        assert!(reopened.list_outbox().unwrap().is_empty());

        let drafts = reopened.list_drafts().unwrap();
        assert_eq!(drafts, vec![(draft_id, draft)]);
        assert!(reopened.remove_draft(draft_id).unwrap());
        assert!(!reopened.remove_draft(draft_id).unwrap());
        assert!(reopened.list_drafts().unwrap().is_empty());

        reopened.verify_audit_chain().unwrap();
        let audit = reopened.read_audit_log().unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0].prev_entry_blake3, [0u8; 32]);
        assert_eq!(audit[1].prev_entry_blake3, audit[0].entry_blake3);
    }

    #[test]
    fn two_phase_sign_once_guard_blocks_double_sign_and_crash_recovery_pending_rpc() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-sign-once");
        let vault_id = [0xBB; 32];
        let mk = test_master_key(b"sign-once-pass");
        let proposal_id = [0x10; 32];
        let input_txset_hash = [0x20; 32];

        {
            let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
            assert_eq!(store.sign_once_state(1).unwrap(), None);

            store
                .reserve_sign_once(1, proposal_id, input_txset_hash, 10_000)
                .unwrap();

            assert_eq!(
                store.sign_once_state(1).unwrap(),
                Some(SignOnceRecord::PendingRpc {
                    proposal_id,
                    input_txset_hash,
                    started_at_ms: 10_000,
                })
            );

            assert!(matches!(
                store.reserve_sign_once(1, proposal_id, input_txset_hash, 10_001),
                Err(StoreError::AlreadySignedInEpoch { epoch: 1 })
            ));
        }

        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert_eq!(
            reopened.sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc {
                proposal_id,
                input_txset_hash,
                started_at_ms: 10_000,
            })
        );
        assert!(matches!(
            reopened.reserve_sign_once(1, proposal_id, input_txset_hash, 20_000),
            Err(StoreError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert!(matches!(
            reopened.reserve_sign_once(1, [0x99; 32], input_txset_hash, 20_001),
            Err(StoreError::HaltedPendingRecovery { epoch: 1 })
        ));

        reopened
            .reserve_sign_once(2, [0x30; 32], [0x40; 32], 25_000)
            .unwrap();
    }

    #[test]
    fn complete_sign_once_commits_atomically_and_audit_chain_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-complete");
        let vault_id = [0xCC; 32];
        let mk = test_master_key(b"complete-pass");
        let proposal_id = [0x44; 32];
        let input_txset_hash = [0x55; 32];
        let new_state = test_vault_state(vault_id, "alice", "4AddrVault");

        let seq_to_tamper: u64;
        {
            let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
            store
                .reserve_sign_once(1, proposal_id, input_txset_hash, 1_000)
                .unwrap();

            store
                .complete_sign_once(
                    1,
                    proposal_id,
                    "deadbeef_signed_txset".to_string(),
                    vec!["txhash_abc".to_string()],
                    1_500,
                    &new_state,
                    vec![(vec![[0x71; 32]], b"sealed-baton-frame".to_vec())],
                    AuditEventKind::SignedBatonStep {
                        epoch: 1,
                        proposal_id,
                        step: 2,
                    },
                )
                .unwrap();

            assert_eq!(
                store.sign_once_state(1).unwrap(),
                Some(SignOnceRecord::Completed {
                    proposal_id,
                    signed_txset_hex: "deadbeef_signed_txset".to_string(),
                    tx_hashes: vec!["txhash_abc".to_string()],
                    completed_at_ms: 1_500,
                })
            );
            assert!(matches!(
                store.reserve_sign_once(1, proposal_id, input_txset_hash, 1_600),
                Err(StoreError::AlreadySignedInEpoch { epoch: 1 })
            ));
            assert_eq!(store.load_fsm_snapshot().unwrap(), Some(new_state));

            let outbox = store.list_outbox().unwrap();
            assert_eq!(outbox.len(), 1);
            assert_eq!(outbox[0].epoch, 1);
            assert_eq!(outbox[0].sealed_frame, b"sealed-baton-frame");

            let second = store
                .append_audit(
                    2_000,
                    AuditEventKind::TxSubmitted {
                        epoch: 1,
                        proposal_id,
                        tx_hashes: vec!["txhash_abc".to_string()],
                    },
                )
                .unwrap();
            seq_to_tamper = second.seq;

            store.verify_audit_chain().unwrap();
        }

        // Re-encrypt entry #2 with a broken `prev_entry_blake3` directly in redb.
        let cipher = VaultCipher::for_vault(&mk, &vault_id);
        let db = redb::Database::open(vault_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        {
            let mut table = write_txn.open_table(AUDIT_LOG).unwrap();
            let raw_ct = table.get(&seq_to_tamper).unwrap().unwrap().value().to_vec();
            let pt = cipher
                .decrypt(AUDIT_LOG.name(), &seq_to_tamper.to_be_bytes(), &raw_ct)
                .unwrap();
            let mut entry: AuditEntry = ciborium::from_reader(pt.as_slice()).unwrap();
            entry.prev_entry_blake3[0] ^= 0xFF;
            let tampered_pt = canonical_cbor(&entry).unwrap();
            let tampered_ct = cipher
                .encrypt(AUDIT_LOG.name(), &seq_to_tamper.to_be_bytes(), &tampered_pt)
                .unwrap();
            table
                .insert(&seq_to_tamper, tampered_ct.as_slice())
                .unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert!(matches!(
            reopened.verify_audit_chain(),
            Err(StoreError::InvalidAuditChain { seq }) if seq == seq_to_tamper
        ));
    }

    #[test]
    fn audit_chain_rejects_deleted_entry_and_payload_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-audit-gap");
        let vault_id = [0xCD; 32];
        let mk = test_master_key(b"audit-pass");

        let e1_seq;
        let e2_seq;
        {
            let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
            let e1 = store
                .append_audit(100, AuditEventKind::VaultCreated)
                .unwrap();
            let e2 = store
                .append_audit(
                    200,
                    AuditEventKind::VaultActivated {
                        address_blake3: [0x11; 32],
                    },
                )
                .unwrap();
            e1_seq = e1.seq;
            e2_seq = e2.seq;
            store.verify_audit_chain().unwrap();
        }

        // Tamper with timestamp_ms in entry 2 without updating entry_blake3.
        let cipher = VaultCipher::for_vault(&mk, &vault_id);
        let db = redb::Database::open(vault_dir.join("state.redb")).unwrap();
        let orig_e2_ct;
        let write_txn = db.begin_write().unwrap();
        {
            let mut table = write_txn.open_table(AUDIT_LOG).unwrap();
            orig_e2_ct = table.get(&e2_seq).unwrap().unwrap().value().to_vec();
            let pt = cipher
                .decrypt(AUDIT_LOG.name(), &e2_seq.to_be_bytes(), &orig_e2_ct)
                .unwrap();
            let mut entry: AuditEntry = ciborium::from_reader(pt.as_slice()).unwrap();
            entry.timestamp_ms = 999;
            let tampered_pt = canonical_cbor(&entry).unwrap();
            let tampered_ct = cipher
                .encrypt(AUDIT_LOG.name(), &e2_seq.to_be_bytes(), &tampered_pt)
                .unwrap();
            table.insert(&e2_seq, tampered_ct.as_slice()).unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        {
            let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
            assert!(matches!(
                reopened.verify_audit_chain(),
                Err(StoreError::InvalidAuditChain { seq }) if seq == e2_seq
            ));
        }

        // Restore entry 2 and delete entry 1 to create a sequence gap.
        let db = redb::Database::open(vault_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        {
            let mut table = write_txn.open_table(AUDIT_LOG).unwrap();
            table.insert(&e2_seq, orig_e2_ct.as_slice()).unwrap();
            table.remove(&e1_seq).unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert!(matches!(
            reopened.verify_audit_chain(),
            Err(StoreError::InvalidAuditChain { seq }) if seq == e2_seq
        ));
    }

    #[test]
    fn cross_table_ciphertext_swap_in_redb_fails_decryption() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-swap");
        let vault_id = [0xDD; 32];
        let mk = test_master_key(b"swap-pass");
        let state = test_vault_state(vault_id, "bob", "4AddrBob");

        {
            let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
            store.save_fsm_snapshot(&state).unwrap();
        }

        let db = redb::Database::open(vault_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        {
            let fsm_tbl = write_txn.open_table(FSM_SNAPSHOT).unwrap();
            let raw_ct = fsm_tbl.get(&0u8).unwrap().unwrap().value().to_vec();
            let mut drafts_tbl = write_txn.open_table(DRAFT_PROPOSALS).unwrap();
            drafts_tbl.insert(&1u64, raw_ct.as_slice()).unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert!(matches!(
            reopened.list_drafts(),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
    }

    #[test]
    fn cross_key_ciphertext_swap_in_same_table_fails_decryption() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-key-swap");
        let vault_id = [0xDE; 32];
        let mk = test_master_key(b"key-swap-pass");
        let draft = test_spend_intent("4AddrSwap");

        let draft_id;
        {
            let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
            draft_id = store.stash_draft(&draft).unwrap();
        }

        let db = redb::Database::open(vault_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        {
            let mut drafts_tbl = write_txn.open_table(DRAFT_PROPOSALS).unwrap();
            let raw_ct = drafts_tbl.get(&draft_id).unwrap().unwrap().value().to_vec();
            let other_id = draft_id + 10;
            drafts_tbl.insert(&other_id, raw_ct.as_slice()).unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert!(matches!(
            reopened.list_drafts(),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
    }

    #[test]
    fn vault_secrets_debug_redacts_all_secret_fields() {
        let secrets = VaultSecrets {
            room_seed: [0xAB; 32],
            member_master_secret: [0xCD; 32],
            wallet_password: "ultra_secret_wallet_password".to_string(),
        };
        let dbg = format!("{secrets:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("ultra_secret_wallet_password"));
        assert!(!dbg.contains("171")); // 0xAB
        assert!(!dbg.contains("205")); // 0xCD
    }

    #[test]
    fn complete_sign_once_rejects_missing_or_mismatched_reservation() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-complete-err");
        let vault_id = [0xEE; 32];
        let mk = test_master_key(b"err-pass");
        let state = test_vault_state(vault_id, "carol", "4AddrCarol");
        let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();

        let err = store.complete_sign_once(
            1,
            [0x01; 32],
            "hex".into(),
            vec![],
            100,
            &state,
            vec![],
            AuditEventKind::SignedBatonStep {
                epoch: 1,
                proposal_id: [0x01; 32],
                step: 1,
            },
        );
        assert!(err.is_err());
        assert!(store.load_fsm_snapshot().unwrap().is_none());
        assert!(store.list_outbox().unwrap().is_empty());
        assert!(store.read_audit_log().unwrap().is_empty());

        store
            .reserve_sign_once(1, [0x01; 32], [0x02; 32], 100)
            .unwrap();
        let mismatch = store.complete_sign_once(
            1,
            [0x99; 32],
            "hex".into(),
            vec![],
            150,
            &state,
            vec![],
            AuditEventKind::SignedBatonStep {
                epoch: 1,
                proposal_id: [0x99; 32],
                step: 1,
            },
        );
        assert!(mismatch.is_err());
        assert!(matches!(
            store.sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc { .. })
        ));
    }

    #[test]
    fn outbox_and_draft_sequences_stay_monotonic_after_draining() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-monotonic");
        let vault_id = [0xEF; 32];
        let mk = test_master_key(b"mono-pass");
        let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();

        let seq1 = store
            .enqueue_outbox(1, vec![[0x01; 32]], b"msg1".to_vec(), 10)
            .unwrap();
        assert!(store.remove_outbox(seq1).unwrap());
        let seq2 = store
            .enqueue_outbox(1, vec![[0x01; 32]], b"msg2".to_vec(), 20)
            .unwrap();
        assert!(seq2 > seq1);

        let d1 = store.stash_draft(&test_spend_intent("4Addr1")).unwrap();
        assert!(store.remove_draft(d1).unwrap());
        let d2 = store.stash_draft(&test_spend_intent("4Addr2")).unwrap();
        assert!(d2 > d1);
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_insecure_permissions_on_existing_db_or_dir() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault-perms");
        let vault_id = [0xFA; 32];
        let mk = test_master_key(b"perm-pass");

        let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        drop(store);

        let db_path = vault_dir.join("state.redb");
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            VaultStore::open(&vault_dir, vault_id, &mk),
            Err(StoreError::InsecurePermissions { .. })
        ));

        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            VaultStore::open(&vault_dir, vault_id, &mk),
            Err(StoreError::InsecurePermissions { .. })
        ));
    }
}
