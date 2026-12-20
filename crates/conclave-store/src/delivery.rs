//! Offline delivery shares the coordinator's write transaction, never the relay outbox.

use std::fmt;

use conclave_core::types::MsgId;
use redb::{ReadableTable, Table, TableHandle, WriteTransaction};
use serde::{Deserialize, Serialize};

use super::{VaultStore, db_err, encode_cbor, pair_aad_key};
use crate::error::StoreError;
use crate::schema::{DELIVERY_FRAMES, DELIVERY_INDEX, DELIVERY_USAGE};

type Id = [u8; 32];
const QUOTA: u64 = 64 * 1024 * 1024;
// CVMSG v1 includes a 40-byte header, 32-byte checksum and u32 length per frame.
const BUNDLE_PAYLOAD: u64 = 8 * 1024 * 1024 - 72;
const LENGTH_BYTES: u64 = 4;
const MAX_FRAMES: usize = 256;

/// Ordered mutations within a transition. Peer and origin are signing keys.
/// The coordinator verifies identity, routing and receipts before issuing mutations.
#[derive(Clone, PartialEq, Eq)]
pub enum DeliveryOp {
    /// Preserve the first sealed representation for this destination.
    Retain {
        peer: Id,
        msg_id: MsgId,
        sealed_frame: Vec<u8>,
    },
    /// A verified receipt from this peer covers this original message ID.
    Release { peer: Id, msg_id: MsgId },
    /// Local destination, with identity derived from ciphertext until authenticated.
    Defer { peer: Id, sealed_frame: Vec<u8> },
    /// Remove the deferred copy by BLAKE3(sealed_frame) in the acceptance batch.
    Applied { peer: Id, digest: Id },
    /// Group traffic only, before the roster determines destinations.
    Bootstrap {
        origin: Id,
        msg_id: MsgId,
        sealed_frame: Vec<u8>,
    },
    /// At roster pinning, fan out all bootstrap frames to the required file peers.
    /// An empty set finishes online-only setup.
    RouteBootstrap { peers: Vec<Id> },
    /// Commit a worst-case byte allowance before an irreversible effect.
    Reserve { effect_id: Id, bytes: u64 },
    /// Consume the allowance before Retain in the completion batch, or cancel it.
    Unreserve { effect_id: Id },
}

impl fmt::Debug for DeliveryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveryOp([REDACTED])")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Identity {
    Export { peer: Id, msg_id: MsgId },
    Import { peer: Id, digest: Id },
    Group { origin: Id, msg_id: MsgId },
    Reservation { effect_id: Id },
}

#[derive(Serialize, Deserialize)]
struct Entry {
    identity: Identity,
    seq: u64,
    bytes: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Usage {
    last_seq: u64,
    bytes: u64,
}

type DeliveryTable<'a> = Table<'a, &'static Id, &'static [u8]>;

struct DeliveryWrite<'a> {
    store: &'a VaultStore,
    index: DeliveryTable<'a>,
    frames: DeliveryTable<'a>,
    usage: Usage,
}

/// Outcomes in the submitted bundle, excluding retries of earlier imports.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub applied: usize,
    pub duplicate: usize,
    pub deferred: usize,
    pub rejected: usize,
}

// Usage totals are stored at key 0. Key 1 is informational only.
const LAST_IMPORT: u8 = 1;

impl VaultStore {
    /// Record the outcome of the last completed bundle, after per-frame commits.
    pub fn record_import(&self, at_ms: u64, report: ImportReport) -> Result<(), StoreError> {
        let blob = self.seal_value(DELIVERY_USAGE.name(), &[LAST_IMPORT], &(at_ms, report))?;
        let txn = self.db.begin_write().map_err(db_err)?;
        txn.open_table(DELIVERY_USAGE)
            .map_err(db_err)?
            .insert(&LAST_IMPORT, blob.as_slice())
            .map_err(db_err)?;
        txn.commit().map_err(db_err)
    }

    pub fn last_import(&self) -> Result<Option<(u64, ImportReport)>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(DELIVERY_USAGE).map_err(db_err)?;
        table
            .get(&LAST_IMPORT)
            .map_err(db_err)?
            .map(|blob| self.open_value(DELIVERY_USAGE.name(), &[LAST_IMPORT], blob.value()))
            .transpose()
    }

    /// Count all exportable frames in one index scan, without decrypting payloads.
    /// Before pinning, the all-zero destination denotes the shared bootstrap queue.
    pub fn pending_counts(&self) -> Result<std::collections::BTreeMap<Id, usize>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let index = txn.open_table(DELIVERY_INDEX).map_err(db_err)?;
        let mut counts = std::collections::BTreeMap::new();
        for entry in self.delivery_entries(&index, |_| true)? {
            let dest = match entry.identity {
                Identity::Export { peer, .. } => peer,
                Identity::Group { .. } => [0; 32],
                _ => continue,
            };
            *counts.entry(dest).or_default() += 1;
        }
        Ok(counts)
    }

    /// Return up to `limit` whole sealed frames in insertion order, fitting one
    /// binary CVMSG bundle. Reads never consume frames. Before roster pinning,
    /// include group originals from every origin except the requested peer.
    pub fn pending_for(&self, peer: Id, limit: usize) -> Result<Vec<Vec<u8>>, StoreError> {
        self.delivery_frames(
            |identity| match identity {
                Identity::Export { peer: dest, .. } => dest == peer,
                Identity::Group { origin, .. } => origin != peer,
                _ => false,
            },
            limit.min(MAX_FRAMES),
            BUNDLE_PAYLOAD,
            LENGTH_BYTES,
        )
    }

    /// Retry local ciphertext in insertion order, including frames beyond an
    /// earlier blocked round. Total deferred bytes cannot exceed the vault quota.
    pub fn deferred_for(&self, peer: Id) -> Result<Vec<Vec<u8>>, StoreError> {
        self.delivery_frames(
            |identity| matches!(identity, Identity::Import { peer: dest, .. } if dest == peer),
            usize::MAX,
            QUOTA,
            0,
        )
    }

    fn delivery_frames(
        &self,
        select: impl Fn(Identity) -> bool,
        limit: usize,
        mut remaining: u64,
        overhead: u64,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let index = txn.open_table(DELIVERY_INDEX).map_err(db_err)?;
        let frames = txn.open_table(DELIVERY_FRAMES).map_err(db_err)?;
        let mut result = Vec::new();
        for entry in self
            .delivery_entries(&index, select)?
            .into_iter()
            .take(limit)
        {
            let size = entry
                .bytes
                .checked_add(overhead)
                .ok_or(StoreError::InvalidKeyOrCorrupt)?;
            let Some(left) = remaining.checked_sub(size) else {
                if result.is_empty() {
                    return Err(StoreError::DeliveryFrameTooLarge);
                }
                break;
            };
            result.push(self.delivery_frame(&frames, &entry)?);
            remaining = left;
        }
        Ok(result)
    }

    fn delivery_key(&self, identity: Identity) -> Result<Id, StoreError> {
        Ok(self
            .cipher
            .blind_index("conclave.delivery-key.v1", &encode_cbor(&identity)?))
    }

    fn delivery_entries(
        &self,
        index: &impl ReadableTable<&'static Id, &'static [u8]>,
        select: impl Fn(Identity) -> bool,
    ) -> Result<Vec<Entry>, StoreError> {
        let mut entries = Vec::new();
        for row in index.iter().map_err(db_err)? {
            let (key, blob) = row.map_err(db_err)?;
            let entry: Entry = self.open_value(DELIVERY_INDEX.name(), key.value(), blob.value())?;
            if self.delivery_key(entry.identity)? != *key.value() {
                return Err(StoreError::InvalidKeyOrCorrupt);
            }
            if select(entry.identity) {
                entries.push(entry);
            }
        }
        entries.sort_unstable_by_key(|entry| entry.seq);
        Ok(entries)
    }

    fn delivery_frame(
        &self,
        frames: &impl ReadableTable<&'static Id, &'static [u8]>,
        entry: &Entry,
    ) -> Result<Vec<u8>, StoreError> {
        let key = self.delivery_key(entry.identity)?;
        let blob = frames
            .get(&key)
            .map_err(db_err)?
            .ok_or(StoreError::InvalidKeyOrCorrupt)?;
        let frame = self.cipher.decrypt(
            DELIVERY_FRAMES.name(),
            &pair_aad_key(entry.seq, &key),
            blob.value(),
        )?;
        if u64::try_from(frame.len()) != Ok(entry.bytes) {
            return Err(StoreError::InvalidKeyOrCorrupt);
        }
        Ok(frame)
    }

    pub(super) fn apply_delivery(
        &self,
        txn: &WriteTransaction,
        ops: &[DeliveryOp],
    ) -> Result<(), StoreError> {
        let mut totals = txn.open_table(DELIVERY_USAGE).map_err(db_err)?;
        let index = txn.open_table(DELIVERY_INDEX).map_err(db_err)?;
        let frames = txn.open_table(DELIVERY_FRAMES).map_err(db_err)?;
        let usage = match totals.get(&0).map_err(db_err)? {
            Some(blob) => self.open_value(DELIVERY_USAGE.name(), &[0], blob.value())?,
            None if index.first().map_err(db_err)?.is_none()
                && frames.first().map_err(db_err)?.is_none() =>
            {
                Usage::default()
            }
            None => return Err(StoreError::InvalidKeyOrCorrupt),
        };
        let mut batch = DeliveryWrite {
            store: self,
            index,
            frames,
            usage,
        };
        for op in ops {
            batch.apply(op)?;
        }
        let blob = self.seal_value(DELIVERY_USAGE.name(), &[0], &batch.usage)?;
        totals.insert(&0, blob.as_slice()).map_err(db_err)?;
        Ok(())
    }
}

impl DeliveryWrite<'_> {
    fn apply(&mut self, op: &DeliveryOp) -> Result<(), StoreError> {
        match *op {
            DeliveryOp::Retain {
                peer,
                msg_id,
                ref sealed_frame,
            } => self.insert_frame(Identity::Export { peer, msg_id }, sealed_frame, None),
            DeliveryOp::Defer {
                peer,
                ref sealed_frame,
            } => {
                let digest = *blake3::hash(sealed_frame).as_bytes();
                self.insert_frame(Identity::Import { peer, digest }, sealed_frame, None)
            }
            DeliveryOp::Bootstrap {
                origin,
                msg_id,
                ref sealed_frame,
            } => self.insert_frame(Identity::Group { origin, msg_id }, sealed_frame, None),
            DeliveryOp::Release { peer, msg_id } => self.remove(Identity::Export { peer, msg_id }),
            DeliveryOp::Applied { peer, digest } => self.remove(Identity::Import { peer, digest }),
            DeliveryOp::Reserve { effect_id, bytes } => {
                self.insert(Identity::Reservation { effect_id }, bytes, None, None)
            }
            DeliveryOp::Unreserve { effect_id } => self.remove(Identity::Reservation { effect_id }),
            DeliveryOp::RouteBootstrap { ref peers } => {
                let entries = self
                    .store
                    .delivery_entries(&self.index, |id| matches!(id, Identity::Group { .. }))?;
                for entry in entries {
                    let Identity::Group { origin, msg_id } = entry.identity else {
                        continue;
                    };
                    let frame = self.store.delivery_frame(&self.frames, &entry)?;
                    self.remove(entry.identity)?;
                    for &peer in peers {
                        if peer != origin {
                            self.insert_frame(
                                Identity::Export { peer, msg_id },
                                &frame,
                                Some(entry.seq),
                            )?;
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn insert_frame(
        &mut self,
        identity: Identity,
        frame: &[u8],
        seq: Option<u64>,
    ) -> Result<(), StoreError> {
        let len = u64::try_from(frame.len()).map_err(|_| StoreError::DeliveryFrameTooLarge)?;
        if len > BUNDLE_PAYLOAD - LENGTH_BYTES {
            return Err(StoreError::DeliveryFrameTooLarge);
        }
        self.insert(identity, len, Some(frame), seq)
    }

    fn insert(
        &mut self,
        identity: Identity,
        bytes: u64,
        frame: Option<&[u8]>,
        seq: Option<u64>,
    ) -> Result<(), StoreError> {
        if bytes == 0 {
            return Err(StoreError::Serialization("empty delivery item".into()));
        }
        let key = self.store.delivery_key(identity)?;
        if let Some(blob) = self.index.get(&key).map_err(db_err)? {
            let entry: Entry = self
                .store
                .open_value(DELIVERY_INDEX.name(), &key, blob.value())?;
            if entry.identity != identity {
                return Err(StoreError::InvalidKeyOrCorrupt);
            }
            if frame.is_none() && entry.bytes != bytes {
                return Err(StoreError::Database(
                    "delivery reservation size changed".into(),
                ));
            }
            return Ok(());
        }
        self.usage.bytes = self
            .usage
            .bytes
            .checked_add(bytes)
            .filter(|&n| n <= QUOTA)
            .ok_or(StoreError::DeliveryQuota)?;
        let seq = match seq {
            Some(seq) => seq,
            None => {
                self.usage.last_seq = self
                    .usage
                    .last_seq
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Database("delivery sequence overflow".into()))?;
                self.usage.last_seq
            }
        };
        let entry = Entry {
            identity,
            seq,
            bytes,
        };
        let blob = self.store.seal_value(DELIVERY_INDEX.name(), &key, &entry)?;
        self.index.insert(&key, blob.as_slice()).map_err(db_err)?;
        if let Some(frame) = frame {
            let blob = self.store.cipher.encrypt(
                DELIVERY_FRAMES.name(),
                &pair_aad_key(seq, &key),
                frame,
            )?;
            self.frames.insert(&key, blob.as_slice()).map_err(db_err)?;
        }
        Ok(())
    }

    fn remove(&mut self, identity: Identity) -> Result<(), StoreError> {
        let key = self.store.delivery_key(identity)?;
        let Some(blob) = self.index.remove(&key).map_err(db_err)? else {
            return Ok(());
        };
        let entry: Entry = self
            .store
            .open_value(DELIVERY_INDEX.name(), &key, blob.value())?;
        if entry.identity != identity {
            return Err(StoreError::InvalidKeyOrCorrupt);
        }
        if !matches!(identity, Identity::Reservation { .. }) {
            self.frames
                .remove(&key)
                .map_err(db_err)?
                .ok_or(StoreError::InvalidKeyOrCorrupt)?;
        }
        self.usage.bytes = self
            .usage
            .bytes
            .checked_sub(entry.bytes)
            .ok_or(StoreError::InvalidKeyOrCorrupt)?;
        Ok(())
    }
}
