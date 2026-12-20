use std::fs::{DirBuilder, Metadata};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use nostr::event::{Event, Kind};
use nostr::key::PublicKey;
use nostr::nips::nip40::Nip40Tag;
use redb::{Database, ReadableTable, TableDefinition};
use thiserror::Error;

/// Default maximum disk budget for `state.redb` (512 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum serialized JSON size accepted for a single Nostr event (8 MiB).
pub const MAX_EVENT_BYTES: u64 = 8 * 1024 * 1024;

const DB_FILENAME: &str = "state.redb";

/// Fixed binary header length stored before raw event JSON in `events`.
/// Layout: version(1) + arrival_seq(8) + created_at(8) + has_exp(1) + expiration(8) + recipient(32) + entry_bytes(8).
const RECORD_HEADER_LEN: usize = 66;
const RECORD_VERSION: u8 = 1;

/// Fixed key/value overhead across `events`, `by_recipient_time`, `by_arrival`, and optional `by_expiry`.
const BASE_INDEX_OVERHEAD_BYTES: u64 = (32 + RECORD_HEADER_LEN as u64) + (48 + 41) + (8 + 32);
const EXPIRY_INDEX_OVERHEAD_BYTES: u64 = 16 + 32;

/// Minimum `max_bytes` below which `redb`'s fixed structural file floor (~1.32 MiB) cannot be shrunk,
/// so budget enforcement applies to tracked logical + index bytes.
const META_NEXT_ARRIVAL_SEQ: &str = "next_arrival_seq";
const META_LOGICAL_BYTES: &str = "logical_bytes";
const META_EVENT_COUNT: &str = "event_count";
const META_EMPTY_DB_BYTES: &str = "empty_db_bytes";

/// Conservative fixed metadata/header reserve for `redb` region header and system tables.
const REDB_FIXED_OVERHEAD_BYTES: u64 = 384 * 1024;

/// Primary event store: `event_id -> header || event_json`.
const EVENTS: TableDefinition<'static, &'static [u8; 32], &'static [u8]> =
    TableDefinition::new("events");

type RecipientTimeKey = (&'static [u8; 32], u64, u64);
type RecipientTimeValue = (&'static [u8; 32], bool, u64);

/// Recipient/time index: `(recipient_pk, created_at_secs, arrival_seq) -> (event_id, has_expiration, expiration_secs)`.
const BY_RECIPIENT_TIME: TableDefinition<'static, RecipientTimeKey, RecipientTimeValue> =
    TableDefinition::new("by_recipient_time");

/// NIP-40 expiry index: `(expiration_secs, arrival_seq) -> event_id`.
const BY_EXPIRY: TableDefinition<'static, (u64, u64), &'static [u8; 32]> =
    TableDefinition::new("by_expiry");

/// FIFO arrival-order index: `arrival_seq -> event_id`.
const BY_ARRIVAL: TableDefinition<'static, u64, &'static [u8; 32]> =
    TableDefinition::new("by_arrival");

/// Durable monotonic counters and tracked byte usage.
const META: TableDefinition<'static, &'static str, u64> = TableDefinition::new("meta");

/// Errors returned by [`Mailbox`] persistence and event policy checks.
#[derive(Debug, Error)]
pub enum RelayError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("database error: {0}")]
    Database(String),

    #[error("invalid Nostr event: {0}")]
    InvalidEvent(String),

    #[error("event size {event_bytes} bytes exceeds limit {max_bytes} bytes")]
    OversizedEvent { event_bytes: u64, max_bytes: u64 },

    #[error("insecure permissions {mode:#o} on {path}")]
    InsecurePermissions { path: PathBuf, mode: u32 },

    #[error("corrupt mailbox record: {0}")]
    CorruptRecord(String),
}

/// Durable `redb`-backed NIP-59 (`kind: 1059`) relay mailbox store.
#[derive(Debug)]
pub struct Mailbox {
    db_path: PathBuf,
    max_bytes: u64,
    empty_db_bytes: u64,
    db: RwLock<Database>,
}

struct StoredRecordMeta {
    arrival_seq: u64,
    created_at: u64,
    expiration: Option<u64>,
    recipient: [u8; 32],
    entry_bytes: u64,
}

impl Mailbox {
    /// Opens or creates a private mailbox store at `<path>/state.redb` capped at `max_bytes`.
    pub fn open(path: &Path, max_bytes: u64) -> Result<Self, RelayError> {
        ensure_private_dir(path)?;
        let db_path = path.join(DB_FILENAME);
        let pre_existing = check_existing_db_file(&db_path)?;
        let mut db = Database::create(&db_path).map_err(db_err)?;
        enforce_private_db_permissions(&db_path, pre_existing)?;
        let persisted_empty_bytes = init_tables(&db)?;

        let empty_db_bytes = match persisted_empty_bytes {
            Some(bytes) => bytes,
            None => {
                let _ = db.compact().map_err(db_err)?;
                let measured = std::fs::metadata(&db_path)?.len();
                save_empty_db_bytes(&db, measured)?;
                measured
            }
        };
        let file_len = std::fs::metadata(&db_path)?.len();

        let mailbox = Self {
            db_path,
            max_bytes,
            empty_db_bytes,
            db: RwLock::new(db),
        };

        // If reopened with a tighter disk cap than current file size, enforce the cap immediately.
        if mailbox.enforce_disk_cap() && file_len > max_bytes {
            mailbox.enforce_disk_budget()?;
        }

        Ok(mailbox)
    }

    /// Returns the filesystem path to `state.redb`.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the configured maximum storage budget in bytes.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the tracked logical + index byte usage of stored events.
    pub fn stored_bytes(&self) -> Result<u64, RelayError> {
        let db = self.db.read().map_err(|_| lock_err())?;
        let read_txn = db.begin_read().map_err(db_err)?;
        let meta = read_txn.open_table(META).map_err(db_err)?;
        read_meta_u64(&meta, META_LOGICAL_BYTES)
    }

    /// Returns the number of stored events.
    pub fn len(&self) -> Result<u64, RelayError> {
        let db = self.db.read().map_err(|_| lock_err())?;
        let read_txn = db.begin_read().map_err(db_err)?;
        let meta = read_txn.open_table(META).map_err(db_err)?;
        read_meta_u64(&meta, META_EVENT_COUNT)
    }

    /// Returns `true` if no events are currently stored.
    pub fn is_empty(&self) -> Result<bool, RelayError> {
        Ok(self.len()? == 0)
    }

    /// Returns the current on-disk size of `state.redb` in bytes.
    pub fn disk_bytes(&self) -> Result<u64, RelayError> {
        Ok(std::fs::metadata(&self.db_path)?.len())
    }

    /// Validates and persists a NIP-59 Gift Wrap (`kind: 1059`) event.
    ///
    /// Returns `Ok(true)` if newly stored, or `Ok(false)` if an event with the same
    /// `event.id` was already stored (idempotent duplicate).
    pub fn accept(&self, event: Event, now: u64) -> Result<bool, RelayError> {
        if event.kind != Kind::GiftWrap {
            return Err(RelayError::InvalidEvent(format!(
                "expected kind 1059 (GiftWrap), got {}",
                event.kind.as_u16()
            )));
        }

        event
            .verify()
            .map_err(|_| RelayError::InvalidEvent("invalid event id or signature".into()))?;

        let recipient = extract_single_recipient(&event)?;
        let expiration = extract_expiration(&event, now)?;

        let event_json = event.as_json();
        let json_bytes = event_json.as_bytes();
        let json_len = u64::try_from(json_bytes.len()).map_err(|_| RelayError::OversizedEvent {
            event_bytes: u64::MAX,
            max_bytes: MAX_EVENT_BYTES,
        })?;
        if json_len > MAX_EVENT_BYTES {
            return Err(RelayError::OversizedEvent {
                event_bytes: json_len,
                max_bytes: MAX_EVENT_BYTES,
            });
        }

        let entry_bytes = compute_entry_bytes(json_len, expiration.is_some())?;
        let usable_cap = self.usable_data_cap();
        if entry_bytes > usable_cap {
            return Err(RelayError::OversizedEvent {
                event_bytes: entry_bytes,
                max_bytes: usable_cap,
            });
        }

        let event_id = event.id.to_bytes();
        let created_at = event.created_at.as_secs();

        {
            let db = self.db.read().map_err(|_| lock_err())?;

            // Fast idempotency check before opening a write transaction.
            {
                let read_txn = db.begin_read().map_err(db_err)?;
                let events_tbl = read_txn.open_table(EVENTS).map_err(db_err)?;
                if events_tbl.get(&event_id).map_err(db_err)?.is_some() {
                    return Ok(false);
                }
            }

            let write_txn = db.begin_write().map_err(db_err)?;
            {
                let mut events_tbl = write_txn.open_table(EVENTS).map_err(db_err)?;
                if events_tbl.get(&event_id).map_err(db_err)?.is_some() {
                    drop(events_tbl);
                    write_txn.abort().map_err(db_err)?;
                    return Ok(false);
                }

                let mut by_recipient_tbl =
                    write_txn.open_table(BY_RECIPIENT_TIME).map_err(db_err)?;
                let mut by_expiry_tbl = write_txn.open_table(BY_EXPIRY).map_err(db_err)?;
                let mut by_arrival_tbl = write_txn.open_table(BY_ARRIVAL).map_err(db_err)?;
                let mut meta_tbl = write_txn.open_table(META).map_err(db_err)?;

                let mut logical_bytes = read_meta_u64(&meta_tbl, META_LOGICAL_BYTES)?;
                let mut event_count = read_meta_u64(&meta_tbl, META_EVENT_COUNT)?;
                let arrival_seq = read_meta_u64(&meta_tbl, META_NEXT_ARRIVAL_SEQ)?;

                // Evict oldest arrivals (FIFO by arrival_seq) until the new entry fits within budget.
                while logical_bytes.saturating_add(entry_bytes) > usable_cap {
                    let Some(oldest_seq) = first_arrival_seq(&by_arrival_tbl)? else {
                        break;
                    };
                    let evicted_bytes = remove_by_arrival_seq(
                        oldest_seq,
                        &mut events_tbl,
                        &mut by_recipient_tbl,
                        &mut by_expiry_tbl,
                        &mut by_arrival_tbl,
                    )?;
                    logical_bytes = logical_bytes.saturating_sub(evicted_bytes);
                    event_count = event_count.saturating_sub(1);
                }

                let record_bytes = encode_record(
                    arrival_seq,
                    created_at,
                    expiration,
                    recipient,
                    entry_bytes,
                    json_bytes,
                );
                events_tbl
                    .insert(&event_id, record_bytes.as_slice())
                    .map_err(db_err)?;
                by_recipient_tbl
                    .insert(
                        (&recipient, created_at, arrival_seq),
                        (&event_id, expiration.is_some(), expiration.unwrap_or(0)),
                    )
                    .map_err(db_err)?;
                if let Some(exp) = expiration {
                    by_expiry_tbl
                        .insert((exp, arrival_seq), &event_id)
                        .map_err(db_err)?;
                }
                by_arrival_tbl
                    .insert(arrival_seq, &event_id)
                    .map_err(db_err)?;

                let next_seq = arrival_seq
                    .checked_add(1)
                    .ok_or_else(|| RelayError::Database("arrival sequence overflow".into()))?;
                logical_bytes = logical_bytes.saturating_add(entry_bytes);
                event_count = event_count.saturating_add(1);

                meta_tbl
                    .insert(META_NEXT_ARRIVAL_SEQ, next_seq)
                    .map_err(db_err)?;
                meta_tbl
                    .insert(META_LOGICAL_BYTES, logical_bytes)
                    .map_err(db_err)?;
                meta_tbl
                    .insert(META_EVENT_COUNT, event_count)
                    .map_err(db_err)?;
            }
            write_txn.commit().map_err(db_err)?;
        }

        if self.enforce_disk_cap() && self.disk_bytes()? > self.max_bytes {
            self.enforce_disk_budget()?;
        }

        Ok(true)
    }

    /// Queries stored non-expired events addressed to `recipient` with `created_at >= since`,
    /// ordered deterministically by `(created_at ASC, arrival_seq ASC)`.
    pub fn query(
        &self,
        recipient: [u8; 32],
        since: u64,
        now: u64,
    ) -> Result<Vec<Event>, RelayError> {
        let db = self.db.read().map_err(|_| lock_err())?;
        let read_txn = db.begin_read().map_err(db_err)?;
        let by_recipient_tbl = read_txn.open_table(BY_RECIPIENT_TIME).map_err(db_err)?;
        let events_tbl = read_txn.open_table(EVENTS).map_err(db_err)?;

        let start = (&recipient, since, 0_u64);
        let end = (&recipient, u64::MAX, u64::MAX);

        let mut results = Vec::new();
        for entry in by_recipient_tbl.range(start..=end).map_err(db_err)? {
            let (_key, val) = entry.map_err(db_err)?;
            let (event_id_ref, has_exp, exp_secs) = val.value();
            if has_exp && exp_secs <= now {
                continue;
            }
            let record_guard = events_tbl
                .get(event_id_ref)
                .map_err(db_err)?
                .ok_or_else(|| {
                    RelayError::CorruptRecord("missing primary event record for index entry".into())
                })?;
            let event = decode_record_event(record_guard.value())?;
            results.push(event);
        }

        Ok(results)
    }

    /// Prunes all events with NIP-40 `expiration <= now` across all tables and returns the count removed.
    pub fn prune(&self, now: u64) -> Result<usize, RelayError> {
        let mut pruned_count = 0_usize;
        {
            let db = self.db.read().map_err(|_| lock_err())?;
            let write_txn = db.begin_write().map_err(db_err)?;
            {
                let mut events_tbl = write_txn.open_table(EVENTS).map_err(db_err)?;
                let mut by_recipient_tbl =
                    write_txn.open_table(BY_RECIPIENT_TIME).map_err(db_err)?;
                let mut by_expiry_tbl = write_txn.open_table(BY_EXPIRY).map_err(db_err)?;
                let mut by_arrival_tbl = write_txn.open_table(BY_ARRIVAL).map_err(db_err)?;
                let mut meta_tbl = write_txn.open_table(META).map_err(db_err)?;

                let mut expired_keys = Vec::new();
                for entry in by_expiry_tbl
                    .range((0_u64, 0_u64)..=(now, u64::MAX))
                    .map_err(db_err)?
                {
                    let (key, val) = entry.map_err(db_err)?;
                    expired_keys.push((key.value(), *val.value()));
                }

                if !expired_keys.is_empty() {
                    let mut logical_bytes = read_meta_u64(&meta_tbl, META_LOGICAL_BYTES)?;
                    let mut event_count = read_meta_u64(&meta_tbl, META_EVENT_COUNT)?;

                    for ((exp_secs, seq), event_id) in expired_keys {
                        let _ = by_expiry_tbl.remove((exp_secs, seq)).map_err(db_err)?;
                        let Some(removed_guard) = events_tbl.remove(&event_id).map_err(db_err)?
                        else {
                            return Err(RelayError::CorruptRecord(
                                "expiry index points to missing event".into(),
                            ));
                        };
                        let meta = decode_record_meta(removed_guard.value())?;
                        let _ = by_recipient_tbl
                            .remove((&meta.recipient, meta.created_at, meta.arrival_seq))
                            .map_err(db_err)?;
                        let _ = by_arrival_tbl.remove(meta.arrival_seq).map_err(db_err)?;

                        logical_bytes = logical_bytes.saturating_sub(meta.entry_bytes);
                        event_count = event_count.saturating_sub(1);
                        pruned_count = pruned_count.saturating_add(1);
                    }

                    meta_tbl
                        .insert(META_LOGICAL_BYTES, logical_bytes)
                        .map_err(db_err)?;
                    meta_tbl
                        .insert(META_EVENT_COUNT, event_count)
                        .map_err(db_err)?;
                }
            }
            write_txn.commit().map_err(db_err)?;
        }

        if pruned_count > 0 && self.enforce_disk_cap() && self.disk_bytes()? > self.max_bytes {
            let mut db = self.db.write().map_err(|_| lock_err())?;
            let _ = db.compact().map_err(db_err)?;
        }

        Ok(pruned_count)
    }

    fn enforce_disk_cap(&self) -> bool {
        self.max_bytes >= self.empty_db_bytes
    }

    /// Returns the usable data budget after reserving conservative `redb` B-tree and metadata overhead.
    fn usable_data_cap(&self) -> u64 {
        if self.enforce_disk_cap() {
            // Reserve fixed region/system header space plus ~50% for B-tree page slack, CoW copies,
            // and redb's power-of-two region growth margin.
            let after_fixed = self.max_bytes.saturating_sub(REDB_FIXED_OVERHEAD_BYTES);
            after_fixed / 2
        } else {
            self.max_bytes
        }
    }

    /// Compacts `state.redb` and, if CoW page growth still pushes the file over `max_bytes`,
    /// evicts oldest entries by arrival sequence in batches and compacts until within budget.
    fn enforce_disk_budget(&self) -> Result<(), RelayError> {
        let mut db = self.db.write().map_err(|_| lock_err())?;
        let _ = db.compact().map_err(db_err)?;

        while std::fs::metadata(&self.db_path)?.len() > self.max_bytes {
            let evicted_any = evict_logical_batch(&db)?;
            if !evicted_any {
                break;
            }
            let _ = db.compact().map_err(db_err)?;
        }

        Ok(())
    }
}

fn evict_logical_batch(db: &Database) -> Result<bool, RelayError> {
    let write_txn = db.begin_write().map_err(db_err)?;
    let mut evicted_any = false;
    {
        let mut events_tbl = write_txn.open_table(EVENTS).map_err(db_err)?;
        let mut by_recipient_tbl = write_txn.open_table(BY_RECIPIENT_TIME).map_err(db_err)?;
        let mut by_expiry_tbl = write_txn.open_table(BY_EXPIRY).map_err(db_err)?;
        let mut by_arrival_tbl = write_txn.open_table(BY_ARRIVAL).map_err(db_err)?;
        let mut meta_tbl = write_txn.open_table(META).map_err(db_err)?;

        let mut logical_bytes = read_meta_u64(&meta_tbl, META_LOGICAL_BYTES)?;
        let mut event_count = read_meta_u64(&meta_tbl, META_EVENT_COUNT)?;
        let target_logical = logical_bytes.saturating_mul(85) / 100;

        while let Some(oldest_seq) = first_arrival_seq(&by_arrival_tbl)? {
            let evicted_bytes = remove_by_arrival_seq(
                oldest_seq,
                &mut events_tbl,
                &mut by_recipient_tbl,
                &mut by_expiry_tbl,
                &mut by_arrival_tbl,
            )?;
            evicted_any = true;
            logical_bytes = logical_bytes.saturating_sub(evicted_bytes);
            event_count = event_count.saturating_sub(1);

            if logical_bytes <= target_logical {
                break;
            }
        }

        if evicted_any {
            meta_tbl
                .insert(META_LOGICAL_BYTES, logical_bytes)
                .map_err(db_err)?;
            meta_tbl
                .insert(META_EVENT_COUNT, event_count)
                .map_err(db_err)?;
        }
    }
    write_txn.commit().map_err(db_err)?;
    Ok(evicted_any)
}

fn first_arrival_seq(
    by_arrival_tbl: &redb::Table<'_, u64, &'static [u8; 32]>,
) -> Result<Option<u64>, RelayError> {
    Ok(by_arrival_tbl
        .first()
        .map_err(db_err)?
        .map(|(k, _)| k.value()))
}

fn remove_by_arrival_seq(
    arrival_seq: u64,
    events_tbl: &mut redb::Table<'_, &'static [u8; 32], &'static [u8]>,
    by_recipient_tbl: &mut redb::Table<'_, RecipientTimeKey, RecipientTimeValue>,
    by_expiry_tbl: &mut redb::Table<'_, (u64, u64), &'static [u8; 32]>,
    by_arrival_tbl: &mut redb::Table<'_, u64, &'static [u8; 32]>,
) -> Result<u64, RelayError> {
    let Some(id_guard) = by_arrival_tbl.remove(arrival_seq).map_err(db_err)? else {
        return Err(RelayError::CorruptRecord(
            "arrival sequence missing during eviction".into(),
        ));
    };
    let event_id = *id_guard.value();
    let Some(record_guard) = events_tbl.remove(&event_id).map_err(db_err)? else {
        return Err(RelayError::CorruptRecord(
            "arrival index points to missing event".into(),
        ));
    };
    let meta = decode_record_meta(record_guard.value())?;
    let _ = by_recipient_tbl
        .remove((&meta.recipient, meta.created_at, meta.arrival_seq))
        .map_err(db_err)?;
    if let Some(exp_secs) = meta.expiration {
        let _ = by_expiry_tbl
            .remove((exp_secs, meta.arrival_seq))
            .map_err(db_err)?;
    }
    Ok(meta.entry_bytes)
}

fn compute_entry_bytes(json_len: u64, has_expiration: bool) -> Result<u64, RelayError> {
    let overhead = if has_expiration {
        BASE_INDEX_OVERHEAD_BYTES + EXPIRY_INDEX_OVERHEAD_BYTES
    } else {
        BASE_INDEX_OVERHEAD_BYTES
    };
    json_len
        .checked_add(overhead)
        .ok_or(RelayError::OversizedEvent {
            event_bytes: u64::MAX,
            max_bytes: MAX_EVENT_BYTES,
        })
}

fn extract_single_recipient(event: &Event) -> Result<[u8; 32], RelayError> {
    let mut p_tags = event.tags.iter().filter(|t| t.kind() == "p");
    let p_tag = p_tags
        .next()
        .ok_or_else(|| RelayError::InvalidEvent("missing recipient p tag".into()))?;
    if p_tags.next().is_some() {
        return Err(RelayError::InvalidEvent(
            "multiple recipient p tags are not permitted".into(),
        ));
    }
    let hex_pk = p_tag
        .content()
        .ok_or_else(|| RelayError::InvalidEvent("empty recipient p tag".into()))?;
    if hex_pk.len() != 64 {
        return Err(RelayError::InvalidEvent(
            "recipient p tag must be 32-byte hex".into(),
        ));
    }
    let pk = PublicKey::from_hex(hex_pk)
        .map_err(|_| RelayError::InvalidEvent("invalid recipient p tag hex".into()))?;
    pk.xonly().map_err(|_| {
        RelayError::InvalidEvent("recipient p tag is not a valid secp256k1 x-only pubkey".into())
    })?;
    Ok(pk.to_bytes())
}

fn extract_expiration(event: &Event, now: u64) -> Result<Option<u64>, RelayError> {
    let mut exp_tags = event.tags.iter().filter(|t| t.kind() == "expiration");
    let Some(exp_tag) = exp_tags.next() else {
        return Ok(None);
    };
    if exp_tags.next().is_some() {
        return Err(RelayError::InvalidEvent(
            "multiple NIP-40 expiration tags are not permitted".into(),
        ));
    }
    let slice = exp_tag.as_slice();
    if slice.len() != 2 {
        return Err(RelayError::InvalidEvent(
            "malformed NIP-40 expiration tag".into(),
        ));
    }
    let raw_ts = slice[1].as_str();
    if raw_ts.is_empty() || !raw_ts.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RelayError::InvalidEvent(
            "malformed NIP-40 expiration timestamp".into(),
        ));
    }
    let Nip40Tag::Expiration(exp_ts) = Nip40Tag::try_from(exp_tag)
        .map_err(|_| RelayError::InvalidEvent("malformed NIP-40 expiration tag".into()))?;
    let exp_secs = exp_ts.as_secs();
    if exp_secs <= now {
        return Err(RelayError::InvalidEvent(
            "event is already expired (NIP-40)".into(),
        ));
    }
    Ok(Some(exp_secs))
}

fn encode_record(
    arrival_seq: u64,
    created_at: u64,
    expiration: Option<u64>,
    recipient: [u8; 32],
    entry_bytes: u64,
    json_bytes: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(RECORD_HEADER_LEN + json_bytes.len());
    buf.push(RECORD_VERSION);
    buf.extend_from_slice(&arrival_seq.to_be_bytes());
    buf.extend_from_slice(&created_at.to_be_bytes());
    buf.push(u8::from(expiration.is_some()));
    buf.extend_from_slice(&expiration.unwrap_or(0).to_be_bytes());
    buf.extend_from_slice(&recipient);
    buf.extend_from_slice(&entry_bytes.to_be_bytes());
    buf.extend_from_slice(json_bytes);
    buf
}

fn decode_record_meta(bytes: &[u8]) -> Result<StoredRecordMeta, RelayError> {
    if bytes.len() < RECORD_HEADER_LEN {
        return Err(RelayError::CorruptRecord("truncated event record".into()));
    }
    if bytes[0] != RECORD_VERSION {
        return Err(RelayError::CorruptRecord(format!(
            "unsupported record version {}",
            bytes[0]
        )));
    }
    let arrival_seq = u64::from_be_bytes(read_array_8(&bytes[1..9])?);
    let created_at = u64::from_be_bytes(read_array_8(&bytes[9..17])?);
    let has_exp = bytes[17] != 0;
    let exp_val = u64::from_be_bytes(read_array_8(&bytes[18..26])?);
    let recipient: [u8; 32] = bytes[26..58]
        .try_into()
        .map_err(|_| RelayError::CorruptRecord("invalid recipient slice".into()))?;
    let entry_bytes = u64::from_be_bytes(read_array_8(&bytes[58..66])?);
    Ok(StoredRecordMeta {
        arrival_seq,
        created_at,
        expiration: if has_exp { Some(exp_val) } else { None },
        recipient,
        entry_bytes,
    })
}

fn decode_record_event(bytes: &[u8]) -> Result<Event, RelayError> {
    if bytes.len() < RECORD_HEADER_LEN {
        return Err(RelayError::CorruptRecord("truncated event record".into()));
    }
    if bytes[0] != RECORD_VERSION {
        return Err(RelayError::CorruptRecord(format!(
            "unsupported record version {}",
            bytes[0]
        )));
    }
    let json_str = std::str::from_utf8(&bytes[RECORD_HEADER_LEN..])
        .map_err(|_| RelayError::CorruptRecord("non-utf8 event payload".into()))?;
    Event::from_json(json_str)
        .map_err(|e| RelayError::CorruptRecord(format!("invalid stored event JSON: {e}")))
}

fn read_array_8(slice: &[u8]) -> Result<[u8; 8], RelayError> {
    slice
        .try_into()
        .map_err(|_| RelayError::CorruptRecord("invalid 8-byte integer slice".into()))
}

fn init_tables(db: &Database) -> Result<Option<u64>, RelayError> {
    let write_txn = db.begin_write().map_err(db_err)?;
    let empty_db_bytes = {
        let _ = write_txn.open_table(EVENTS).map_err(db_err)?;
        let _ = write_txn.open_table(BY_RECIPIENT_TIME).map_err(db_err)?;
        let _ = write_txn.open_table(BY_EXPIRY).map_err(db_err)?;
        let by_arrival_tbl = write_txn.open_table(BY_ARRIVAL).map_err(db_err)?;
        let mut meta_tbl = write_txn.open_table(META).map_err(db_err)?;

        if meta_tbl
            .get(META_NEXT_ARRIVAL_SEQ)
            .map_err(db_err)?
            .is_none()
        {
            let initial_next = by_arrival_tbl
                .last()
                .map_err(db_err)?
                .map(|(k, _)| k.value().saturating_add(1))
                .unwrap_or(1);
            meta_tbl
                .insert(META_NEXT_ARRIVAL_SEQ, initial_next)
                .map_err(db_err)?;
        }
        if meta_tbl.get(META_LOGICAL_BYTES).map_err(db_err)?.is_none() {
            meta_tbl.insert(META_LOGICAL_BYTES, 0_u64).map_err(db_err)?;
        }
        if meta_tbl.get(META_EVENT_COUNT).map_err(db_err)?.is_none() {
            meta_tbl.insert(META_EVENT_COUNT, 0_u64).map_err(db_err)?;
        }
        meta_tbl
            .get(META_EMPTY_DB_BYTES)
            .map_err(db_err)?
            .map(|guard| guard.value())
    };
    write_txn.commit().map_err(db_err)?;
    Ok(empty_db_bytes)
}

fn save_empty_db_bytes(db: &Database, empty_db_bytes: u64) -> Result<(), RelayError> {
    let write_txn = db.begin_write().map_err(db_err)?;
    {
        let mut meta_tbl = write_txn.open_table(META).map_err(db_err)?;
        meta_tbl
            .insert(META_EMPTY_DB_BYTES, empty_db_bytes)
            .map_err(db_err)?;
    }
    write_txn.commit().map_err(db_err)?;
    Ok(())
}

fn read_meta_u64(table: &impl ReadableTable<&'static str, u64>, key: &str) -> Result<u64, RelayError> {
    table
        .get(key)
        .map_err(db_err)?
        .map(|guard| guard.value())
        .ok_or_else(|| RelayError::CorruptRecord(format!("missing meta key '{key}'")))
}

fn ensure_private_dir(path: &Path) -> Result<(), RelayError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("expected real directory at {}", path.display()),
                )
                .into());
            }
            check_private_mode(path, &meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            }
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("expected directory at {}", path.display()),
                )
                .into());
            }
            check_private_mode(path, &meta)
        }
        Err(e) => Err(RelayError::Io(e)),
    }
}

fn check_existing_db_file(db_path: &Path) -> Result<bool, RelayError> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("expected regular database file at {}", db_path.display()),
                )
                .into());
            }
            check_private_mode(db_path, &meta)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(RelayError::Io(e)),
    }
}

fn enforce_private_db_permissions(db_path: &Path, pre_existing: bool) -> Result<(), RelayError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !pre_existing {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let meta = std::fs::symlink_metadata(db_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("expected regular database file at {}", db_path.display()),
            )
            .into());
        }
        check_private_mode(db_path, &meta)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (db_path, pre_existing);
    }
    Ok(())
}

fn check_private_mode(path: &Path, meta: &Metadata) -> Result<(), RelayError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(RelayError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, meta);
    }
    Ok(())
}

fn db_err(err: impl std::fmt::Display) -> RelayError {
    RelayError::Database(err.to_string())
}

fn lock_err() -> RelayError {
    RelayError::Database("mailbox database lock poisoned".into())
}
