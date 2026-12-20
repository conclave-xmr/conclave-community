use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nostr::event::{Event, Kind};
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::message::{ClientMessage, RelayMessage, SubscriptionId};
use nostr::types::Timestamp;
use rand::Rng as _;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::{mpsc, watch};
use url::Url;

use crate::chunks::{Assembler, BUNDLE_EXPIRY_SECS, open_chunk};
use crate::giftwrap::{GIFT_WRAP_KIND, Gift, MailboxKeys};
use crate::tor::TorDialer;
use crate::traits::{InboundEnvelope, MailboxSubscription, TransportError};

/// Safety lookback margin subtracted from durable EOSE timestamps (50 hours in seconds).
pub const WATERMARK_LOOKBACK_SECS: u64 = 180_000;

/// Default bounded capacity for [`crate::traits::InboundStream`].
pub const DEFAULT_INBOUND_CHANNEL_CAPACITY: usize = 256;

/// Default bounded capacity for the [`RelayEvent`] control stream.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Maximum number of completed outer event IDs retained in the pre-decryption dedup cache.
const MAX_OUTER_DEDUP_ENTRIES: usize = 16_384;

/// Maximum number of completed bundle keys retained in memory for duplicate chunk suppression.
const MAX_COMPLETED_BUNDLES_TRACKED: usize = 4_096;

/// Control-plane event emitted by [`crate::nostr_mailbox::NostrTransport`] subscriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEvent {
    /// Relay completed stored-event replay (`EOSE`) for `mailbox_pk` at `received_at_unix_secs`.
    Eose {
        relay: String,
        mailbox_pk: [u8; 32],
        received_at_unix_secs: u64,
        /// `Some(received_at_unix_secs)` when no incomplete chunk bundles remain for `mailbox_pk`;
        /// `None` when an incomplete bundle is still open and durable advancement must wait.
        safe_cursor_unix_secs: Option<u64>,
    },
    /// Relay WebSocket connection disconnected and will reconnect with exponential backoff.
    Disconnected {
        relay: String,
        reason: String,
    },
    /// Relay WebSocket connection re-established after a prior disconnection.
    Reconnected {
        relay: String,
    },
}

/// Newly unlocked durable watermark for a `(relay, mailbox_pk)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatermarkUpdate {
    pub relay: String,
    pub mailbox_pk: [u8; 32],
    pub watermark_unix_secs: u64,
}

/// Result of acknowledging that an emitted [`InboundEnvelope`] was durably committed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommitOutcome {
    /// All outer Nostr event IDs (chunks) belonging to the completed bundle.
    pub completed_outer_ids: Vec<[u8; 32]>,
    /// Any `(relay, mailbox_pk)` watermarks newly eligible for durable persistence.
    pub advanced_watermarks: Vec<WatermarkUpdate>,
}

/// Computes the Nostr `REQ` `since` filter value using saturating 50-hour (`180_000` s) subtraction.
pub fn catchup_since_unix_secs(last_eose_real_unix_secs: u64) -> u64 {
    last_eose_real_unix_secs.saturating_sub(WATERMARK_LOOKBACK_SECS)
}

/// Builds a NIP-01 `kind: 1059` `#p` subscription filter starting at `since - 50h`.
pub fn build_mailbox_filter(
    mailbox_pk: [u8; 32],
    last_eose_real_unix_secs: u64,
) -> Result<Filter, TransportError> {
    let pk = PublicKey::from_byte_array(mailbox_pk);
    pk.xonly().map_err(|_| {
        TransportError::InvalidEnvelope("subscription mailbox_pk is not valid secp256k1".into())
    })?;
    let since = catchup_since_unix_secs(last_eose_real_unix_secs);
    Ok(Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(pk)
        .since(Timestamp::from_secs(since)))
}

/// Computes jittered exponential reconnect backoff starting at `base_ms` and capped at `max_ms`
/// (plus up to 25% positive jitter).
pub fn compute_reconnect_delay(base_ms: u64, max_ms: u64, attempt: u32) -> Duration {
    let mut rng = OsRng;
    compute_reconnect_delay_with_rng(base_ms, max_ms, attempt, &mut rng)
}

/// Deterministic RNG-parameterized variant of [`compute_reconnect_delay`].
pub fn compute_reconnect_delay_with_rng(
    base_ms: u64,
    max_ms: u64,
    attempt: u32,
    rng: &mut impl RngCore,
) -> Duration {
    let effective_base = base_ms.max(1);
    let effective_max = max_ms.max(effective_base);
    let shift = attempt.min(30);
    let exp_ms = effective_base
        .saturating_mul(1u64 << shift)
        .min(effective_max);
    let jitter_span = exp_ms / 4;
    let jitter_ms = if jitter_span == 0 {
        0
    } else {
        rng.gen_range(0..=jitter_span)
    };
    Duration::from_millis(exp_ms.saturating_add(jitter_ms))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BundleRef {
    recipient: [u8; 32],
    bundle_id: [u8; 32],
}

#[derive(Debug)]
struct PendingBundleOuter {
    created_at: u64,
    outer_ids: Vec<[u8; 32]>,
}

#[derive(Debug)]
struct PendingWatermark {
    relay: String,
    mailbox_pk: [u8; 32],
    candidate_unix_secs: u64,
    required_committed_seq: u64,
    blocking_bundles: HashSet<[u8; 32]>,
}

type DeliveryKey = ([u8; 32], [u8; 32]);

#[derive(Debug, Default)]
struct CoordinatorState {
    keyring: HashMap<[u8; 32], MailboxKeys>,
    assembler: Assembler,
    /// Outer event IDs from completed bundles (or seeded from durable storage after restart).
    completed_seen_outer: HashSet<[u8; 32]>,
    completed_seen_order: VecDeque<[u8; 32]>,
    /// Outer event IDs currently held by in-memory pending bundles (removed if bundle expires).
    pending_seen_outer: HashMap<[u8; 32], usize>,
    pending_bundle_outers: HashMap<BundleRef, PendingBundleOuter>,
    completed_bundles: HashSet<BundleRef>,
    completed_bundles_order: VecDeque<BundleRef>,
    /// Maps `(mailbox_pk, emitted_outer_event_id)` -> all chunk outer IDs for durable commit.
    completed_delivery_outers: HashMap<DeliveryKey, Vec<[u8; 32]>>,
    completed_delivery_order: VecDeque<DeliveryKey>,
    /// Monotonic delivery sequence tracking per mailbox for commit barriers.
    next_seq: HashMap<[u8; 32], u64>,
    latest_emitted_seq: HashMap<[u8; 32], u64>,
    uncommitted_deliveries: HashMap<DeliveryKey, u64>,
    /// Per-(relay, mailbox_pk) base watermark and barrier-cleared durable watermark.
    base_cursors: HashMap<(String, [u8; 32]), u64>,
    advanced_watermarks: HashMap<(String, [u8; 32]), u64>,
    pending_watermarks: Vec<PendingWatermark>,
}

impl CoordinatorState {
    fn is_outer_seen(&self, outer_id: &[u8; 32]) -> bool {
        self.completed_seen_outer.contains(outer_id) || self.pending_seen_outer.contains_key(outer_id)
    }

    fn record_completed_outer(&mut self, outer_id: [u8; 32]) {
        if self.completed_seen_outer.insert(outer_id) {
            self.completed_seen_order.push_back(outer_id);
            while self.completed_seen_order.len() > MAX_OUTER_DEDUP_ENTRIES {
                if let Some(evicted) = self.completed_seen_order.pop_front() {
                    self.completed_seen_outer.remove(&evicted);
                }
            }
        }
    }

    fn record_pending_outer(&mut self, key: BundleRef, outer_id: [u8; 32], now: u64) {
        let entry = self
            .pending_bundle_outers
            .entry(key)
            .or_insert_with(|| PendingBundleOuter {
                created_at: now,
                outer_ids: Vec::new(),
            });
        if !entry.outer_ids.contains(&outer_id) {
            entry.outer_ids.push(outer_id);
            *self.pending_seen_outer.entry(outer_id).or_insert(0) += 1;
        }
    }

    fn decrement_pending_outer(&mut self, outer_id: &[u8; 32]) {
        if let Some(count) = self.pending_seen_outer.get_mut(outer_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.pending_seen_outer.remove(outer_id);
            }
        }
    }

    fn record_completed_bundle_ref(&mut self, key: BundleRef) {
        if self.completed_bundles.insert(key) {
            self.completed_bundles_order.push_back(key);
            while self.completed_bundles_order.len() > MAX_COMPLETED_BUNDLES_TRACKED {
                if let Some(evicted) = self.completed_bundles_order.pop_front() {
                    self.completed_bundles.remove(&evicted);
                }
            }
        }
    }

    fn record_delivery_outers(&mut self, key: ([u8; 32], [u8; 32]), outers: Vec<[u8; 32]>) {
        if self
            .completed_delivery_outers
            .insert(key, outers)
            .is_none()
        {
            self.completed_delivery_order.push_back(key);
            while self.completed_delivery_order.len() > MAX_COMPLETED_BUNDLES_TRACKED {
                if let Some(evicted) = self.completed_delivery_order.pop_front() {
                    self.completed_delivery_outers.remove(&evicted);
                }
            }
        }
    }

    fn prune_expired(&mut self, now: u64) {
        self.assembler.prune_expired(now);
        let expired_keys: Vec<BundleRef> = self
            .pending_bundle_outers
            .iter()
            .filter(|(_, info)| now.saturating_sub(info.created_at) >= BUNDLE_EXPIRY_SECS)
            .map(|(&key, _)| key)
            .collect();

        for key in expired_keys {
            if let Some(info) = self.pending_bundle_outers.remove(&key) {
                for outer_id in &info.outer_ids {
                    self.decrement_pending_outer(outer_id);
                }
            }
            // Drop any pending watermarks that were blocked by this expired incomplete bundle so
            // they neither falsely advance past lost chunks nor remain stuck forever in memory.
            self.pending_watermarks.retain(|pw| {
                !(pw.mailbox_pk == key.recipient && pw.blocking_bundles.contains(&key.bundle_id))
            });
        }
    }

    fn reconnect_cursor_locked(&self, relay: &str, mailbox_pk: [u8; 32]) -> u64 {
        let key = (relay.to_string(), mailbox_pk);
        self.advanced_watermarks
            .get(&key)
            .copied()
            .or_else(|| self.base_cursors.get(&key).copied())
            .unwrap_or(0)
    }

    fn try_advance_watermarks(&mut self, mailbox_pk: [u8; 32]) -> Vec<WatermarkUpdate> {
        let has_incomplete = self
            .pending_bundle_outers
            .keys()
            .any(|k| k.recipient == mailbox_pk);
        if has_incomplete {
            return Vec::new();
        }

        let min_uncommitted_seq = self
            .uncommitted_deliveries
            .iter()
            .filter(|((pk, _), _)| *pk == mailbox_pk)
            .map(|(_, seq)| *seq)
            .min();

        let mut remaining = Vec::with_capacity(self.pending_watermarks.len());
        let mut newly_advanced: HashMap<String, u64> = HashMap::new();

        for pw in self.pending_watermarks.drain(..) {
            if pw.mailbox_pk != mailbox_pk {
                remaining.push(pw);
                continue;
            }
            let seq_ok = match min_uncommitted_seq {
                Some(min_seq) => pw.required_committed_seq < min_seq,
                None => true,
            };
            if pw.blocking_bundles.is_empty() && seq_ok {
                let entry = newly_advanced.entry(pw.relay).or_insert(0);
                *entry = (*entry).max(pw.candidate_unix_secs);
            } else {
                remaining.push(pw);
            }
        }
        self.pending_watermarks = remaining;

        let mut updates = Vec::with_capacity(newly_advanced.len());
        for (relay, candidate) in newly_advanced {
            let key = (relay.clone(), mailbox_pk);
            let floor = self.reconnect_cursor_locked(&relay, mailbox_pk);
            let next_val = floor.max(candidate);
            let prev_advanced = self.advanced_watermarks.get(&key).copied();
            if prev_advanced.map(|p| next_val > p).unwrap_or(true) {
                self.advanced_watermarks.insert(key, next_val);
                updates.push(WatermarkUpdate {
                    relay,
                    mailbox_pk,
                    watermark_unix_secs: next_val,
                });
            }
        }
        updates
    }
}

enum ProcessOutcome {
    FilteredDuplicate,
    IgnoredInvalid,
    PendingChunk,
    Completed(InboundEnvelope),
}

/// Shared multi-relay subscription state enforcing pre-decryption outer dedup,
/// single-emission chunk assembly, and safe EOSE watermark barriers.
#[derive(Debug)]
pub(crate) struct SubscriptionCoordinator {
    state: Mutex<CoordinatorState>,
    filtered_outer_dups: AtomicU64,
    events_tx: mpsc::Sender<RelayEvent>,
    events_taken: Arc<AtomicBool>,
}

impl SubscriptionCoordinator {
    pub(crate) fn new(
        primary_keys: MailboxKeys,
        events_tx: mpsc::Sender<RelayEvent>,
        events_taken: Arc<AtomicBool>,
    ) -> Self {
        let mut state = CoordinatorState::default();
        state.keyring.insert(primary_keys.pubkey(), primary_keys);
        Self {
            state: Mutex::new(state),
            filtered_outer_dups: AtomicU64::new(0),
            events_tx,
            events_taken,
        }
    }

    pub(crate) fn register_mailbox_keys(&self, keys: MailboxKeys) {
        if let Ok(mut guard) = self.state.lock() {
            guard.keyring.insert(keys.pubkey(), keys);
        }
    }

    pub(crate) fn has_mailbox_keys(&self, mailbox_pk: &[u8; 32]) -> bool {
        self.state
            .lock()
            .map(|guard| guard.keyring.contains_key(mailbox_pk))
            .unwrap_or(false)
    }

    pub(crate) fn seed_seen_outer_events(&self, ids: impl IntoIterator<Item = [u8; 32]>) {
        if let Ok(mut guard) = self.state.lock() {
            for id in ids {
                guard.record_completed_outer(id);
            }
        }
    }

    pub(crate) fn init_cursors(&self, relays: &[Url], subs: &[MailboxSubscription]) {
        if let Ok(mut guard) = self.state.lock() {
            for relay in relays {
                let relay_str = relay.as_str().to_string();
                for sub in subs {
                    let key = (relay_str.clone(), sub.mailbox_pk);
                    let entry = guard.base_cursors.entry(key).or_insert(sub.since_unix_secs);
                    *entry = (*entry).max(sub.since_unix_secs);
                }
            }
        }
    }

    pub(crate) fn reconnect_cursor(&self, relay: &str, mailbox_pk: [u8; 32]) -> u64 {
        self.state
            .lock()
            .map(|guard| guard.reconnect_cursor_locked(relay, mailbox_pk))
            .unwrap_or(0)
    }

    pub(crate) fn durable_watermark(&self, relay: &str, mailbox_pk: [u8; 32]) -> Option<u64> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.advanced_watermarks.get(&(relay.to_string(), mailbox_pk)).copied())
    }

    pub(crate) fn eligible_watermarks(&self) -> Vec<WatermarkUpdate> {
        self.state
            .lock()
            .map(|guard| {
                guard
                    .advanced_watermarks
                    .iter()
                    .map(|((relay, mailbox_pk), &watermark_unix_secs)| WatermarkUpdate {
                        relay: relay.clone(),
                        mailbox_pk: *mailbox_pk,
                        watermark_unix_secs,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn pending_incomplete_bundles(&self, mailbox_pk: [u8; 32]) -> usize {
        self.state
            .lock()
            .map(|guard| {
                guard
                    .pending_bundle_outers
                    .keys()
                    .filter(|k| k.recipient == mailbox_pk)
                    .count()
            })
            .unwrap_or(0)
    }

    pub(crate) fn uncommitted_deliveries(&self, mailbox_pk: [u8; 32]) -> usize {
        self.state
            .lock()
            .map(|guard| {
                guard
                    .uncommitted_deliveries
                    .keys()
                    .filter(|(pk, _)| *pk == mailbox_pk)
                    .count()
            })
            .unwrap_or(0)
    }

    pub(crate) fn outer_duplicates_filtered(&self) -> u64 {
        self.filtered_outer_dups.load(Ordering::Relaxed)
    }

    pub(crate) fn confirm_delivery(
        &self,
        mailbox_pk: [u8; 32],
        outer_event_id: [u8; 32],
    ) -> CommitOutcome {
        let Ok(mut guard) = self.state.lock() else {
            return CommitOutcome::default();
        };
        let key = (mailbox_pk, outer_event_id);
        guard.uncommitted_deliveries.remove(&key);
        let completed_outer_ids = guard
            .completed_delivery_outers
            .remove(&key)
            .unwrap_or_default();
        let advanced_watermarks = guard.try_advance_watermarks(mailbox_pk);
        CommitOutcome {
            completed_outer_ids,
            advanced_watermarks,
        }
    }

    async fn emit_event(&self, event: RelayEvent) {
        if self.events_taken.load(Ordering::Acquire) {
            let _ = self.events_tx.send(event).await;
        } else {
            let _ = self.events_tx.try_send(event);
        }
    }

    fn process_gift_event(
        &self,
        relay_str: &str,
        mailbox_pk: [u8; 32],
        event: Event,
        now: u64,
    ) -> ProcessOutcome {
        if event.kind.as_u16() != GIFT_WRAP_KIND {
            return ProcessOutcome::IgnoredInvalid;
        }
        let outer_id = event.id.to_bytes();

        let keys = {
            let Ok(guard) = self.state.lock() else {
                return ProcessOutcome::IgnoredInvalid;
            };
            if guard.is_outer_seen(&outer_id) {
                self.filtered_outer_dups.fetch_add(1, Ordering::Relaxed);
                return ProcessOutcome::FilteredDuplicate;
            }
            let Some(keys) = guard.keyring.get(&mailbox_pk).cloned() else {
                return ProcessOutcome::IgnoredInvalid;
            };
            keys
        };

        let gift = Gift::new(event);
        let Ok(opened) = open_chunk(&keys, &gift, now) else {
            // Never cache unauthenticated/invalid outer IDs so a malicious relay cannot poison-pill dedup.
            return ProcessOutcome::IgnoredInvalid;
        };

        let Ok(mut guard) = self.state.lock() else {
            return ProcessOutcome::IgnoredInvalid;
        };

        if guard.is_outer_seen(&outer_id) {
            self.filtered_outer_dups.fetch_add(1, Ordering::Relaxed);
            return ProcessOutcome::FilteredDuplicate;
        }

        guard.prune_expired(now);

        let bundle_ref = BundleRef {
            recipient: opened.recipient_pubkey,
            bundle_id: opened.chunk.bundle_id,
        };

        match guard.assembler.push(
            opened.sender_pubkey,
            opened.recipient_pubkey,
            opened.chunk,
            now,
        ) {
            Ok(None) => {
                if guard.completed_bundles.contains(&bundle_ref) {
                    guard.record_completed_outer(outer_id);
                } else {
                    guard.record_pending_outer(bundle_ref, outer_id, now);
                }
                ProcessOutcome::PendingChunk
            }
            Ok(Some(sealed_frame)) => {
                let mut all_outers = guard
                    .pending_bundle_outers
                    .remove(&bundle_ref)
                    .map(|p| p.outer_ids)
                    .unwrap_or_default();
                for existing_id in &all_outers {
                    guard.decrement_pending_outer(existing_id);
                }
                if !all_outers.contains(&outer_id) {
                    all_outers.push(outer_id);
                }
                for &oid in &all_outers {
                    guard.record_completed_outer(oid);
                }
                guard.record_completed_bundle_ref(bundle_ref);
                guard.record_delivery_outers((opened.recipient_pubkey, outer_id), all_outers);

                let seq = {
                    let counter = guard.next_seq.entry(opened.recipient_pubkey).or_insert(0);
                    *counter = counter.saturating_add(1);
                    *counter
                };
                guard
                    .latest_emitted_seq
                    .insert(opened.recipient_pubkey, seq);
                guard
                    .uncommitted_deliveries
                    .insert((opened.recipient_pubkey, outer_id), seq);

                for pw in &mut guard.pending_watermarks {
                    if pw.mailbox_pk == opened.recipient_pubkey
                        && pw.blocking_bundles.remove(&bundle_ref.bundle_id)
                    {
                        pw.required_committed_seq = pw.required_committed_seq.max(seq);
                    }
                }

                ProcessOutcome::Completed(InboundEnvelope {
                    outer_event_id: outer_id,
                    received_via_relay: relay_str.to_string(),
                    recipient_nostr_pk: opened.recipient_pubkey,
                    sealed_frame,
                })
            }
            Err(_) => ProcessOutcome::IgnoredInvalid,
        }
    }

    fn on_eose(&self, relay_str: &str, mailbox_pk: [u8; 32], real_now: u64) -> Option<u64> {
        let Ok(mut guard) = self.state.lock() else {
            return None;
        };
        guard.prune_expired(real_now);

        let blocking_bundles: HashSet<[u8; 32]> = guard
            .pending_bundle_outers
            .keys()
            .filter(|k| k.recipient == mailbox_pk)
            .map(|k| k.bundle_id)
            .collect();
        let has_incomplete = !blocking_bundles.is_empty();
        let floor = guard.reconnect_cursor_locked(relay_str, mailbox_pk);
        let candidate = real_now.max(floor);
        let required_committed_seq = guard.latest_emitted_seq.get(&mailbox_pk).copied().unwrap_or(0);

        guard.pending_watermarks.push(PendingWatermark {
            relay: relay_str.to_string(),
            mailbox_pk,
            candidate_unix_secs: candidate,
            required_committed_seq,
            blocking_bundles,
        });
        let _ = guard.try_advance_watermarks(mailbox_pk);

        if has_incomplete {
            None
        } else {
            Some(candidate)
        }
    }
}

pub(crate) struct SubscriptionTaskParams {
    pub(crate) relay: Url,
    pub(crate) mailbox_pks: Vec<[u8; 32]>,
    pub(crate) dialer: TorDialer,
    pub(crate) coordinator: Arc<SubscriptionCoordinator>,
    pub(crate) inbound_tx: mpsc::Sender<InboundEnvelope>,
    pub(crate) base_backoff_ms: u64,
    pub(crate) max_backoff_ms: u64,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

pub(crate) async fn run_relay_subscription(mut params: SubscriptionTaskParams) {
    let relay_str = params.relay.as_str().to_string();
    let mut attempt: u32 = 0;
    let mut was_disconnected = false;

    loop {
        if *params.shutdown_rx.borrow() || params.inbound_tx.is_closed() {
            break;
        }

        let conn_res = tokio::select! {
            _ = params.shutdown_rx.changed() => break,
            _ = params.inbound_tx.closed() => break,
            res = params.dialer.connect(&params.relay) => res,
        };

        let mut socket = match conn_res {
            Ok(sock) => sock,
            Err(err) => {
                was_disconnected = true;
                params
                    .coordinator
                    .emit_event(RelayEvent::Disconnected {
                        relay: relay_str.clone(),
                        reason: err.to_string(),
                    })
                    .await;
                let delay =
                    compute_reconnect_delay(params.base_backoff_ms, params.max_backoff_ms, attempt);
                attempt = attempt.saturating_add(1);
                if !sleep_or_shutdown(delay, &mut params.shutdown_rx, &params.inbound_tx).await {
                    break;
                }
                continue;
            }
        };

        if was_disconnected {
            params
                .coordinator
                .emit_event(RelayEvent::Reconnected {
                    relay: relay_str.clone(),
                })
                .await;
        }

        let mut sub_map: HashMap<SubscriptionId, [u8; 32]> = HashMap::new();
        let mut send_failed: Option<String> = None;
        for &mailbox_pk in &params.mailbox_pks {
            let cursor = params.coordinator.reconnect_cursor(&relay_str, mailbox_pk);
            let Ok(filter) = build_mailbox_filter(mailbox_pk, cursor) else {
                continue;
            };
            let sub_id = SubscriptionId::generate();
            let req_json = ClientMessage::req(sub_id.clone(), vec![filter]).as_json();
            if let Err(err) = socket.send_text(req_json).await {
                send_failed = Some(err.to_string());
                break;
            }
            sub_map.insert(sub_id, mailbox_pk);
        }

        if let Some(reason) = send_failed {
            let _ = socket.close().await;
            was_disconnected = true;
            params
                .coordinator
                .emit_event(RelayEvent::Disconnected {
                    relay: relay_str.clone(),
                    reason,
                })
                .await;
            let delay =
                compute_reconnect_delay(params.base_backoff_ms, params.max_backoff_ms, attempt);
            attempt = attempt.saturating_add(1);
            if !sleep_or_shutdown(delay, &mut params.shutdown_rx, &params.inbound_tx).await {
                break;
            }
            continue;
        }

        let disconnect_reason: String;

        loop {
            let frame_res = tokio::select! {
                _ = params.shutdown_rx.changed() => {
                    for sub_id in sub_map.keys() {
                        let _ = socket.send_text(ClientMessage::close(sub_id.clone()).as_json()).await;
                    }
                    let _ = socket.close().await;
                    return;
                }
                _ = params.inbound_tx.closed() => {
                    for sub_id in sub_map.keys() {
                        let _ = socket.send_text(ClientMessage::close(sub_id.clone()).as_json()).await;
                    }
                    let _ = socket.close().await;
                    return;
                }
                res = socket.recv_text() => res,
            };

            let maybe_text = match frame_res {
                Ok(opt) => opt,
                Err(err) => {
                    disconnect_reason = err.to_string();
                    break;
                }
            };

            let Some(txt) = maybe_text else {
                disconnect_reason = "relay closed WebSocket connection".into();
                break;
            };

            let Ok(relay_msg) = RelayMessage::from_json(txt.as_str()) else {
                continue;
            };

            match relay_msg {
                RelayMessage::Event {
                    subscription_id,
                    event,
                } => {
                    let Some(&mailbox_pk) = sub_map.get(subscription_id.as_ref()) else {
                        continue;
                    };
                    let Ok(now) = current_unix_secs() else {
                        continue;
                    };
                    if let ProcessOutcome::Completed(envelope) = params
                        .coordinator
                        .process_gift_event(&relay_str, mailbox_pk, event.into_owned(), now)
                    {
                        let send_ok = tokio::select! {
                            _ = params.shutdown_rx.changed() => {
                                let _ = socket.close().await;
                                return;
                            }
                            res = params.inbound_tx.send(envelope) => res.is_ok(),
                        };
                        if !send_ok {
                            let _ = socket.close().await;
                            return;
                        }
                    }
                }
                RelayMessage::EndOfStoredEvents(subscription_id) => {
                    let Some(&mailbox_pk) = sub_map.get(subscription_id.as_ref()) else {
                        continue;
                    };
                    let Ok(real_now) = current_unix_secs() else {
                        continue;
                    };
                    attempt = 0;
                    let safe_cursor_unix_secs =
                        params.coordinator.on_eose(&relay_str, mailbox_pk, real_now);
                    params
                        .coordinator
                        .emit_event(RelayEvent::Eose {
                            relay: relay_str.clone(),
                            mailbox_pk,
                            received_at_unix_secs: real_now,
                            safe_cursor_unix_secs,
                        })
                        .await;
                }
                RelayMessage::Closed {
                    subscription_id,
                    message,
                } => {
                    if sub_map.contains_key(subscription_id.as_ref()) {
                        disconnect_reason = format!("relay closed subscription: {message}");
                        break;
                    }
                }
                RelayMessage::Notice(_)
                | RelayMessage::Ok { .. }
                | RelayMessage::Auth { .. }
                | RelayMessage::Count { .. }
                | RelayMessage::NegMsg { .. }
                | RelayMessage::NegErr { .. } => {}
            }
        }

        was_disconnected = true;
        params
            .coordinator
            .emit_event(RelayEvent::Disconnected {
                relay: relay_str.clone(),
                reason: disconnect_reason,
            })
            .await;
        let delay =
            compute_reconnect_delay(params.base_backoff_ms, params.max_backoff_ms, attempt);
        attempt = attempt.saturating_add(1);
        if !sleep_or_shutdown(delay, &mut params.shutdown_rx, &params.inbound_tx).await {
            break;
        }
    }
}

async fn sleep_or_shutdown(
    delay: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
    inbound_tx: &mpsc::Sender<InboundEnvelope>,
) -> bool {
    tokio::select! {
        _ = shutdown_rx.changed() => false,
        _ = inbound_tx.closed() => false,
        _ = tokio::time::sleep(delay) => !*shutdown_rx.borrow() && !inbound_tx.is_closed(),
    }
}

pub(crate) fn current_unix_secs() -> Result<u64, TransportError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| TransportError::Other("system clock precedes UNIX_EPOCH".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::chunks::{Chunk, wrap_chunk};
    use nostr::event::{EventBuilder, FinalizeEvent as _};
    use nostr::key::Keys;

    #[test]
    fn saturating_50h_lookback_and_filter() {
        assert_eq!(catchup_since_unix_secs(0), 0);
        assert_eq!(catchup_since_unix_secs(179_999), 0);
        assert_eq!(catchup_since_unix_secs(180_000), 0);
        assert_eq!(catchup_since_unix_secs(1_700_200_000), 1_700_020_000);

        let keys = MailboxKeys::from_secret_bytes([0x11; 32]).unwrap();
        let filter = build_mailbox_filter(keys.pubkey(), 10_000).unwrap();
        assert_eq!(filter.since, Some(Timestamp::from_secs(0)));
        assert!(filter.kinds.unwrap().contains(&Kind::GiftWrap));
    }

    #[test]
    fn partial_bundle_expiry_allows_later_replay_and_forged_event_does_not_poison_dedup() {
        let sender = MailboxKeys::from_secret_bytes([0x21; 32]).unwrap();
        let recipient = MailboxKeys::from_secret_bytes([0x22; 32]).unwrap();
        let (events_tx, _events_rx) = mpsc::channel(16);
        let coordinator = SubscriptionCoordinator::new(
            recipient.clone(),
            events_tx,
            Arc::new(AtomicBool::new(false)),
        );

        let payload = vec![0xAB; 64];
        let c0 = Chunk {
            version: 1,
            bundle_id: [0x77; 32],
            chunk_index: 0,
            total_chunks: 2,
            total_len: 64,
            root_blake3: *blake3::hash(&payload).as_bytes(),
            payload: payload[..32].to_vec(),
        };
        let c1 = Chunk {
            version: 1,
            bundle_id: [0x77; 32],
            chunk_index: 1,
            total_chunks: 2,
            total_len: 64,
            root_blake3: *blake3::hash(&payload).as_bytes(),
            payload: payload[32..].to_vec(),
        };

        let t0 = current_unix_secs().unwrap();
        let g0 = wrap_chunk(&sender, recipient.pubkey(), &c0, t0).unwrap();
        let g1 = wrap_chunk(&sender, recipient.pubkey(), &c1, t0).unwrap();

        // Poison event with matching outer ID of g0 but garbage signature must NOT poison dedup.
        let mut forged = g0.clone().into_event();
        let rogue = Keys::generate();
        let dummy = EventBuilder::new(Kind::GiftWrap, "bad")
            .tag(nostr::event::Tag::public_key(recipient.public_key()))
            .finalize(&rogue)
            .unwrap();
        forged.sig = dummy.sig;
        assert!(matches!(
            coordinator.process_gift_event("ws://r1", recipient.pubkey(), forged, t0),
            ProcessOutcome::IgnoredInvalid
        ));

        // Real g0 arrives and stays pending.
        assert!(matches!(
            coordinator.process_gift_event("ws://r1", recipient.pubkey(), g0.clone().into_event(), t0),
            ProcessOutcome::PendingChunk
        ));
        assert_eq!(coordinator.pending_incomplete_bundles(recipient.pubkey()), 1);

        // EOSE while incomplete holds safe_cursor_unix_secs = None and durable_watermark = None.
        assert_eq!(coordinator.on_eose("ws://r1", recipient.pubkey(), t0 + 10), None);
        assert_eq!(coordinator.durable_watermark("ws://r1", recipient.pubkey()), None);

        // Duplicate g0 before expiry is filtered before decryption.
        assert!(matches!(
            coordinator.process_gift_event("ws://r2", recipient.pubkey(), g0.clone().into_event(), t0 + 20),
            ProcessOutcome::FilteredDuplicate
        ));
        assert_eq!(coordinator.outer_duplicates_filtered(), 1);

        // Simulate expiry (>= 3600s later) via EOSE pruning; g0 must be replayable afterwards.
        let t_after_expiry = t0 + BUNDLE_EXPIRY_SECS + 10;
        assert_eq!(
            coordinator.on_eose("ws://r1", recipient.pubkey(), t_after_expiry),
            Some(t_after_expiry)
        );
        // The earlier EOSE at t0+10 that was blocked by the expired bundle must NOT advance,
        // while the fresh post-expiry EOSE at t_after_expiry advances cleanly when nothing is pending.
        assert_eq!(
            coordinator.durable_watermark("ws://r1", recipient.pubkey()),
            Some(t_after_expiry)
        );

        // Now replaying both g0 and g1 completes the bundle once.
        assert!(matches!(
            coordinator.process_gift_event("ws://r1", recipient.pubkey(), g0.into_event(), t_after_expiry + 1),
            ProcessOutcome::PendingChunk
        ));
        match coordinator.process_gift_event("ws://r1", recipient.pubkey(), g1.into_event(), t_after_expiry + 1) {
            ProcessOutcome::Completed(env) => assert_eq!(env.sealed_frame, payload),
            _ => panic!("expected bundle completion after expiry replay"),
        }
    }

    #[test]
    fn per_mailbox_commit_barrier_holds_out_of_order_commits() {
        let sender = MailboxKeys::from_secret_bytes([0x31; 32]).unwrap();
        let m1 = MailboxKeys::from_secret_bytes([0x32; 32]).unwrap();
        let m2 = MailboxKeys::from_secret_bytes([0x33; 32]).unwrap();
        let (events_tx, _events_rx) = mpsc::channel(16);
        let coordinator =
            SubscriptionCoordinator::new(m1.clone(), events_tx, Arc::new(AtomicBool::new(false)));
        coordinator.register_mailbox_keys(m2.clone());

        let now = current_unix_secs().unwrap();
        let make_single = |recipient: [u8; 32], byte: u8| {
            let payload = vec![byte; 32];
            let chunk = Chunk {
                version: 1,
                bundle_id: [byte; 32],
                chunk_index: 0,
                total_chunks: 1,
                total_len: 32,
                root_blake3: *blake3::hash(&payload).as_bytes(),
                payload,
            };
            wrap_chunk(&sender, recipient, &chunk, now).unwrap()
        };

        let g_a = make_single(m1.pubkey(), 0xA1);
        let g_b = make_single(m1.pubkey(), 0xA2);
        let g_m2 = make_single(m2.pubkey(), 0xB1);

        let env_a = match coordinator.process_gift_event("ws://r1", m1.pubkey(), g_a.into_event(), now) {
            ProcessOutcome::Completed(e) => e,
            _ => panic!("expected completion"),
        };
        let env_b = match coordinator.process_gift_event("ws://r1", m1.pubkey(), g_b.into_event(), now) {
            ProcessOutcome::Completed(e) => e,
            _ => panic!("expected completion"),
        };
        let _env_m2 = match coordinator.process_gift_event("ws://r1", m2.pubkey(), g_m2.into_event(), now) {
            ProcessOutcome::Completed(e) => e,
            _ => panic!("expected completion"),
        };

        // EOSE on both m1 and m2: m2 can advance once m2 confirms, m1 holds until BOTH a and b commit.
        assert_eq!(coordinator.on_eose("ws://r1", m1.pubkey(), now + 5), Some(now + 5));
        assert_eq!(coordinator.on_eose("ws://r1", m2.pubkey(), now + 5), Some(now + 5));
        assert_eq!(coordinator.durable_watermark("ws://r1", m1.pubkey()), None);
        assert_eq!(coordinator.durable_watermark("ws://r1", m2.pubkey()), None);

        // Confirm env_b first (out of order): m1 watermark MUST still hold because env_a is uncommitted!
        let c_b = coordinator.confirm_delivery(m1.pubkey(), env_b.outer_event_id);
        assert!(c_b.advanced_watermarks.is_empty());
        assert_eq!(coordinator.durable_watermark("ws://r1", m1.pubkey()), None);

        // Confirm env_a: NOW m1 watermark advances!
        let c_a = coordinator.confirm_delivery(m1.pubkey(), env_a.outer_event_id);
        assert_eq!(c_a.advanced_watermarks.len(), 1);
        assert_eq!(
            coordinator.durable_watermark("ws://r1", m1.pubkey()),
            Some(now + 5)
        );
        // m2 remains isolated and still uncommitted.
        assert_eq!(coordinator.durable_watermark("ws://r1", m2.pubkey()), None);
    }

    #[test]
    fn cross_relay_eose_barrier_unblocks_after_bundle_completion_and_commit() {
        let sender = MailboxKeys::from_secret_bytes([0x41; 32]).unwrap();
        let recipient = MailboxKeys::from_secret_bytes([0x42; 32]).unwrap();
        let (events_tx, _events_rx) = mpsc::channel(16);
        let coordinator = SubscriptionCoordinator::new(
            recipient.clone(),
            events_tx,
            Arc::new(AtomicBool::new(false)),
        );

        let payload = vec![0xCD; 64];
        let c0 = Chunk {
            version: 1,
            bundle_id: [0x88; 32],
            chunk_index: 0,
            total_chunks: 2,
            total_len: 64,
            root_blake3: *blake3::hash(&payload).as_bytes(),
            payload: payload[..32].to_vec(),
        };
        let c1 = Chunk {
            version: 1,
            bundle_id: [0x88; 32],
            chunk_index: 1,
            total_chunks: 2,
            total_len: 64,
            root_blake3: *blake3::hash(&payload).as_bytes(),
            payload: payload[32..].to_vec(),
        };

        let now = current_unix_secs().unwrap();
        let g0 = wrap_chunk(&sender, recipient.pubkey(), &c0, now).unwrap();
        let g1 = wrap_chunk(&sender, recipient.pubkey(), &c1, now).unwrap();
        let id0 = g0.id_bytes();
        let id1 = g1.id_bytes();

        // Relay 1 delivers chunk 0 and EOSE while chunk 1 is still missing.
        assert!(matches!(
            coordinator.process_gift_event("ws://r1", recipient.pubkey(), g0.into_event(), now),
            ProcessOutcome::PendingChunk
        ));
        assert_eq!(coordinator.on_eose("ws://r1", recipient.pubkey(), now + 10), None);
        assert_eq!(coordinator.durable_watermark("ws://r1", recipient.pubkey()), None);

        // Relay 2 later delivers chunk 1, completing the bundle.
        let completed = match coordinator.process_gift_event(
            "ws://r2",
            recipient.pubkey(),
            g1.into_event(),
            now + 12,
        ) {
            ProcessOutcome::Completed(env) => env,
            _ => panic!("expected completion on chunk 1"),
        };
        assert_eq!(completed.sealed_frame, payload);
        // Held r1 EOSE must STILL wait for commit of the completed bundle.
        assert_eq!(coordinator.durable_watermark("ws://r1", recipient.pubkey()), None);

        let outcome = coordinator.confirm_delivery(recipient.pubkey(), completed.outer_event_id);
        assert_eq!(outcome.completed_outer_ids, vec![id0, id1]);
        assert_eq!(
            coordinator.durable_watermark("ws://r1", recipient.pubkey()),
            Some(now + 10)
        );
    }
}
