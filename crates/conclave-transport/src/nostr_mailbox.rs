use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nostr::key::PublicKey;
use nostr::message::{ClientMessage, RelayMessage};
use tokio::sync::{RwLock, mpsc, watch};
use tokio::task::JoinSet;
use url::Url;

use crate::chunks::{
    DEFAULT_RELAY_MAX_MESSAGE_BYTES, MAX_SEALED_FRAME_BYTES, choose_chunk_bytes_for_limit,
    wrap_frame_for_limit,
};
use crate::discovery::RelayLimits;
use crate::giftwrap::{MailboxKeys, WrapOptions};
use crate::subscription::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_INBOUND_CHANNEL_CAPACITY, SubscriptionCoordinator,
    SubscriptionTaskParams, current_unix_secs, run_relay_subscription,
};
use crate::tor::{RoutePolicy, TorDialer, TransportStatus};
use crate::traits::{
    InboundStream, MailboxSubscription, OutboundEnvelope, PublishReceipt, Transport, TransportError,
};

pub use crate::subscription::{
    CommitOutcome, RelayEvent, WATERMARK_LOOKBACK_SECS, WatermarkUpdate,
};

/// Default base delay in milliseconds before attempting to reconnect a dropped relay socket.
pub const DEFAULT_RECONNECT_BACKOFF_MS: u64 = 1_500;

/// Default maximum reconnect backoff delay in milliseconds before positive jitter.
pub const DEFAULT_MAX_RECONNECT_BACKOFF_MS: u64 = 60_000;

/// Default bounded timeout waiting for relay `OK` acknowledgements during [`Transport::publish`].
pub const DEFAULT_PUBLISH_ACK_TIMEOUT: Duration = Duration::from_secs(15);

/// Cached NIP-11 relay limits TTL (5 minutes).
const LIMITS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Grace period to allow extra healthy relays to finish ACKing after quorum is already met.
const QUORUM_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Multi-relay configuration for [`NostrTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    /// Configured `ws://` or `wss://` relay endpoints.
    pub relays: Vec<Url>,
    /// Explicit minimum number of distinct relays required to `OK` every chunk of a bundle.
    /// Defaults to `min(2, distinct_relays)` when `None`.
    pub min_write_quorum: Option<usize>,
    /// Initial reconnect delay in milliseconds (defaults to `1500` ms).
    pub reconnect_backoff_ms: u64,
    /// Maximum reconnect delay in milliseconds before jitter (defaults to `60_000` ms).
    pub max_reconnect_backoff_ms: u64,
    /// Timeout waiting for all chunk `OK` responses from an individual relay during publish.
    pub publish_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            relays: Vec::new(),
            min_write_quorum: None,
            reconnect_backoff_ms: DEFAULT_RECONNECT_BACKOFF_MS,
            max_reconnect_backoff_ms: DEFAULT_MAX_RECONNECT_BACKOFF_MS,
            publish_timeout: DEFAULT_PUBLISH_ACK_TIMEOUT,
        }
    }
}

impl RelayConfig {
    /// Creates a [`RelayConfig`] with default quorum (`min(2, distinct_relays)`) and `1500 ms` backoff.
    pub fn new(relays: Vec<Url>) -> Self {
        Self {
            relays,
            ..Self::default()
        }
    }

    /// Sets an explicit write quorum count.
    pub fn with_quorum(mut self, quorum: usize) -> Self {
        self.min_write_quorum = Some(quorum);
        self
    }

    /// Sets the base reconnect backoff in milliseconds.
    pub fn with_reconnect_backoff_ms(mut self, backoff_ms: u64) -> Self {
        self.reconnect_backoff_ms = backoff_ms;
        self
    }

    /// Sets the maximum reconnect backoff cap in milliseconds.
    pub fn with_max_reconnect_backoff_ms(mut self, max_backoff_ms: u64) -> Self {
        self.max_reconnect_backoff_ms = max_backoff_ms;
        self
    }

    /// Sets the per-relay publish `OK` wait timeout.
    pub fn with_publish_timeout(mut self, timeout: Duration) -> Self {
        self.publish_timeout = timeout;
        self
    }

    /// Validates all configured relays and returns deduplicated relays in declaration order.
    pub fn distinct_relays(&self) -> Result<Vec<Url>, TransportError> {
        if self.relays.is_empty() {
            return Err(TransportError::Relay(
                "relay configuration must include at least one relay URL".into(),
            ));
        }

        let mut seen = HashSet::new();
        let mut distinct = Vec::with_capacity(self.relays.len());
        for relay in &self.relays {
            match relay.scheme() {
                "ws" | "wss" => {}
                other => {
                    return Err(TransportError::Relay(format!(
                        "unsupported Nostr relay scheme '{other}'"
                    )));
                }
            }
            if relay.host().is_none() || relay.port_or_known_default().is_none() {
                return Err(TransportError::Relay(format!(
                    "relay URL missing host or port: {relay}"
                )));
            }
            if seen.insert(relay.as_str().to_string()) {
                distinct.push(relay.clone());
            }
        }
        Ok(distinct)
    }

    /// Computes and validates the effective write quorum (`min(2, distinct_relays)` when unset).
    pub fn effective_quorum(&self) -> Result<usize, TransportError> {
        let distinct = self.distinct_relays()?;
        let count = distinct.len();
        match self.min_write_quorum {
            None => Ok(count.min(2)),
            Some(0) => Err(TransportError::Other(
                "min_write_quorum must be at least 1".into(),
            )),
            Some(q) if q > count => Err(TransportError::Other(format!(
                "min_write_quorum ({q}) exceeds distinct relay count ({count})"
            ))),
            Some(q) => Ok(q),
        }
    }

    /// Validates the full [`RelayConfig`].
    pub fn validate(&self) -> Result<(), TransportError> {
        let _ = self.effective_quorum()?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct CachedLimits {
    limits: RelayLimits,
    fetched_at: Instant,
}

/// Multi-relay NIP-59 / Tor [`Transport`] implementation with consistent chunk fan-out,
/// strict write quorum, outer deduplication, and barrier-safe catchup watermarks.
#[derive(Debug)]
pub struct NostrTransport {
    config: RelayConfig,
    relays: Vec<Url>,
    quorum: usize,
    keys: MailboxKeys,
    dialer: TorDialer,
    limits_cache: Arc<RwLock<HashMap<String, CachedLimits>>>,
    coordinator: Arc<SubscriptionCoordinator>,
    events_rx: Option<mpsc::Receiver<RelayEvent>>,
    events_taken: Arc<AtomicBool>,
    shutdown_senders: Mutex<Vec<watch::Sender<bool>>>,
}

impl Drop for NostrTransport {
    fn drop(&mut self) {
        if let Ok(mut senders) = self.shutdown_senders.lock() {
            for tx in senders.drain(..) {
                let _ = tx.send(true);
            }
        }
    }
}

impl NostrTransport {
    /// Constructs a [`NostrTransport`] from `config`, `keys`, and `route`, validating settings.
    pub fn new(
        config: RelayConfig,
        keys: MailboxKeys,
        route: RoutePolicy,
    ) -> Result<Self, TransportError> {
        let dialer = TorDialer::new(route)?;
        Self::with_dialer(config, keys, dialer)
    }

    /// Constructs a [`NostrTransport`] using a caller-configured [`TorDialer`] (e.g. custom root CAs).
    pub fn with_dialer(
        config: RelayConfig,
        keys: MailboxKeys,
        dialer: TorDialer,
    ) -> Result<Self, TransportError> {
        let relays = config.distinct_relays()?;
        let quorum = config.effective_quorum()?;
        let (events_tx, events_rx) = mpsc::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);
        let events_taken = Arc::new(AtomicBool::new(false));
        let coordinator = Arc::new(SubscriptionCoordinator::new(
            keys.clone(),
            events_tx,
            Arc::clone(&events_taken),
        ));

        Ok(Self {
            config,
            relays,
            quorum,
            keys,
            dialer,
            limits_cache: Arc::new(RwLock::new(HashMap::new())),
            coordinator,
            events_rx: Some(events_rx),
            events_taken,
            shutdown_senders: Mutex::new(Vec::new()),
        })
    }

    /// Returns the most recently observed Tor / transport reachability status.
    pub fn status(&self) -> TransportStatus {
        self.dialer.status()
    }

    /// Returns the configured effective write quorum.
    pub fn quorum(&self) -> usize {
        self.quorum
    }

    /// Takes ownership of the bounded [`RelayEvent`] control stream (`EOSE` and disconnections).
    ///
    /// Returns `Some(rx)` on the first call and `None` on subsequent calls.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<RelayEvent>> {
        let rx = self.events_rx.take();
        if rx.is_some() {
            self.events_taken.store(true, Ordering::Release);
        }
        rx
    }

    /// Registers additional [`MailboxKeys`] (such as temporary rendezvous keys) for decryption.
    pub fn register_mailbox_keys(&self, keys: MailboxKeys) {
        self.coordinator.register_mailbox_keys(keys);
    }

    /// Seeds outer Nostr event IDs from durable completed-delivery storage for pre-decryption
    /// deduplication across restarts inside the 50-hour catchup overlap window.
    ///
    /// Callers must only seed outer IDs from completed/committed deliveries, never partial bundles.
    pub fn seed_seen_outer_events(&self, ids: impl IntoIterator<Item = [u8; 32]>) {
        self.coordinator.seed_seen_outer_events(ids);
    }

    /// Marks an emitted [`crate::traits::InboundEnvelope`] as durably committed, returning all
    /// outer event IDs of its completed bundle and any newly unlocked durable watermarks.
    pub fn confirm_delivery(
        &self,
        mailbox_pk: [u8; 32],
        outer_event_id: [u8; 32],
    ) -> CommitOutcome {
        self.coordinator
            .confirm_delivery(mailbox_pk, outer_event_id)
    }

    /// Returns the barrier-cleared durable EOSE watermark for `(relay, mailbox_pk)`, if any.
    pub fn durable_watermark(&self, relay: &str, mailbox_pk: [u8; 32]) -> Option<u64> {
        self.coordinator.durable_watermark(relay, mailbox_pk)
    }

    /// Returns all currently barrier-cleared `(relay, mailbox_pk, watermark_unix_secs)` cursors.
    pub fn eligible_watermarks(&self) -> Vec<WatermarkUpdate> {
        self.coordinator.eligible_watermarks()
    }

    /// Returns the number of incomplete chunk bundles currently pending for `mailbox_pk`.
    pub fn pending_incomplete_bundles(&self, mailbox_pk: [u8; 32]) -> usize {
        self.coordinator.pending_incomplete_bundles(mailbox_pk)
    }

    /// Returns the number of emitted deliveries awaiting [`Self::confirm_delivery`] for `mailbox_pk`.
    pub fn uncommitted_deliveries(&self, mailbox_pk: [u8; 32]) -> usize {
        self.coordinator.uncommitted_deliveries(mailbox_pk)
    }

    /// Returns the count of duplicate outer events skipped before NIP-44 decryption.
    pub fn outer_duplicates_filtered(&self) -> u64 {
        self.coordinator.outer_duplicates_filtered()
    }

    async fn discover_relay_limits(&self) -> Result<Vec<(Url, RelayLimits)>, TransportError> {
        let mut join_set = JoinSet::new();
        let now_inst = Instant::now();

        for relay in &self.relays {
            let relay = relay.clone();
            let dialer = self.dialer.clone();
            let cache = Arc::clone(&self.limits_cache);
            join_set.spawn(async move {
                let key = relay.as_str().to_string();
                {
                    let guard = cache.read().await;
                    if let Some(entry) = guard.get(&key) {
                        if now_inst.duration_since(entry.fetched_at) < LIMITS_CACHE_TTL {
                            return (relay, Ok(entry.limits));
                        }
                    }
                }
                let res = dialer.limits(&relay).await;
                if let Ok(limits) = res {
                    let mut guard = cache.write().await;
                    guard.insert(
                        key,
                        CachedLimits {
                            limits,
                            fetched_at: Instant::now(),
                        },
                    );
                }
                (relay, res)
            });
        }

        let mut eligible = Vec::new();
        let mut tor_err: Option<TransportError> = None;

        while let Some(joined) = join_set.join_next().await {
            let Ok((relay, res)) = joined else {
                continue;
            };
            match res {
                Ok(limits) => eligible.push((relay, limits)),
                Err(err @ TransportError::TorUnreachable(_)) => {
                    if tor_err.is_none() {
                        tor_err = Some(err);
                    }
                }
                Err(_) => {}
            }
        }

        if let Some(err) = tor_err {
            return Err(err);
        }

        if eligible.len() < self.quorum {
            return Err(TransportError::QuorumNotMet {
                acked: 0,
                required: self.quorum,
            });
        }

        Ok(eligible)
    }

    async fn invalidate_cached_limits(&self, relay_url: &str) {
        let mut guard = self.limits_cache.write().await;
        guard.remove(relay_url);
    }
}

impl Transport for NostrTransport {
    async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        validate_outbound_envelope(&env)?;

        let eligible = self.discover_relay_limits().await?;
        let now = current_unix_secs()?;

        let min_limit = eligible
            .iter()
            .map(|(_, l)| l.max_message_length)
            .min()
            .unwrap_or(DEFAULT_RELAY_MAX_MESSAGE_BYTES);

        let (viable_relays, gifts) = match wrap_frame_for_limit(
            &self.keys,
            env.recipient_nostr_pk,
            &env.sealed_frame,
            min_limit,
            now,
            WrapOptions::default(),
        ) {
            Ok(gifts) => (
                eligible.into_iter().map(|(u, _)| u).collect::<Vec<_>>(),
                gifts,
            ),
            Err(err @ TransportError::InvalidEnvelope(_)) if eligible.len() > self.quorum => {
                let viable: Vec<(Url, RelayLimits)> = eligible
                    .into_iter()
                    .filter(|(_, l)| {
                        choose_chunk_bytes_for_limit(
                            env.sealed_frame.len(),
                            l.max_message_length,
                            now,
                            WrapOptions::default(),
                        )
                        .is_ok()
                    })
                    .collect();
                if viable.len() < self.quorum {
                    return Err(err);
                }
                let viable_min = viable
                    .iter()
                    .map(|(_, l)| l.max_message_length)
                    .min()
                    .unwrap_or(DEFAULT_RELAY_MAX_MESSAGE_BYTES);
                let gifts = wrap_frame_for_limit(
                    &self.keys,
                    env.recipient_nostr_pk,
                    &env.sealed_frame,
                    viable_min,
                    now,
                    WrapOptions::default(),
                )?;
                (viable.into_iter().map(|(u, _)| u).collect(), gifts)
            }
            Err(err) => return Err(err),
        };

        let Some(first_gift) = gifts.first() else {
            return Err(TransportError::InvalidEnvelope(
                "wrapped gift bundle must contain at least one event".into(),
            ));
        };
        let first_outer_event_id = first_gift.id_bytes();

        let expected_ids: Arc<HashSet<[u8; 32]>> =
            Arc::new(gifts.iter().map(|g| g.id_bytes()).collect());
        let messages: Arc<Vec<String>> = Arc::new(
            gifts
                .into_iter()
                .map(|g| ClientMessage::event(g.into_event()).as_json())
                .collect(),
        );

        let mut join_set = JoinSet::new();
        for relay in viable_relays {
            let dialer = self.dialer.clone();
            let msgs = Arc::clone(&messages);
            let exp_ids = Arc::clone(&expected_ids);
            let timeout = self.config.publish_timeout;
            join_set.spawn(async move {
                let relay_key = relay.as_str().to_string();
                let res = publish_to_single_relay(&dialer, &relay, &msgs, &exp_ids, timeout).await;
                (relay_key, res)
            });
        }

        let mut acked_relays: HashSet<String> = HashSet::new();
        let mut tor_err: Option<TransportError> = None;

        while let Some(joined) = join_set.join_next().await {
            let Ok((relay_key, res)) = joined else {
                continue;
            };
            match res {
                Ok(()) => {
                    acked_relays.insert(relay_key);
                    if acked_relays.len() >= self.quorum {
                        // Give remaining live relays a bounded grace window to complete ACKs.
                        let deadline = tokio::time::Instant::now() + QUORUM_DRAIN_GRACE;
                        while !join_set.is_empty() {
                            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                                Ok(Some(Ok((extra_key, Ok(()))))) => {
                                    acked_relays.insert(extra_key);
                                }
                                Ok(Some(Ok((extra_key, Err(_))))) => {
                                    self.invalidate_cached_limits(&extra_key).await;
                                }
                                Ok(Some(Err(_))) => {}
                                Ok(None) | Err(_) => break,
                            }
                        }
                        join_set.abort_all();
                        return Ok(PublishReceipt {
                            outer_event_id: first_outer_event_id,
                            acked_relays: acked_relays.len(),
                        });
                    }
                }
                Err(err) => {
                    self.invalidate_cached_limits(&relay_key).await;
                    if matches!(err, TransportError::TorUnreachable(_)) && tor_err.is_none() {
                        tor_err = Some(err);
                    }
                }
            }
        }

        if let Some(err) = tor_err {
            return Err(err);
        }

        Err(TransportError::QuorumNotMet {
            acked: acked_relays.len(),
            required: self.quorum,
        })
    }

    async fn subscribe_mailboxes(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        if mailbox_keys.is_empty() {
            return Err(TransportError::InvalidEnvelope(
                "at least one mailbox subscription is required".into(),
            ));
        }

        let mut mailbox_pks = Vec::with_capacity(mailbox_keys.len());
        let mut seen_pks = HashSet::new();
        for sub in &mailbox_keys {
            let pk = PublicKey::from_byte_array(sub.mailbox_pk);
            pk.xonly().map_err(|_| {
                TransportError::InvalidEnvelope(
                    "subscription mailbox_pk is not a valid secp256k1 pubkey".into(),
                )
            })?;
            if !self.coordinator.has_mailbox_keys(&sub.mailbox_pk) {
                return Err(TransportError::InvalidEnvelope(
                    "no mailbox keys registered for subscription pubkey".into(),
                ));
            }
            if seen_pks.insert(sub.mailbox_pk) {
                mailbox_pks.push(sub.mailbox_pk);
            }
        }

        self.coordinator.init_cursors(&self.relays, &mailbox_keys);

        let (inbound_tx, inbound_rx) = mpsc::channel(DEFAULT_INBOUND_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        if let Ok(mut senders) = self.shutdown_senders.lock() {
            senders.push(shutdown_tx);
        }

        for relay in &self.relays {
            let params = SubscriptionTaskParams {
                relay: relay.clone(),
                mailbox_pks: mailbox_pks.clone(),
                dialer: self.dialer.clone(),
                coordinator: Arc::clone(&self.coordinator),
                inbound_tx: inbound_tx.clone(),
                base_backoff_ms: self.config.reconnect_backoff_ms,
                max_backoff_ms: self.config.max_reconnect_backoff_ms,
                shutdown_rx: shutdown_rx.clone(),
            };
            tokio::spawn(run_relay_subscription(params));
        }

        Ok(inbound_rx)
    }
}

fn validate_outbound_envelope(env: &OutboundEnvelope) -> Result<(), TransportError> {
    let pk = PublicKey::from_byte_array(env.recipient_nostr_pk);
    pk.xonly().map_err(|_| {
        TransportError::InvalidEnvelope("recipient is not a valid secp256k1 x-only pubkey".into())
    })?;
    if env.sealed_frame.is_empty() || env.sealed_frame.len() > MAX_SEALED_FRAME_BYTES {
        return Err(TransportError::InvalidEnvelope(format!(
            "outbound sealed_frame length {} outside 1..={MAX_SEALED_FRAME_BYTES}",
            env.sealed_frame.len()
        )));
    }
    Ok(())
}

async fn publish_to_single_relay(
    dialer: &TorDialer,
    relay: &Url,
    messages: &[String],
    expected_ids: &HashSet<[u8; 32]>,
    publish_timeout: Duration,
) -> Result<(), TransportError> {
    let mut socket = dialer.connect(relay).await?;
    let mut pending_ids = expected_ids.clone();

    let exchange = async {
        for msg in messages {
            socket.send_text(msg.as_str()).await?;
        }

        while !pending_ids.is_empty() {
            let Some(txt) = socket.recv_text().await? else {
                return Err(TransportError::ConnectionClosed);
            };
            let Ok(relay_msg) = RelayMessage::from_json(txt.as_str()) else {
                continue;
            };
            match relay_msg {
                RelayMessage::Ok {
                    event_id,
                    status,
                    message,
                } => {
                    let id_bytes = event_id.to_bytes();
                    if expected_ids.contains(&id_bytes) {
                        if !status {
                            return Err(TransportError::Relay(format!(
                                "relay rejected event: {message}"
                            )));
                        }
                        pending_ids.remove(&id_bytes);
                    }
                }
                RelayMessage::Closed { message, .. } => {
                    return Err(TransportError::Relay(format!(
                        "relay closed publish connection: {message}"
                    )));
                }
                RelayMessage::Notice(_)
                | RelayMessage::Event { .. }
                | RelayMessage::EndOfStoredEvents(_)
                | RelayMessage::Auth { .. }
                | RelayMessage::Count { .. }
                | RelayMessage::NegMsg { .. }
                | RelayMessage::NegErr { .. } => {}
            }
        }
        Ok(())
    };

    let result = tokio::time::timeout(publish_timeout, exchange)
        .await
        .map_err(|_| {
            TransportError::Relay(format!(
                "timed out waiting for relay OK acknowledgements from {}",
                relay.as_str()
            ))
        })?;

    let _ = socket.close().await;
    result
}
