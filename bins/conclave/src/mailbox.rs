use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::time::Duration;

use conclave_core::error::TransitionError;
use conclave_core::types::{ConclaveFrame, VaultId, VaultPhase};
use conclave_crypto::frame::{unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_store::store::{TransitionBatch, VaultStore, WatermarkCursor};
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::nostr_mailbox::{
    CommitOutcome, DEFAULT_MAX_RECONNECT_BACKOFF_MS, DEFAULT_PUBLISH_ACK_TIMEOUT,
    DEFAULT_RECONNECT_BACKOFF_MS, NostrTransport, RelayConfig, RelayEvent, WatermarkUpdate,
};
use conclave_transport::tor::{RoutePolicy, TorMode, TransportStatus};
use conclave_transport::traits::{
    InboundEnvelope, InboundStream, MailboxSubscription, OutboundEnvelope, Transport,
    TransportError,
};
use conclave_wallet::backend::{WalletBackend, WalletError};
use tokio::sync::mpsc;
use url::Url;

use crate::coordinator::Coordinator;
use crate::effects::AppError;
use crate::offline::LocalMode;

const MAX_PENDING_UNSEAL: usize = 64;
const MAX_INBOUND_PER_PUMP: usize = 512;
const MAX_RECENT_OUTER_IDS: usize = 16_384;
const MAX_BACKOFF_SHIFT: u32 = 8;

/// Extended transport contract used by [`crate::vault::VaultRuntime`] for live Nostr
/// key management, outer dedup seeding, delivery confirmation, and EOSE watermark barriers.
pub trait VaultTransport: Transport {
    const MODE: LocalMode = LocalMode::Online;

    /// Returns the most recently observed Tor / transport reachability status.
    fn status(&self) -> TransportStatus {
        TransportStatus::Ready
    }

    /// Takes ownership of the bounded [`RelayEvent`] stream (`EOSE` and disconnections).
    fn take_events(&mut self) -> Option<mpsc::Receiver<RelayEvent>> {
        None
    }

    /// Registers additional [`MailboxKeys`] (such as temporary rendezvous keys) for decryption.
    fn register_mailbox_keys(&self, _keys: MailboxKeys) {}

    /// Seeds outer Nostr event IDs from durable storage for pre-decryption dedup across restarts.
    fn seed_seen_outer_events(&self, _ids: Vec<[u8; 32]>) {}

    /// Marks an emitted [`InboundEnvelope`] as durably committed, returning all outer chunk IDs
    /// and any newly unblocked durable EOSE watermarks.
    fn confirm_delivery(&self, _mailbox_pk: [u8; 32], outer_event_id: [u8; 32]) -> CommitOutcome {
        CommitOutcome {
            completed_outer_ids: vec![outer_event_id],
            advanced_watermarks: Vec::new(),
        }
    }

    /// Returns all currently barrier-cleared `(relay, mailbox_pk, watermark_unix_secs)` cursors.
    fn eligible_watermarks(&self) -> Vec<WatermarkUpdate> {
        Vec::new()
    }
}

impl VaultTransport for NostrTransport {
    fn status(&self) -> TransportStatus {
        NostrTransport::status(self)
    }

    fn take_events(&mut self) -> Option<mpsc::Receiver<RelayEvent>> {
        NostrTransport::take_events(self)
    }

    fn register_mailbox_keys(&self, keys: MailboxKeys) {
        NostrTransport::register_mailbox_keys(self, keys);
    }

    fn seed_seen_outer_events(&self, ids: Vec<[u8; 32]>) {
        NostrTransport::seed_seen_outer_events(self, ids);
    }

    fn confirm_delivery(&self, mailbox_pk: [u8; 32], outer_event_id: [u8; 32]) -> CommitOutcome {
        NostrTransport::confirm_delivery(self, mailbox_pk, outer_event_id)
    }

    fn eligible_watermarks(&self) -> Vec<WatermarkUpdate> {
        NostrTransport::eligible_watermarks(self)
    }
}

/// Factory constructing per-vault [`VaultTransport`] instances.
pub trait TransportFactory: Send + Sync {
    type Transport: VaultTransport;

    fn create_transport(
        &self,
        vault_id: &VaultId,
        relay_urls: &[String],
        keys: MailboxKeys,
    ) -> impl Future<Output = Result<Self::Transport, AppError>> + Send;
}

/// Production [`TransportFactory`] creating per-vault stream-isolated [`NostrTransport`] adapters.
#[derive(Debug, Clone)]
pub struct NostrTransportFactory {
    route_template: RoutePolicy,
    min_write_quorum: Option<usize>,
    reconnect_backoff_ms: u64,
    max_reconnect_backoff_ms: u64,
    publish_timeout: Duration,
}

impl NostrTransportFactory {
    /// Creates a [`NostrTransportFactory`] from a base Tor [`RoutePolicy`].
    pub fn new(route_template: RoutePolicy) -> Self {
        Self {
            route_template,
            min_write_quorum: None,
            reconnect_backoff_ms: DEFAULT_RECONNECT_BACKOFF_MS,
            max_reconnect_backoff_ms: DEFAULT_MAX_RECONNECT_BACKOFF_MS,
            publish_timeout: DEFAULT_PUBLISH_ACK_TIMEOUT,
        }
    }

    /// Overrides the minimum relay write quorum (`None` uses `min(2, distinct_relays)`).
    pub fn with_quorum(mut self, quorum: Option<usize>) -> Self {
        self.min_write_quorum = quorum;
        self
    }

    /// Overrides the base relay reconnect backoff in milliseconds.
    pub fn with_reconnect_backoff_ms(mut self, backoff_ms: u64) -> Self {
        self.reconnect_backoff_ms = backoff_ms;
        self
    }

    /// Overrides the maximum relay reconnect backoff in milliseconds.
    pub fn with_max_reconnect_backoff_ms(mut self, max_backoff_ms: u64) -> Self {
        self.max_reconnect_backoff_ms = max_backoff_ms;
        self
    }

    /// Overrides the per-relay publish `OK` wait timeout.
    pub fn with_publish_timeout(mut self, timeout: Duration) -> Self {
        self.publish_timeout = timeout;
        self
    }
}

impl TransportFactory for NostrTransportFactory {
    type Transport = NostrTransport;

    async fn create_transport(
        &self,
        vault_id: &VaultId,
        relay_urls: &[String],
        keys: MailboxKeys,
    ) -> Result<Self::Transport, AppError> {
        let urls = parse_relay_urls(relay_urls)?;
        let mut relay_cfg = RelayConfig::new(urls)
            .with_reconnect_backoff_ms(self.reconnect_backoff_ms)
            .with_max_reconnect_backoff_ms(self.max_reconnect_backoff_ms)
            .with_publish_timeout(self.publish_timeout);
        if let Some(q) = self.min_write_quorum {
            relay_cfg = relay_cfg.with_quorum(q);
        }
        relay_cfg.validate()?;

        let per_vault_route = per_vault_route_policy(&self.route_template, vault_id)?;
        Ok(NostrTransport::new(relay_cfg, keys, per_vault_route)?)
    }
}

pub(crate) fn parse_relay_urls(relay_urls: &[String]) -> Result<Vec<Url>, AppError> {
    if relay_urls.is_empty() {
        return Err(AppError::InvalidInput(
            "at least one relay URL is required".into(),
        ));
    }
    let mut out = Vec::with_capacity(relay_urls.len());
    for raw in relay_urls {
        let parsed = Url::parse(raw)
            .map_err(|_| AppError::InvalidInput("invalid relay URL format".into()))?;
        if parsed.scheme() != "ws" && parsed.scheme() != "wss" {
            return Err(AppError::InvalidInput(
                "relay URL must use ws:// or wss://".into(),
            ));
        }
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(AppError::InvalidInput("relay URL missing host".into()));
        }
        out.push(parsed);
    }
    Ok(out)
}

/// Parses, normalizes (canonical scheme/host/trailing slash via `url::Url`), and deduplicates
/// relay URLs in declaration order to match `NostrTransport` watermark keys.
pub(crate) fn normalize_relay_urls(relay_urls: &[String]) -> Result<Vec<String>, AppError> {
    let parsed = parse_relay_urls(relay_urls)?;
    let mut seen = HashSet::with_capacity(parsed.len());
    let mut normalized = Vec::with_capacity(parsed.len());
    for url in parsed {
        let canonical = url.as_str().to_string();
        if seen.insert(canonical.clone()) {
            normalized.push(canonical);
        }
    }
    Ok(normalized)
}

fn per_vault_route_policy(
    template: &RoutePolicy,
    vault_id: &VaultId,
) -> Result<RoutePolicy, AppError> {
    if template.mode == TorMode::Disabled {
        return Ok(RoutePolicy::disabled());
    }
    let short_id = hex::encode(&vault_id[..8]);
    let prefix = template.vault_tag.trim();
    let tag = if prefix.is_empty() {
        format!("vault-{short_id}")
    } else {
        let max_prefix = 255usize.saturating_sub(1 + short_id.len());
        let clipped: String = prefix.chars().take(max_prefix).collect();
        if clipped.is_empty() {
            format!("vault-{short_id}")
        } else {
            format!("{clipped}-{short_id}")
        }
    };
    Ok(RoutePolicy::new(
        template.mode,
        template.socks5_proxy.clone(),
        tag,
    )?)
}

#[derive(Debug, Clone, Copy, Default)]
struct OutboxRetryState {
    attempts: u32,
    next_retry_ms: u64,
}

enum UnsealOutcome {
    Unsealed(Box<ConclaveFrame>),
    AwaitingVaultKey,
    Rejected,
}

/// Manages mailbox subscriptions, envelope authentication/unsealing, EOSE watermark commits,
/// and per-recipient outbox delivery with exponential backoff.
#[derive(Debug)]
pub(crate) struct MailboxDriver {
    member_nostr_pk: [u8; 32],
    rendezvous_retired: bool,
    personal_stream: InboundStream,
    rendezvous_stream: Option<InboundStream>,
    events_rx: Option<mpsc::Receiver<RelayEvent>>,
    pending_unseal: VecDeque<InboundEnvelope>,
    retry_inbound: VecDeque<InboundEnvelope>,
    recent_outer_set: HashSet<[u8; 32]>,
    outbox_backoff: BTreeMap<u64, OutboxRetryState>,
    transport_backoff_until_ms: u64,
    transport_backoff_attempts: u32,
    last_persisted_watermarks: HashMap<(String, [u8; 32]), u64>,
    last_transport_error: Option<String>,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
}

impl MailboxDriver {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn connect<T: VaultTransport>(
        store: &VaultStore,
        transport: &mut T,
        bootstrap: &RoomBootstrapSecrets,
        identity: &MemberIdentity,
        relay_urls: &[String],
        pinned_roster: bool,
        recent_outer_ids: &[[u8; 32]],
        base_backoff_ms: u64,
        max_backoff_ms: u64,
    ) -> Result<Self, AppError> {
        let normalized_relays = if T::MODE == LocalMode::Offline {
            Vec::new()
        } else {
            normalize_relay_urls(relay_urls)?
        };
        let member_nostr_pk = identity.nostr_pubkey()?;
        let rendezvous_nostr_pk = bootstrap.rendezvous_nostr_pk()?;

        if !pinned_roster {
            let rdv_keys = MailboxKeys::from_bootstrap_rendezvous(bootstrap)?;
            transport.register_mailbox_keys(rdv_keys);
        }
        if !recent_outer_ids.is_empty() {
            transport.seed_seen_outer_events(recent_outer_ids.to_vec());
        }
        let recent_outer_set: HashSet<[u8; 32]> = recent_outer_ids.iter().copied().collect();

        let events_rx = transport.take_events();
        let mut last_persisted_watermarks = HashMap::new();
        let member_since = compute_mailbox_floor(
            store,
            &normalized_relays,
            member_nostr_pk,
            &mut last_persisted_watermarks,
        )?;
        let personal_stream = transport
            .subscribe_mailboxes(vec![MailboxSubscription {
                mailbox_pk: member_nostr_pk,
                since_unix_secs: member_since,
            }])
            .await?;

        let rendezvous_stream = if !pinned_roster {
            let rdv_since = compute_mailbox_floor(
                store,
                &normalized_relays,
                rendezvous_nostr_pk,
                &mut last_persisted_watermarks,
            )?;
            Some(
                transport
                    .subscribe_mailboxes(vec![MailboxSubscription {
                        mailbox_pk: rendezvous_nostr_pk,
                        since_unix_secs: rdv_since,
                    }])
                    .await?,
            )
        } else {
            None
        };

        Ok(Self {
            member_nostr_pk,
            rendezvous_retired: pinned_roster,
            personal_stream,
            rendezvous_stream,
            events_rx,
            pending_unseal: VecDeque::new(),
            retry_inbound: VecDeque::new(),
            recent_outer_set,
            outbox_backoff: BTreeMap::new(),
            transport_backoff_until_ms: 0,
            transport_backoff_attempts: 0,
            last_persisted_watermarks,
            last_transport_error: None,
            base_backoff_ms: base_backoff_ms.max(1),
            max_backoff_ms: max_backoff_ms.max(base_backoff_ms.max(1)),
        })
    }

    pub(crate) fn rendezvous_retired(&self) -> bool {
        self.rendezvous_retired
    }

    pub(crate) fn pending_unseal_len(&self) -> usize {
        self.pending_unseal.len()
    }

    pub(crate) fn last_transport_error(&self) -> Option<&str> {
        self.last_transport_error.as_deref()
    }

    pub(crate) fn next_retry_at_ms(&self) -> Option<u64> {
        let entry_min = self.outbox_backoff.values().map(|s| s.next_retry_ms).min();
        if self.transport_backoff_until_ms > 0 {
            Some(match entry_min {
                Some(m) => m.min(self.transport_backoff_until_ms),
                None => self.transport_backoff_until_ms,
            })
        } else {
            entry_min
        }
    }

    pub(crate) fn drain_relay_events(&mut self) {
        let Some(ref mut rx) = self.events_rx else {
            return;
        };
        while let Ok(ev) = rx.try_recv() {
            match ev {
                RelayEvent::Disconnected { reason, .. } => {
                    self.last_transport_error = Some(reason);
                }
                RelayEvent::Reconnected { .. } => {
                    self.last_transport_error = None;
                }
                RelayEvent::Eose { .. } => {}
            }
        }
    }

    pub(crate) async fn drain_and_apply<W: WalletBackend, T: VaultTransport>(
        &mut self,
        now_ms: u64,
        coordinator: &mut Coordinator<W, T>,
        recent_outer_ids: &mut Vec<[u8; 32]>,
    ) -> Result<bool, AppError> {
        self.drain_relay_events();
        let mut meta_dirty = false;

        let mut work_queue = std::mem::take(&mut self.retry_inbound);
        if coordinator.k_vault().is_some() && !self.pending_unseal.is_empty() {
            while let Some(env) = self.pending_unseal.pop_front() {
                work_queue.push_back(env);
            }
        }
        if let Some(ref mut rdv) = self.rendezvous_stream {
            for _ in 0..MAX_INBOUND_PER_PUMP {
                match rdv.try_recv() {
                    Ok(env) => work_queue.push_back(env),
                    Err(_) => break,
                }
            }
        }
        for _ in 0..MAX_INBOUND_PER_PUMP {
            match self.personal_stream.try_recv() {
                Ok(env) => work_queue.push_back(env),
                Err(_) => break,
            }
        }

        let vault_id = coordinator.state().vault_id;
        while let Some(env) = work_queue.pop_front() {
            if matches!(coordinator.state().phase, VaultPhase::Faulted(_)) {
                break;
            }

            if coordinator
                .store()
                .is_outer_event_seen(env.outer_event_id)?
            {
                let outcome = coordinator
                    .transport()
                    .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                if self.persist_commit_outcome(
                    coordinator.store(),
                    now_ms,
                    outcome,
                    true,
                    recent_outer_ids,
                )? {
                    meta_dirty = true;
                }
                continue;
            }

            let frame = match unseal_inbound_envelope(
                &env,
                &vault_id,
                coordinator.k_vault(),
                coordinator.bootstrap(),
                self.member_nostr_pk,
            ) {
                UnsealOutcome::Unsealed(frame) => *frame,
                UnsealOutcome::AwaitingVaultKey => {
                    if self.pending_unseal.len() < MAX_PENDING_UNSEAL {
                        self.pending_unseal.push_back(env);
                    } else {
                        let outcome = coordinator
                            .transport()
                            .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                        let _ = self.persist_commit_outcome(
                            coordinator.store(),
                            now_ms,
                            outcome,
                            false,
                            recent_outer_ids,
                        )?;
                    }
                    continue;
                }
                UnsealOutcome::Rejected => {
                    let outcome = coordinator
                        .transport()
                        .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                    let _ = self.persist_commit_outcome(
                        coordinator.store(),
                        now_ms,
                        outcome,
                        false,
                        recent_outer_ids,
                    )?;
                    continue;
                }
            };

            if frame.vault_id != vault_id {
                let outcome = coordinator
                    .transport()
                    .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                let _ = self.persist_commit_outcome(
                    coordinator.store(),
                    now_ms,
                    outcome,
                    false,
                    recent_outer_ids,
                )?;
                continue;
            }

            let Ok(msg_id) = verify_frame(&frame) else {
                let outcome = coordinator
                    .transport()
                    .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                let _ = self.persist_commit_outcome(
                    coordinator.store(),
                    now_ms,
                    outcome,
                    false,
                    recent_outer_ids,
                )?;
                continue;
            };

            // A fresh wrap of an applied offline original requests a new
            // receipt. The coordinator handles this without running the FSM.
            match coordinator
                .accept_authenticated(now_ms, frame, &env.sealed_frame, false)
                .await
            {
                Ok(_) => {
                    let outcome = coordinator
                        .transport()
                        .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                    if self.persist_commit_outcome(
                        coordinator.store(),
                        now_ms,
                        outcome,
                        true,
                        recent_outer_ids,
                    )? {
                        meta_dirty = true;
                    }
                    if coordinator.k_vault().is_some() && !self.pending_unseal.is_empty() {
                        let buffered = std::mem::take(&mut self.pending_unseal);
                        for pending in buffered.into_iter().rev() {
                            work_queue.push_front(pending);
                        }
                    }
                }
                Err(AppError::Transition(TransitionError::FutureBufferFull { .. })) => {
                    // Drop only the over-quota envelope; do not record it as seen so restart
                    // within the 50h lookback can still replay it if legitimate.
                    let outcome = coordinator
                        .transport()
                        .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                    let _ = self.persist_commit_outcome(
                        coordinator.store(),
                        now_ms,
                        outcome,
                        false,
                        recent_outer_ids,
                    )?;
                }
                Err(
                    AppError::Transition(_)
                    | AppError::Crypto(_)
                    | AppError::Verification(_)
                    | AppError::Protocol(_)
                    | AppError::InvalidInput(_),
                ) => {
                    let outcome = coordinator
                        .transport()
                        .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                    let _ = self.persist_commit_outcome(
                        coordinator.store(),
                        now_ms,
                        outcome,
                        false,
                        recent_outer_ids,
                    )?;
                }
                Err(AppError::HaltedPendingRecovery { .. }) => {
                    if coordinator.store().is_frame_applied(msg_id)? {
                        let outcome = coordinator
                            .transport()
                            .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                        if self.persist_commit_outcome(
                            coordinator.store(),
                            now_ms,
                            outcome,
                            true,
                            recent_outer_ids,
                        )? {
                            meta_dirty = true;
                        }
                    } else {
                        self.retry_inbound.push_back(env);
                    }
                }
                Err(
                    err @ (AppError::Wallet(
                        WalletError::Transport(_)
                        | WalletError::ProcessUnavailable(_)
                        | WalletError::Io(_),
                    )
                    | AppError::Store(_)),
                ) => {
                    if coordinator.store().is_frame_applied(msg_id)? {
                        let outcome = coordinator
                            .transport()
                            .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                        if self.persist_commit_outcome(
                            coordinator.store(),
                            now_ms,
                            outcome,
                            true,
                            recent_outer_ids,
                        )? {
                            meta_dirty = true;
                        }
                    } else {
                        self.retry_inbound.push_back(env);
                        for rest in work_queue {
                            self.retry_inbound.push_back(rest);
                        }
                        self.persist_eligible_watermarks(
                            coordinator.transport(),
                            coordinator.store(),
                            now_ms,
                        )?;
                        return Err(err);
                    }
                }
                Err(AppError::Wallet(_)) => {
                    if coordinator.store().is_frame_applied(msg_id)? {
                        let outcome = coordinator
                            .transport()
                            .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                        if self.persist_commit_outcome(
                            coordinator.store(),
                            now_ms,
                            outcome,
                            true,
                            recent_outer_ids,
                        )? {
                            meta_dirty = true;
                        }
                    } else {
                        let outcome = coordinator
                            .transport()
                            .confirm_delivery(env.recipient_nostr_pk, env.outer_event_id);
                        let _ = self.persist_commit_outcome(
                            coordinator.store(),
                            now_ms,
                            outcome,
                            false,
                            recent_outer_ids,
                        )?;
                    }
                }
                Err(err) => {
                    self.retry_inbound.push_back(env);
                    for rest in work_queue {
                        self.retry_inbound.push_back(rest);
                    }
                    return Err(err);
                }
            }
        }

        self.persist_eligible_watermarks(coordinator.transport(), coordinator.store(), now_ms)?;
        Ok(meta_dirty)
    }

    pub(crate) async fn maybe_retire_rendezvous<W: WalletBackend, T: VaultTransport>(
        &mut self,
        _coordinator: &mut Coordinator<W, T>,
    ) -> Result<bool, AppError> {
        if !_coordinator.state().pinned_roster || self.rendezvous_retired {
            return Ok(false);
        }
        if let Some(mut rdv) = self.rendezvous_stream.take() {
            while let Ok(env) = rdv.try_recv() {
                self.retry_inbound.push_back(env);
            }
        }
        self.rendezvous_retired = true;
        Ok(true)
    }

    pub(crate) fn persist_eligible_watermarks<T: VaultTransport>(
        &mut self,
        transport: &T,
        store: &VaultStore,
        now_ms: u64,
    ) -> Result<(), AppError> {
        let updates = transport.eligible_watermarks();
        let mut to_commit = Vec::new();
        for wm in updates {
            let key = (wm.relay.clone(), wm.mailbox_pk);
            let prev = self
                .last_persisted_watermarks
                .get(&key)
                .copied()
                .unwrap_or(0);
            if wm.watermark_unix_secs > prev {
                to_commit.push(WatermarkCursor {
                    relay: wm.relay.clone(),
                    mailbox: wm.mailbox_pk,
                    watermark_unix_secs: wm.watermark_unix_secs,
                    updated_at_ms: now_ms,
                });
            }
        }
        if !to_commit.is_empty() {
            store.commit_transition(&TransitionBatch {
                watermarks: to_commit.clone(),
                ..TransitionBatch::default()
            })?;
            for cursor in to_commit {
                self.last_persisted_watermarks
                    .insert((cursor.relay, cursor.mailbox), cursor.watermark_unix_secs);
            }
        }
        Ok(())
    }

    pub(crate) async fn flush_outbox_with_backoff<W: WalletBackend, T: VaultTransport>(
        &mut self,
        now_ms: u64,
        coordinator: &mut Coordinator<W, T>,
    ) -> Result<(), AppError> {
        if T::MODE == LocalMode::Offline {
            return Ok(());
        }
        let entries = coordinator.store().list_outbox()?;
        let active_seqs: HashSet<u64> = entries.iter().map(|e| e.seq).collect();
        self.outbox_backoff
            .retain(|seq, _| active_seqs.contains(seq));

        if entries.is_empty() || self.transport_backoff_until_ms > now_ms {
            return Ok(());
        }

        let mut to_remove = Vec::new();
        let mut to_requeue = Vec::new();
        let mut consecutive_failures = 0usize;

        for entry in entries {
            if consecutive_failures >= 2 {
                break;
            }
            if self
                .outbox_backoff
                .get(&entry.seq)
                .is_some_and(|st| st.next_retry_ms > now_ms)
            {
                continue;
            }
            if entry.recipient_nostr_pks.is_empty() {
                to_remove.push(entry.seq);
                self.outbox_backoff.remove(&entry.seq);
                continue;
            }

            let mut remaining_pks = Vec::new();
            let mut hit_tor_offline = false;
            let mut last_err: Option<TransportError> = None;

            for &pk in &entry.recipient_nostr_pks {
                match coordinator
                    .transport()
                    .publish(OutboundEnvelope {
                        recipient_nostr_pk: pk,
                        sealed_frame: entry.sealed_frame.clone(),
                    })
                    .await
                {
                    Ok(_) => {
                        self.transport_backoff_attempts = 0;
                        self.transport_backoff_until_ms = 0;
                        self.last_transport_error = None;
                        consecutive_failures = 0;
                    }
                    Err(err @ TransportError::TorUnreachable(_)) => {
                        remaining_pks.push(pk);
                        hit_tor_offline = true;
                        last_err = Some(err);
                        break;
                    }
                    Err(err) => {
                        remaining_pks.push(pk);
                        if last_err.is_none() {
                            last_err = Some(err);
                        }
                    }
                }
            }

            if remaining_pks.is_empty() {
                to_remove.push(entry.seq);
                self.outbox_backoff.remove(&entry.seq);
            } else {
                if remaining_pks.len() < entry.recipient_nostr_pks.len() {
                    to_remove.push(entry.seq);
                    to_requeue.push(conclave_store::OutboxBatchItem {
                        epoch: entry.epoch,
                        recipient_nostr_pks: remaining_pks,
                        sealed_frame: entry.sealed_frame,
                        created_at_ms: entry.created_at_ms,
                    });
                }
                if let Some(err) = last_err {
                    self.last_transport_error = Some(err.to_string());
                }
                let prev = self
                    .outbox_backoff
                    .get(&entry.seq)
                    .copied()
                    .unwrap_or_default();
                let attempts = prev.attempts.saturating_add(1);
                let delay = compute_backoff_ms(self.base_backoff_ms, self.max_backoff_ms, attempts);
                self.outbox_backoff.insert(
                    entry.seq,
                    OutboxRetryState {
                        attempts,
                        next_retry_ms: now_ms.saturating_add(delay),
                    },
                );
                if hit_tor_offline {
                    self.transport_backoff_attempts =
                        self.transport_backoff_attempts.saturating_add(1);
                    let tor_delay = compute_backoff_ms(
                        self.base_backoff_ms,
                        self.max_backoff_ms,
                        self.transport_backoff_attempts,
                    );
                    self.transport_backoff_until_ms = now_ms.saturating_add(tor_delay);
                    break;
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
            }
        }

        if !to_remove.is_empty() || !to_requeue.is_empty() {
            coordinator.store().commit_transition(&TransitionBatch {
                outbox: to_requeue,
                remove_outbox: to_remove,
                ..TransitionBatch::default()
            })?;
        }
        Ok(())
    }

    fn persist_commit_outcome(
        &mut self,
        store: &VaultStore,
        now_ms: u64,
        outcome: CommitOutcome,
        persist_seen_outer: bool,
        recent_outer_ids: &mut Vec<[u8; 32]>,
    ) -> Result<bool, AppError> {
        let seen_at_secs = now_ms / 1_000;
        let seen_outer_events: Vec<([u8; 32], u64)> = if persist_seen_outer {
            outcome
                .completed_outer_ids
                .iter()
                .map(|&id| (id, seen_at_secs))
                .collect()
        } else {
            Vec::new()
        };

        let mut watermarks = Vec::new();
        for wm in outcome.advanced_watermarks {
            let key = (wm.relay.clone(), wm.mailbox_pk);
            let prev = self
                .last_persisted_watermarks
                .get(&key)
                .copied()
                .unwrap_or(0);
            if wm.watermark_unix_secs > prev {
                watermarks.push(WatermarkCursor {
                    relay: wm.relay,
                    mailbox: wm.mailbox_pk,
                    watermark_unix_secs: wm.watermark_unix_secs,
                    updated_at_ms: now_ms,
                });
            }
        }

        if !seen_outer_events.is_empty() || !watermarks.is_empty() {
            store.commit_transition(&TransitionBatch {
                seen_outer_events: seen_outer_events.clone(),
                watermarks: watermarks.clone(),
                ..TransitionBatch::default()
            })?;
            for cursor in watermarks {
                self.last_persisted_watermarks
                    .insert((cursor.relay, cursor.mailbox), cursor.watermark_unix_secs);
            }
        }

        let mut added_recent = false;
        if persist_seen_outer {
            for (id, _) in seen_outer_events {
                if self.recent_outer_set.insert(id) {
                    recent_outer_ids.push(id);
                    added_recent = true;
                }
            }
            if recent_outer_ids.len() > MAX_RECENT_OUTER_IDS {
                let excess = recent_outer_ids.len() - MAX_RECENT_OUTER_IDS;
                for removed in recent_outer_ids.drain(..excess) {
                    self.recent_outer_set.remove(&removed);
                }
                added_recent = true;
            }
        }
        Ok(added_recent)
    }
}

fn unseal_inbound_envelope(
    env: &InboundEnvelope,
    vault_id: &VaultId,
    k_vault: Option<[u8; 32]>,
    bootstrap: &RoomBootstrapSecrets,
    member_nostr_pk: [u8; 32],
) -> UnsealOutcome {
    match k_vault {
        Some(kv) => {
            if let Ok(frame) = unseal_frame(&env.sealed_frame, vault_id, &kv) {
                return UnsealOutcome::Unsealed(Box::new(frame));
            }
            match unseal_frame(&env.sealed_frame, vault_id, bootstrap.k_bootstrap()) {
                Ok(frame) if crate::delivery::bootstrap_payload(&frame.payload) => {
                    UnsealOutcome::Unsealed(Box::new(frame))
                }
                _ => UnsealOutcome::Rejected,
            }
        }
        None => match unseal_frame(&env.sealed_frame, vault_id, bootstrap.k_bootstrap()) {
            Ok(frame) if crate::delivery::bootstrap_payload(&frame.payload) => {
                UnsealOutcome::Unsealed(Box::new(frame))
            }
            Ok(_) => UnsealOutcome::Rejected,
            Err(_) if env.recipient_nostr_pk == member_nostr_pk => UnsealOutcome::AwaitingVaultKey,
            Err(_) => UnsealOutcome::Rejected,
        },
    }
}

fn compute_mailbox_floor(
    store: &VaultStore,
    relay_urls: &[String],
    mailbox_pk: [u8; 32],
    cache: &mut HashMap<(String, [u8; 32]), u64>,
) -> Result<u64, AppError> {
    let mut min_floor: Option<u64> = None;
    for relay in relay_urls {
        let wm = store.watermark(relay, mailbox_pk)?.unwrap_or(0);
        if wm > 0 {
            cache.insert((relay.clone(), mailbox_pk), wm);
        }
        min_floor = Some(match min_floor {
            Some(cur) => cur.min(wm),
            None => wm,
        });
    }
    Ok(min_floor.unwrap_or(0))
}

fn compute_backoff_ms(base_ms: u64, max_ms: u64, attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(MAX_BACKOFF_SHIFT);
    base_ms.saturating_mul(1u64 << shift).min(max_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use conclave_store::at_rest::{KdfParams, MasterKey, ensure_private_dir};
    use conclave_store::store::TransitionBatch;
    use conclave_transport::traits::{OutboundEnvelope, PublishReceipt, Transport};
    use std::sync::Mutex;
    use tempfile::TempDir;

    #[derive(Debug)]
    struct DummyTransport {
        subscribed: Mutex<Vec<MailboxSubscription>>,
    }

    impl Transport for DummyTransport {
        async fn subscribe_mailboxes(
            &self,
            subs: Vec<MailboxSubscription>,
        ) -> Result<InboundStream, TransportError> {
            if let Ok(mut guard) = self.subscribed.lock() {
                guard.extend(subs);
            }
            let (_tx, rx) = mpsc::channel(4);
            Ok(rx)
        }

        async fn publish(
            &self,
            _envelope: OutboundEnvelope,
        ) -> Result<PublishReceipt, TransportError> {
            Ok(PublishReceipt {
                outer_event_id: [0u8; 32],
                acked_relays: 0,
            })
        }
    }

    impl VaultTransport for DummyTransport {}

    #[test]
    fn normalize_relay_urls_canonicalizes_and_deduplicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = vec![
            "wss://NOS.LOL".to_string(),
            "wss://nos.lol:443/".to_string(),
            "ws://127.0.0.1:7777".to_string(),
            "ws://127.0.0.1:7777/".to_string(),
        ];
        let out = normalize_relay_urls(&input)?;
        assert_eq!(
            out,
            vec![
                "wss://nos.lol/".to_string(),
                "ws://127.0.0.1:7777/".to_string(),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn mailbox_connect_finds_persisted_watermark_for_uppercase_and_no_slash_urls()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let data_dir = tmp.path().join("data");
        ensure_private_dir(&data_dir)?;
        let salt = MasterKey::load_or_create_salt(&data_dir)?;
        let mk = MasterKey::derive_from_passphrase(b"pw", &salt, KdfParams::fast_for_tests())?;
        let bootstrap = RoomBootstrapSecrets::from_seed([0x33; 32]);
        let vault_id = bootstrap.vault_id();
        let vault_dir = data_dir.join("vault");
        ensure_private_dir(&vault_dir)?;
        let store = VaultStore::open(&vault_dir, vault_id, &mk)?;
        let id = MemberIdentity::from_master_secret([0x44; 32]);
        let member_pk = id.nostr_pubkey()?;

        store.commit_transition(&TransitionBatch {
            watermarks: vec![WatermarkCursor {
                relay: "wss://nos.lol/".to_string(),
                mailbox: member_pk,
                watermark_unix_secs: 1_700_500_000,
                updated_at_ms: 1_000,
            }],
            ..TransitionBatch::default()
        })?;

        let mut transport = DummyTransport {
            subscribed: Mutex::new(Vec::new()),
        };
        let driver = MailboxDriver::connect(
            &store,
            &mut transport,
            &bootstrap,
            &id,
            &[
                "wss://NOS.LOL".to_string(),
                "wss://nos.lol:443/".to_string(),
            ],
            true,
            &[],
            100,
            1_000,
        )
        .await?;

        let subscribed = transport
            .subscribed
            .into_inner()
            .map_err(|_| "poisoned mutex")?;
        assert_eq!(
            subscribed,
            vec![MailboxSubscription {
                mailbox_pk: member_pk,
                since_unix_secs: 1_700_500_000,
            }]
        );
        assert_eq!(
            driver
                .last_persisted_watermarks
                .get(&("wss://nos.lol/".to_string(), member_pk))
                .copied(),
            Some(1_700_500_000)
        );
        Ok(())
    }
}
