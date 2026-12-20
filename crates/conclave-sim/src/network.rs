use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::ops::Range;
use std::sync::{Arc, Mutex};

use conclave_transport::traits::{
    InboundEnvelope, InboundStream, MailboxSubscription, OutboundEnvelope, PublishReceipt,
    Transport, TransportError,
};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use tokio::sync::mpsc;

const CHANNEL_CAPACITY: usize = 4_096;

/// Network partition window active during `[start_ms, end_ms)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionWindow {
    pub start_ms: u64,
    pub end_ms: u64,
    pub isolated_mailboxes: Vec<[u8; 32]>,
    pub peer_mailboxes: Vec<[u8; 32]>,
}

impl PartitionWindow {
    /// Isolates a single `mailbox_pk` from sending or receiving any messages during `[start_ms, end_ms)`.
    pub fn isolate_mailbox(mailbox_pk: [u8; 32], start_ms: u64, end_ms: u64) -> Self {
        Self {
            start_ms,
            end_ms,
            isolated_mailboxes: vec![mailbox_pk],
            peer_mailboxes: Vec::new(),
        }
    }

    /// Isolates a group of mailboxes from communicating with any mailbox outside the group.
    pub fn isolate_group(isolated_mailboxes: Vec<[u8; 32]>, start_ms: u64, end_ms: u64) -> Self {
        Self {
            start_ms,
            end_ms,
            isolated_mailboxes,
            peer_mailboxes: Vec::new(),
        }
    }

    /// Creates a split-brain partition blocking traffic between `side_a` and `side_b`.
    pub fn split(side_a: Vec<[u8; 32]>, side_b: Vec<[u8; 32]>, start_ms: u64, end_ms: u64) -> Self {
        Self {
            start_ms,
            end_ms,
            isolated_mailboxes: side_a,
            peer_mailboxes: side_b,
        }
    }

    fn is_active_at(&self, at_ms: u64) -> bool {
        at_ms >= self.start_ms && at_ms < self.end_ms
    }

    fn isolates_mailbox_at(&self, mailbox_pk: &[u8; 32], at_ms: u64) -> bool {
        self.is_active_at(at_ms)
            && self.peer_mailboxes.is_empty()
            && self.isolated_mailboxes.contains(mailbox_pk)
    }

    fn is_split_blocked_at(
        &self,
        sender: Option<&[u8; 32]>,
        recipient: &[u8; 32],
        at_ms: u64,
    ) -> bool {
        if !self.is_active_at(at_ms) || self.peer_mailboxes.is_empty() {
            return false;
        }
        let Some(sender_pk) = sender else {
            return false;
        };
        let s_in_a = self.isolated_mailboxes.contains(sender_pk);
        let s_in_b = self.peer_mailboxes.contains(sender_pk);
        let r_in_a = self.isolated_mailboxes.contains(recipient);
        let r_in_b = self.peer_mailboxes.contains(recipient);
        (s_in_a && r_in_b) || (s_in_b && r_in_a)
    }
}

/// Fault-injection profile controlling [`ChaosNetwork`].
#[derive(Debug, Clone, PartialEq)]
pub struct ChaosConfig {
    pub drop_rate: f64,
    pub duplicate_rate: f64,
    pub latency_range_ms: Range<u64>,
    pub partitions: Vec<PartitionWindow>,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            drop_rate: 0.0,
            duplicate_rate: 0.0,
            latency_range_ms: 10..50,
            partitions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ScheduledDelivery {
    deliver_at_ms: u64,
    seq: u64,
    sender_pk: Option<[u8; 32]>,
    envelope: InboundEnvelope,
}

impl Ord for ScheduledDelivery {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at_ms
            .cmp(&other.deliver_at_ms)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for ScheduledDelivery {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
struct ArchivedEvent {
    published_at_secs: u64,
    envelope: InboundEnvelope,
}

#[derive(Debug)]
struct ChaosNetworkInner {
    rng: ChaCha8Rng,
    now_ms: u64,
    config: ChaosConfig,
    next_seq: u64,
    queue: BinaryHeap<Reverse<ScheduledDelivery>>,
    subscribers: BTreeMap<[u8; 32], Vec<mpsc::Sender<InboundEnvelope>>>,
    catchup_on_heal: BTreeMap<[u8; 32], Vec<InboundEnvelope>>,
    relay_archive: BTreeMap<[u8; 32], Vec<ArchivedEvent>>,
    published_count: u64,
    dropped_count: u64,
    delivered_count: u64,
}

/// Deterministic relay chaos bus implementing [`Transport`] over a virtual clock.
#[derive(Debug, Clone)]
pub struct ChaosNetwork {
    inner: Arc<Mutex<ChaosNetworkInner>>,
}

impl ChaosNetwork {
    /// Creates a new [`ChaosNetwork`] seeded deterministically with `seed`.
    pub fn new(seed: u64, initial_now_ms: u64, config: ChaosConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ChaosNetworkInner {
                rng: ChaCha8Rng::seed_from_u64(seed),
                now_ms: initial_now_ms,
                config,
                next_seq: 1,
                queue: BinaryHeap::new(),
                subscribers: BTreeMap::new(),
                catchup_on_heal: BTreeMap::new(),
                relay_archive: BTreeMap::new(),
                published_count: 0,
                dropped_count: 0,
                delivered_count: 0,
            })),
        }
    }

    /// Returns a sender-tagged [`ChaosEndpoint`] implementing [`Transport`] for a node mailbox.
    pub fn endpoint(&self, sender_mailbox_pk: [u8; 32]) -> ChaosEndpoint {
        ChaosEndpoint {
            network: self.clone(),
            sender_mailbox_pk,
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ChaosNetworkInner>, TransportError> {
        self.inner
            .lock()
            .map_err(|_| TransportError::Other("ChaosNetwork mutex poisoned".into()))
    }

    /// Returns the current virtual clock timestamp in milliseconds.
    pub fn now_ms(&self) -> u64 {
        match self.inner.lock() {
            Ok(g) => g.now_ms,
            Err(poisoned) => poisoned.into_inner().now_ms,
        }
    }

    /// Advances the virtual clock to `new_now_ms` (clamped monotonic).
    pub fn set_now_ms(&self, new_now_ms: u64) {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if new_now_ms > g.now_ms {
            g.now_ms = new_now_ms;
        }
    }

    /// Advances the virtual clock by `delta_ms`.
    pub fn advance_by(&self, delta_ms: u64) -> u64 {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        g.now_ms = g.now_ms.saturating_add(delta_ms);
        g.now_ms
    }

    /// Adds a runtime [`PartitionWindow`] to the chaos schedule.
    pub fn add_partition(&self, window: PartitionWindow) {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        g.config.partitions.push(window);
    }

    /// Returns `true` if `mailbox_pk` is isolated at `at_ms`.
    pub fn is_mailbox_isolated(&self, mailbox_pk: [u8; 32], at_ms: u64) -> bool {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        g.config
            .partitions
            .iter()
            .any(|p| p.isolates_mailbox_at(&mailbox_pk, at_ms))
    }

    /// Returns the number of scheduled deliveries currently waiting in the queue.
    pub fn pending_deliveries(&self) -> usize {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        g.queue.len()
    }

    /// Returns `(published_count, dropped_count, delivered_count)` metrics.
    pub fn metrics(&self) -> (u64, u64, u64) {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        (g.published_count, g.dropped_count, g.delivered_count)
    }

    /// Returns the earliest timestamp `> now_ms` of either a queued delivery or partition end.
    pub fn next_event_ms(&self) -> Option<u64> {
        let g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let q_next = g.queue.peek().map(|r| r.0.deliver_at_ms);
        let part_end_next = g
            .config
            .partitions
            .iter()
            .filter(|p| p.end_ms > g.now_ms)
            .map(|p| p.end_ms)
            .min();
        match (q_next, part_end_next) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Delivers all envelopes whose `deliver_at_ms <= now_ms` plus any healed partition catchups.
    pub fn deliver_due(&self) -> usize {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now_ms = g.now_ms;
        let mut delivered = 0usize;

        // First flush any healed partition catchup queues for mailboxes no longer isolated.
        let healed_pks: Vec<[u8; 32]> = g
            .catchup_on_heal
            .keys()
            .copied()
            .filter(|pk| !is_mailbox_isolated_inner(&g.config.partitions, pk, now_ms))
            .collect();
        for pk in healed_pks {
            if let Some(envs) = g.catchup_on_heal.remove(&pk) {
                for env in envs {
                    if dispatch_to_subscribers(&mut g.subscribers, &env) {
                        g.delivered_count = g.delivered_count.saturating_add(1);
                        delivered = delivered.saturating_add(1);
                    }
                }
            }
        }

        // Next drain priority queue deliveries due at <= now_ms.
        let mut requeue = Vec::new();
        while let Some(Reverse(top)) = g.queue.peek() {
            if top.deliver_at_ms > now_ms {
                break;
            }
            let Some(Reverse(item)) = g.queue.pop() else {
                break;
            };
            let recipient = item.envelope.recipient_nostr_pk;
            if is_mailbox_isolated_inner(&g.config.partitions, &recipient, now_ms) {
                g.catchup_on_heal
                    .entry(recipient)
                    .or_default()
                    .push(item.envelope);
                continue;
            }
            if is_split_blocked_inner(
                &g.config.partitions,
                item.sender_pk.as_ref(),
                &recipient,
                now_ms,
            ) {
                // Keep buffered until split heals or drops on heal.
                requeue.push(ScheduledDelivery {
                    deliver_at_ms: now_ms.saturating_add(1_000),
                    ..item
                });
                continue;
            }

            if dispatch_to_subscribers(&mut g.subscribers, &item.envelope) {
                g.delivered_count = g.delivered_count.saturating_add(1);
                delivered = delivered.saturating_add(1);
            }
        }
        for item in requeue {
            g.queue.push(Reverse(item));
        }

        delivered
    }

    fn publish_from(
        &self,
        sender_pk: Option<[u8; 32]>,
        env: OutboundEnvelope,
    ) -> Result<PublishReceipt, TransportError> {
        let mut g = self.lock()?;
        let now_ms = g.now_ms;

        if let Some(ref s_pk) = sender_pk {
            if is_mailbox_isolated_inner(&g.config.partitions, s_pk, now_ms) {
                return Err(TransportError::Relay(
                    "sender mailbox is partitioned from relays".into(),
                ));
            }
            if is_split_blocked_inner(
                &g.config.partitions,
                Some(s_pk),
                &env.recipient_nostr_pk,
                now_ms,
            ) {
                return Err(TransportError::Relay(
                    "network split blocks route to recipient".into(),
                ));
            }
        }

        let drop_rate = g.config.drop_rate.clamp(0.0, 1.0);
        if drop_rate > 0.0 && g.rng.gen_bool(drop_rate) {
            g.dropped_count = g.dropped_count.saturating_add(1);
            return Err(TransportError::QuorumNotMet {
                acked: 0,
                required: 1,
            });
        }

        g.published_count = g.published_count.saturating_add(1);
        let mut outer_seed = [0u8; 32];
        outer_seed[..8].copy_from_slice(&g.next_seq.to_be_bytes());
        outer_seed[8..16].copy_from_slice(&now_ms.to_be_bytes());
        let primary_outer_id = derive_outer_event_id(&outer_seed, &env.recipient_nostr_pk, &env.sealed_frame);

        let dup_rate = g.config.duplicate_rate.clamp(0.0, 1.0);
        let copies = if dup_rate > 0.0 && g.rng.gen_bool(dup_rate) {
            g.rng.gen_range(2usize..=4usize)
        } else {
            1usize
        };

        let lat_start = g.config.latency_range_ms.start;
        let lat_end = g.config.latency_range_ms.end;
        let now_secs = now_ms / 1_000;

        for copy_idx in 0..copies {
            let latency = if lat_end > lat_start {
                g.rng.gen_range(lat_start..lat_end)
            } else {
                lat_start
            };
            let outer_event_id = if copy_idx == 0 || g.rng.gen_bool(0.5) {
                primary_outer_id
            } else {
                let mut alt_seed = outer_seed;
                alt_seed[16..24].copy_from_slice(&(copy_idx as u64).to_be_bytes());
                derive_outer_event_id(&alt_seed, &env.recipient_nostr_pk, &env.sealed_frame)
            };
            let relay_idx = (copy_idx % 3) + 1;
            let inbound = InboundEnvelope {
                outer_event_id,
                received_via_relay: format!("ws://sim-relay-{relay_idx}.onion"),
                recipient_nostr_pk: env.recipient_nostr_pk,
                sealed_frame: env.sealed_frame.clone(),
            };
            if copy_idx == 0 {
                g.relay_archive
                    .entry(env.recipient_nostr_pk)
                    .or_default()
                    .push(ArchivedEvent {
                        published_at_secs: now_secs,
                        envelope: inbound.clone(),
                    });
            }
            let seq = g.next_seq;
            g.next_seq = seq.saturating_add(1);
            g.queue.push(Reverse(ScheduledDelivery {
                deliver_at_ms: now_ms.saturating_add(latency),
                seq,
                sender_pk,
                envelope: inbound,
            }));
        }

        Ok(PublishReceipt {
            outer_event_id: primary_outer_id,
            acked_relays: 2,
        })
    }

    fn subscribe_inner(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        let mut g = self.lock()?;
        let now_ms = g.now_ms;
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        for sub in mailbox_keys {
            g.subscribers
                .entry(sub.mailbox_pk)
                .or_default()
                .push(tx.clone());
            // Replay relay catchup archive if mailbox is not isolated right now.
            if !is_mailbox_isolated_inner(&g.config.partitions, &sub.mailbox_pk, now_ms) {
                if let Some(archived) = g.relay_archive.get(&sub.mailbox_pk) {
                    for item in archived {
                        if item.published_at_secs >= sub.since_unix_secs {
                            let _ = tx.try_send(item.envelope.clone());
                        }
                    }
                }
            }
        }
        Ok(rx)
    }
}

impl Transport for ChaosNetwork {
    async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        self.publish_from(None, env)
    }

    async fn subscribe_mailboxes(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        self.subscribe_inner(mailbox_keys)
    }
}

/// Per-node sender-tagged handle to [`ChaosNetwork`] implementing [`Transport`].
#[derive(Debug, Clone)]
pub struct ChaosEndpoint {
    network: ChaosNetwork,
    sender_mailbox_pk: [u8; 32],
}

impl ChaosEndpoint {
    /// Returns the sender mailbox public key associated with this endpoint.
    pub fn sender_mailbox_pk(&self) -> [u8; 32] {
        self.sender_mailbox_pk
    }
}

impl Transport for ChaosEndpoint {
    async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        self.network.publish_from(Some(self.sender_mailbox_pk), env)
    }

    async fn subscribe_mailboxes(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        self.network.subscribe_inner(mailbox_keys)
    }
}

fn is_mailbox_isolated_inner(
    partitions: &[PartitionWindow],
    mailbox_pk: &[u8; 32],
    at_ms: u64,
) -> bool {
    partitions
        .iter()
        .any(|p| p.isolates_mailbox_at(mailbox_pk, at_ms))
}

fn is_split_blocked_inner(
    partitions: &[PartitionWindow],
    sender_pk: Option<&[u8; 32]>,
    recipient_pk: &[u8; 32],
    at_ms: u64,
) -> bool {
    partitions
        .iter()
        .any(|p| p.is_split_blocked_at(sender_pk, recipient_pk, at_ms))
}

fn dispatch_to_subscribers(
    subscribers: &mut BTreeMap<[u8; 32], Vec<mpsc::Sender<InboundEnvelope>>>,
    env: &InboundEnvelope,
) -> bool {
    let Some(senders) = subscribers.get_mut(&env.recipient_nostr_pk) else {
        return false;
    };
    let mut delivered_any = false;
    senders.retain(|tx| match tx.try_send(env.clone()) {
        Ok(()) => {
            delivered_any = true;
            true
        }
        Err(mpsc::error::TrySendError::Full(_)) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    });
    delivered_any
}

fn derive_outer_event_id(
    seed: &[u8; 32],
    recipient_pk: &[u8; 32],
    sealed_frame: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.sim-outer-event.v1");
    hasher.update(seed);
    hasher.update(recipient_pk);
    hasher.update(sealed_frame);
    hasher.finalize().into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deterministic_chaos_drops_duplicates_reorders_and_partitions() {
        let cfg = ChaosConfig {
            drop_rate: 0.25,
            duplicate_rate: 1.0,
            latency_range_ms: 50..1_000,
            partitions: vec![PartitionWindow::isolate_mailbox([0x02; 32], 1_000, 5_000)],
        };

        let net1 = ChaosNetwork::new(777, 1_000, cfg.clone());
        let net2 = ChaosNetwork::new(777, 1_000, cfg);

        let ep1_a = net1.endpoint([0x01; 32]);
        let ep2_a = net2.endpoint([0x01; 32]);

        let mut rx1 = net1
            .subscribe_mailboxes(vec![MailboxSubscription {
                mailbox_pk: [0x03; 32],
                since_unix_secs: 0,
            }])
            .await
            .unwrap();
        let mut rx2 = net2
            .subscribe_mailboxes(vec![MailboxSubscription {
                mailbox_pk: [0x03; 32],
                since_unix_secs: 0,
            }])
            .await
            .unwrap();

        let mut ok_ids_1 = Vec::new();
        let mut ok_ids_2 = Vec::new();
        for seq in 0u8..20 {
            let r1 = ep1_a
                .publish(OutboundEnvelope {
                    recipient_nostr_pk: [0x03; 32],
                    sealed_frame: vec![seq; 16],
                })
                .await;
            let r2 = ep2_a
                .publish(OutboundEnvelope {
                    recipient_nostr_pk: [0x03; 32],
                    sealed_frame: vec![seq; 16],
                })
                .await;
            assert_eq!(r1.is_ok(), r2.is_ok());
            if let Ok(rec) = r1 {
                ok_ids_1.push(rec.outer_event_id);
            }
            if let Ok(rec) = r2 {
                ok_ids_2.push(rec.outer_event_id);
            }
        }
        assert_eq!(ok_ids_1, ok_ids_2);
        assert!(ok_ids_1.len() < 20, "25% drop rate must drop some publishes");

        // Isolated mailbox [0x02; 32] cannot publish during [1_000, 5_000).
        let ep_isolated = net1.endpoint([0x02; 32]);
        assert!(
            ep_isolated
                .publish(OutboundEnvelope {
                    recipient_nostr_pk: [0x03; 32],
                    sealed_frame: vec![1, 2, 3],
                })
                .await
                .is_err()
        );

        net1.advance_by(2_000);
        net2.advance_by(2_000);
        let d1 = net1.deliver_due();
        let d2 = net2.deliver_due();
        assert_eq!(d1, d2);
        assert!(d1 >= ok_ids_1.len() * 2, "duplicate_rate=1.0 produces 2-4 copies");

        let mut got1 = Vec::new();
        let mut got2 = Vec::new();
        while let Ok(env) = rx1.try_recv() {
            got1.push(env);
        }
        while let Ok(env) = rx2.try_recv() {
            got2.push(env);
        }
        assert_eq!(got1, got2);
    }
}
