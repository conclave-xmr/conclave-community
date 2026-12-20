use std::future::Future;

use conclave_crypto::error::CryptoError;

/// Outbound gift-wrapped envelope targeted at a single Nostr mailbox public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundEnvelope {
    pub recipient_nostr_pk: [u8; 32],
    /// AEAD + bucket-padded `SealedConclaveFrame`.
    pub sealed_frame: Vec<u8>,
}

/// Inbound gift-wrapped envelope received from a relay or simulated chaos bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundEnvelope {
    pub outer_event_id: [u8; 32],
    pub received_via_relay: String,
    pub recipient_nostr_pk: [u8; 32],
    pub sealed_frame: Vec<u8>,
}

/// Receipt returned once a published envelope satisfies the configured write quorum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishReceipt {
    pub outer_event_id: [u8; 32],
    pub acked_relays: usize,
}

/// Subscription target for an individual Nostr mailbox (`kind: 1059`, `#p` filter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxSubscription {
    pub mailbox_pk: [u8; 32],
    pub since_unix_secs: u64,
}

/// Asynchronous stream of inbound gift-wrapped envelopes produced by [`Transport::subscribe_mailboxes`].
pub type InboundStream = tokio::sync::mpsc::Receiver<InboundEnvelope>;

/// Errors returned by [`Transport`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("Tor SOCKS5 proxy unreachable (fail-closed): {0}")]
    TorUnreachable(String),
    #[error("relay write quorum not met: acknowledged {acked}, required {required}")]
    QuorumNotMet { acked: usize, required: usize },
    #[error("relay error: {0}")]
    Relay(String),
    #[error("transport connection closed")]
    ConnectionClosed,
    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("transport error: {0}")]
    Other(String),
}

/// Relay-agnostic asynchronous mailbox transport (`Nostr` + `Tor` or `conclave-sim` chaos bus).
pub trait Transport: Send + Sync {
    /// Publish a gift-wrapped envelope to all configured write relays, succeeding once
    /// `min_write_quorum` relays acknowledge (`OK` message).
    fn publish(
        &self,
        env: OutboundEnvelope,
    ) -> impl Future<Output = Result<PublishReceipt, TransportError>> + Send;

    /// Subscribe to gift-wrapped events (`kind: 1059`) addressed to local vault mailbox pubkeys.
    fn subscribe_mailboxes(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> impl Future<Output = Result<InboundStream, TransportError>> + Send;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct DummyTransport;

    impl Transport for DummyTransport {
        async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
            Ok(PublishReceipt {
                outer_event_id: env.recipient_nostr_pk,
                acked_relays: 1,
            })
        }

        async fn subscribe_mailboxes(
            &self,
            mailbox_keys: Vec<MailboxSubscription>,
        ) -> Result<InboundStream, TransportError> {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            if let Some(sub) = mailbox_keys.first() {
                let _ = tx
                    .send(InboundEnvelope {
                        outer_event_id: [0x11; 32],
                        received_via_relay: "ws://dummy.onion".to_string(),
                        recipient_nostr_pk: sub.mailbox_pk,
                        sealed_frame: vec![1, 2, 3],
                    })
                    .await;
            }
            Ok(rx)
        }
    }

    #[tokio::test]
    async fn transport_trait_smoke_test() {
        let transport = DummyTransport;
        let receipt = transport
            .publish(OutboundEnvelope {
                recipient_nostr_pk: [0xAA; 32],
                sealed_frame: vec![0xDE, 0xAD],
            })
            .await
            .unwrap();
        assert_eq!(receipt.acked_relays, 1);

        let mut stream = transport
            .subscribe_mailboxes(vec![MailboxSubscription {
                mailbox_pk: [0xBB; 32],
                since_unix_secs: 1_700_000_000,
            }])
            .await
            .unwrap();
        let env = stream.recv().await.unwrap();
        assert_eq!(env.recipient_nostr_pk, [0xBB; 32]);
        assert_eq!(env.sealed_frame, vec![1, 2, 3]);
    }
}
