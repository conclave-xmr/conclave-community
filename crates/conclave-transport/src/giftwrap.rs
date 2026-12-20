use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use nostr::event::{Event, EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Kind, Tag};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::nips::nip40::Nip40Tag;
use nostr::nips::nip44;
use nostr::nips::nip59::UnwrappedGift;
use nostr::types::Timestamp;
use rand::Rng as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::traits::TransportError;

/// NIP-59 outer Gift Wrap event kind (`kind: 1059`).
pub const GIFT_WRAP_KIND: u16 = 1059;

/// NIP-59 inner Seal event kind (`kind: 13`).
pub const SEAL_KIND: u16 = 13;

/// Custom Conclave NIP-59 Rumor event kind (`kind: 21059`).
pub const CONCLAVE_RUMOR_KIND: u16 = 21_059;

/// Maximum backdate offset (48 hours in seconds) applied independently to Seal and Gift Wrap.
pub const MAX_BACKDATE_SECS: u64 = 48 * 3600;

/// Default NIP-40 expiration horizon in days.
pub const NIP40_EXPIRATION_DAYS: u64 = 30;

/// Seconds per UTC day used to quantize NIP-40 expiration timestamps.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Options controlling outer NIP-59 gift wrap construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapOptions {
    /// Attach a day-quantized 30-day NIP-40 expiration tag (`["expiration", "..."]`).
    pub include_expiration: bool,
}

impl Default for WrapOptions {
    fn default() -> Self {
        Self {
            include_expiration: true,
        }
    }
}

/// Signed NIP-59 Gift Wrap (`kind: 1059`) Nostr event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Gift {
    pub event: Event,
}

impl Gift {
    /// Wraps an existing Nostr `Event` as a [`Gift`].
    pub fn new(event: Event) -> Self {
        Self { event }
    }

    /// Returns a reference to the underlying Nostr `Event`.
    pub fn event(&self) -> &Event {
        &self.event
    }

    /// Consumes this [`Gift`] and returns the underlying Nostr `Event`.
    pub fn into_event(self) -> Event {
        self.event
    }

    /// Returns the 32-byte Nostr outer event ID.
    pub fn id_bytes(&self) -> [u8; 32] {
        self.event.id.to_bytes()
    }

    /// Returns the 32-byte ephemeral outer author public key.
    pub fn outer_pubkey_bytes(&self) -> [u8; 32] {
        self.event.pubkey.to_bytes()
    }

    /// Returns the outer event `created_at` UNIX timestamp in seconds.
    pub fn created_at_secs(&self) -> u64 {
        self.event.created_at.as_secs()
    }

    /// Returns the NIP-40 expiration timestamp in seconds if present and valid.
    pub fn expiration_secs(&self) -> Option<u64> {
        self.event.tags.expiration().map(|ts| ts.as_secs())
    }

    /// Extracts and validates the single recipient `p` tag public key bytes.
    pub fn recipient_pubkey_bytes(&self) -> Result<[u8; 32], TransportError> {
        extract_single_recipient_pk(&self.event).map(|pk| pk.to_bytes())
    }

    /// Serializes the outer `Event` to canonical Nostr JSON.
    pub fn to_json(&self) -> String {
        self.event.as_json()
    }

    /// Parses a [`Gift`] from Nostr event JSON.
    pub fn from_json(json: &str) -> Result<Self, TransportError> {
        let event = Event::from_json(json)
            .map_err(|e| TransportError::InvalidEnvelope(format!("invalid gift JSON: {e}")))?;
        Ok(Self { event })
    }
}

/// Verified payload and authenticated sender pubkey recovered from a [`Gift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedGift {
    pub sender_pubkey: [u8; 32],
    pub payload: Vec<u8>,
}

/// Secp256k1 Nostr mailbox keypair used to wrap and open NIP-59 Gift Wraps.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MailboxKeys {
    secret_bytes: [u8; 32],
    pubkey_bytes: [u8; 32],
}

impl fmt::Debug for MailboxKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxKeys")
            .field("pubkey", &hex::encode(self.pubkey_bytes))
            .field("secret_bytes", &"[REDACTED]")
            .finish()
    }
}

impl MailboxKeys {
    /// Constructs [`MailboxKeys`] from raw 32-byte secp256k1 secret key material.
    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Result<Self, TransportError> {
        let sk = SecretKey::from_slice(&secret_bytes)
            .map_err(|_| TransportError::InvalidEnvelope("invalid secp256k1 secret key".into()))?;
        let keys = Keys::new(sk);
        let pubkey_bytes = keys.public_key().to_bytes();
        Ok(Self {
            secret_bytes,
            pubkey_bytes,
        })
    }

    /// Constructs [`MailboxKeys`] from a [`MemberIdentity`].
    pub fn from_member_identity(identity: &MemberIdentity) -> Result<Self, TransportError> {
        Self::from_secret_bytes(*identity.nostr_secret_bytes())
    }

    /// Constructs temporary rendezvous [`MailboxKeys`] from [`RoomBootstrapSecrets`].
    pub fn from_bootstrap_rendezvous(
        bootstrap: &RoomBootstrapSecrets,
    ) -> Result<Self, TransportError> {
        Self::from_secret_bytes(*bootstrap.rendezvous_nostr_sk())
    }

    /// Generates fresh random [`MailboxKeys`] using OS randomness.
    pub fn generate() -> Self {
        let keys = Keys::generate();
        let secret_bytes = keys.secret_key().to_secret_bytes();
        let pubkey_bytes = keys.public_key().to_bytes();
        Self {
            secret_bytes,
            pubkey_bytes,
        }
    }

    /// Returns the 32-byte secp256k1 x-only public key.
    pub fn pubkey(&self) -> [u8; 32] {
        self.pubkey_bytes
    }

    /// Returns the Nostr [`PublicKey`] for this mailbox.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_byte_array(self.pubkey_bytes)
    }

    /// Wraps `payload` for `recipient` into a signed NIP-59 `kind: 1059` [`Gift`].
    pub fn wrap(
        &self,
        recipient: [u8; 32],
        payload: &[u8],
        now: u64,
    ) -> Result<Gift, TransportError> {
        self.wrap_with_options(recipient, payload, now, WrapOptions::default())
    }

    /// Wraps `payload` for `recipient` with explicit [`WrapOptions`].
    pub fn wrap_with_options(
        &self,
        recipient: [u8; 32],
        payload: &[u8],
        now: u64,
        options: WrapOptions,
    ) -> Result<Gift, TransportError> {
        let recipient_pk = validate_recipient_pk(recipient)?;
        let sender_keys = self.nostr_keys()?;

        let mut encoded_payload = BASE64_STANDARD.encode(payload);
        let mut rumor = EventBuilder::new(Kind::Custom(CONCLAVE_RUMOR_KIND), &encoded_payload)
            .custom_created_at(Timestamp::from_secs(now))
            .finalize_unsigned(sender_keys.public_key());
        encoded_payload.zeroize();
        rumor.ensure_id();

        let mut rumor_json = rumor.try_as_json().map_err(|_| {
            TransportError::InvalidEnvelope("failed to serialize NIP-59 rumor".into())
        })?;
        let encrypted_rumor = nip44::encrypt(
            sender_keys.secret_key(),
            &recipient_pk,
            &rumor_json,
            nip44::Version::V2,
        )
        .map_err(|_| TransportError::InvalidEnvelope("failed to encrypt NIP-59 seal".into()))?;
        rumor_json.zeroize();

        let seal_created_at = backdated_timestamp(now);
        let seal = EventBuilder::new(Kind::Seal, encrypted_rumor)
            .custom_created_at(seal_created_at)
            .finalize(&sender_keys)
            .map_err(|_| TransportError::InvalidEnvelope("failed to sign NIP-59 seal".into()))?;

        let ephemeral_keys = Keys::generate();
        let mut seal_json = seal.try_as_json().map_err(|_| {
            TransportError::InvalidEnvelope("failed to serialize NIP-59 seal".into())
        })?;
        let encrypted_seal = nip44::encrypt(
            ephemeral_keys.secret_key(),
            &recipient_pk,
            &seal_json,
            nip44::Version::V2,
        )
        .map_err(|_| {
            TransportError::InvalidEnvelope("failed to encrypt NIP-59 gift wrap".into())
        })?;
        seal_json.zeroize();

        let mut tags = vec![Tag::public_key(recipient_pk)];
        if options.include_expiration {
            let exp_secs = quantized_expiration_secs(now)?;
            tags.push(Tag::expiration(Timestamp::from_secs(exp_secs)));
        }

        let wrap_created_at = backdated_timestamp(now);
        let outer_event = EventBuilder::new(Kind::GiftWrap, encrypted_seal)
            .tags(tags)
            .custom_created_at(wrap_created_at)
            .finalize(&ephemeral_keys)
            .map_err(|_| {
                TransportError::InvalidEnvelope("failed to sign NIP-59 gift wrap".into())
            })?;

        Ok(Gift::new(outer_event))
    }

    /// Validates, decrypts, and verifies a NIP-59 [`Gift`] against the current system clock.
    pub fn open(&self, gift: &Gift) -> Result<Vec<u8>, TransportError> {
        self.open_verified(gift).map(|opened| opened.payload)
    }

    /// Validates, decrypts, and verifies a [`Gift`], returning payload and authenticated sender pubkey.
    pub fn open_verified(&self, gift: &Gift) -> Result<OpenedGift, TransportError> {
        let now = current_unix_secs()?;
        self.open_at(gift, now)
    }

    /// Validates, decrypts, and verifies a [`Gift`] against an explicit UNIX timestamp `now`.
    pub fn open_at(&self, gift: &Gift, now: u64) -> Result<OpenedGift, TransportError> {
        if gift.event.kind != Kind::GiftWrap {
            return Err(TransportError::InvalidEnvelope(format!(
                "expected kind {GIFT_WRAP_KIND}, got {}",
                gift.event.kind.as_u16()
            )));
        }

        gift.event.verify().map_err(|_| {
            TransportError::InvalidEnvelope("outer gift wrap event ID or signature invalid".into())
        })?;

        let recipient_pk = extract_single_recipient_pk(&gift.event)?;
        if recipient_pk != self.public_key() {
            return Err(TransportError::InvalidEnvelope(
                "gift wrap recipient p tag does not match local mailbox".into(),
            ));
        }

        validate_expiration(&gift.event, now)?;

        let recipient_keys = self.nostr_keys()?;
        let unwrapped = UnwrappedGift::from_gift_wrap(&recipient_keys, &gift.event)
            .map_err(|_| TransportError::InvalidEnvelope("invalid or undecryptable gift wrap".into()))?;

        if unwrapped.rumor.kind != Kind::Custom(CONCLAVE_RUMOR_KIND) {
            return Err(TransportError::InvalidEnvelope(format!(
                "unexpected rumor kind: {}",
                unwrapped.rumor.kind.as_u16()
            )));
        }

        let Some(rumor_id) = unwrapped.rumor.id else {
            return Err(TransportError::InvalidEnvelope(
                "rumor missing required event id".into(),
            ));
        };
        if rumor_id != unwrapped.rumor.compute_id() {
            return Err(TransportError::InvalidEnvelope(
                "rumor event id mismatch".into(),
            ));
        }

        if unwrapped.rumor.pubkey != unwrapped.sender {
            return Err(TransportError::InvalidEnvelope(
                "seal-to-rumor author mismatch".into(),
            ));
        }

        let payload = BASE64_STANDARD
            .decode(&unwrapped.rumor.content)
            .map_err(|_| {
                TransportError::InvalidEnvelope("invalid base64 rumor payload".into())
            })?;

        Ok(OpenedGift {
            sender_pubkey: unwrapped.sender.to_bytes(),
            payload,
        })
    }

    fn nostr_keys(&self) -> Result<Keys, TransportError> {
        let sk = SecretKey::from_slice(&self.secret_bytes)
            .map_err(|_| TransportError::InvalidEnvelope("invalid secp256k1 secret key".into()))?;
        Ok(Keys::new(sk))
    }
}

fn validate_recipient_pk(recipient: [u8; 32]) -> Result<PublicKey, TransportError> {
    let pk = PublicKey::from_byte_array(recipient);
    pk.xonly().map_err(|_| {
        TransportError::InvalidEnvelope("recipient is not a valid secp256k1 x-only pubkey".into())
    })?;
    Ok(pk)
}

fn extract_single_recipient_pk(event: &Event) -> Result<PublicKey, TransportError> {
    let mut p_tags = event.tags.iter().filter(|t| t.kind() == "p");
    let p_tag = p_tags
        .next()
        .ok_or_else(|| TransportError::InvalidEnvelope("missing recipient p tag".into()))?;
    if p_tags.next().is_some() {
        return Err(TransportError::InvalidEnvelope(
            "multiple recipient p tags are not permitted".into(),
        ));
    }
    let hex_pk = p_tag
        .content()
        .ok_or_else(|| TransportError::InvalidEnvelope("empty recipient p tag".into()))?;
    let pk = PublicKey::from_hex(hex_pk)
        .map_err(|_| TransportError::InvalidEnvelope("invalid recipient p tag hex".into()))?;
    pk.xonly().map_err(|_| {
        TransportError::InvalidEnvelope("recipient p tag is not a valid secp256k1 pubkey".into())
    })?;
    Ok(pk)
}

fn validate_expiration(event: &Event, now: u64) -> Result<(), TransportError> {
    let mut exp_tags = event.tags.iter().filter(|t| t.kind() == "expiration");
    let Some(exp_tag) = exp_tags.next() else {
        return Ok(());
    };
    if exp_tags.next().is_some() {
        return Err(TransportError::InvalidEnvelope(
            "multiple NIP-40 expiration tags are not permitted".into(),
        ));
    }
    let Nip40Tag::Expiration(exp_ts) = Nip40Tag::try_from(exp_tag)
        .map_err(|_| TransportError::InvalidEnvelope("malformed NIP-40 expiration tag".into()))?;
    let exp_secs = exp_ts.as_secs();
    if exp_secs <= event.created_at.as_secs() {
        return Err(TransportError::InvalidEnvelope(
            "NIP-40 expiration precedes event created_at".into(),
        ));
    }
    if now >= exp_secs {
        return Err(TransportError::InvalidEnvelope(
            "gift wrap has expired (NIP-40)".into(),
        ));
    }
    Ok(())
}

fn backdated_timestamp(now: u64) -> Timestamp {
    let offset = OsRng.gen_range(0..=MAX_BACKDATE_SECS);
    Timestamp::from_secs(now.saturating_sub(offset))
}

fn quantized_expiration_secs(now: u64) -> Result<u64, TransportError> {
    let horizon = NIP40_EXPIRATION_DAYS
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| TransportError::InvalidEnvelope("expiration horizon overflow".into()))?;
    let raw_exp = now
        .checked_add(horizon)
        .ok_or_else(|| TransportError::InvalidEnvelope("expiration timestamp overflow".into()))?;
    let day_bucket = raw_exp.div_ceil(SECONDS_PER_DAY);
    day_bucket
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| TransportError::InvalidEnvelope("quantized expiration overflow".into()))
}

fn current_unix_secs() -> Result<u64, TransportError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| TransportError::Other("system clock precedes UNIX_EPOCH".into()))
}
