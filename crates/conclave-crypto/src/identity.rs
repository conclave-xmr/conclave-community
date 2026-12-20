use std::fmt;

use conclave_core::types::VaultId;
use ed25519_dalek::SigningKey;
use rand::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Pre-roster bootstrap secrets derived from a 32-byte `room_seed`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RoomBootstrapSecrets {
    room_seed: [u8; 32],
    vault_id: VaultId,
    k_bootstrap: [u8; 32],
    rendezvous_nostr_sk: [u8; 32],
    invite_auth_key: [u8; 32],
}

impl fmt::Debug for RoomBootstrapSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomBootstrapSecrets")
            .field("vault_id", &self.vault_id)
            .field("room_seed", &"[REDACTED]")
            .field("k_bootstrap", &"[REDACTED]")
            .field("rendezvous_nostr_sk", &"[REDACTED]")
            .field("invite_auth_key", &"[REDACTED]")
            .finish()
    }
}

impl RoomBootstrapSecrets {
    /// Derives all pre-roster bootstrap material from a 32-byte `room_seed` using domain-separated BLAKE3 KDF.
    pub fn from_seed(room_seed: [u8; 32]) -> Self {
        let vault_id = blake3::derive_key("conclave.vault-id.v1", &room_seed);
        let k_bootstrap = blake3::derive_key("conclave.bootstrap-aead.v1", &room_seed);
        let rendezvous_nostr_sk = blake3::derive_key("conclave.rendezvous-nostr.v1", &room_seed);
        let invite_auth_key = blake3::derive_key("conclave.invite-auth.v1", &room_seed);
        Self {
            room_seed,
            vault_id,
            k_bootstrap,
            rendezvous_nostr_sk,
            invite_auth_key,
        }
    }

    /// Generates a fresh `RoomBootstrapSecrets` from a cryptographically secure RNG.
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let secrets = Self::from_seed(seed);
        seed.zeroize();
        secrets
    }

    /// Returns the raw 32-byte `room_seed`.
    pub fn room_seed(&self) -> &[u8; 32] {
        &self.room_seed
    }

    /// Returns the derived 32-byte `VaultId`.
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// Returns the pre-roster AEAD key (`k_bootstrap`) protecting `JoinRequest` and `RosterCommit`.
    pub fn k_bootstrap(&self) -> &[u8; 32] {
        &self.k_bootstrap
    }

    /// Returns the temporary rendezvous secp256k1 Nostr secret key bytes retired upon `RosterCommit`.
    pub fn rendezvous_nostr_sk(&self) -> &[u8; 32] {
        &self.rendezvous_nostr_sk
    }

    /// Derives the real secp256k1 x-only Nostr public key for the temporary rendezvous mailbox.
    pub fn rendezvous_nostr_pk(&self) -> Result<[u8; 32], crate::error::CryptoError> {
        derive_secp256k1_xonly_pubkey(&self.rendezvous_nostr_sk)
    }

    /// Returns the keyed BLAKE3 key proving knowledge of `room_seed` during `JoinRequest`.
    pub fn invite_auth_key(&self) -> &[u8; 32] {
        &self.invite_auth_key
    }

    /// Computes a keyed BLAKE3 join authentication MAC binding `(member_sig_pk, member_nostr_pk)` to `room_seed`.
    pub fn compute_join_proof(
        &self,
        member_sig_pk: &[u8; 32],
        member_nostr_pk: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.invite_auth_key);
        hasher.update(member_sig_pk);
        hasher.update(member_nostr_pk);
        hasher.finalize().into()
    }

    /// Verifies a join authentication MAC in constant time.
    pub fn verify_join_proof(
        &self,
        member_sig_pk: &[u8; 32],
        member_nostr_pk: &[u8; 32],
        mac: &[u8; 32],
    ) -> bool {
        let expected = self.compute_join_proof(member_sig_pk, member_nostr_pk);
        bool::from(expected.ct_eq(mac))
    }
}

/// Per-vault participant identity derived from a 32-byte `master_secret`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MemberIdentity {
    master_secret: [u8; 32],
    sig_sk_bytes: [u8; 32],
    x25519_sk_bytes: [u8; 32],
    nostr_sk_bytes: [u8; 32],
    sig_pk_bytes: [u8; 32],
    x25519_pk_bytes: [u8; 32],
}

impl fmt::Debug for MemberIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberIdentity")
            .field("sig_pk", &self.sig_pk_bytes)
            .field("x25519_pk", &self.x25519_pk_bytes)
            .field("master_secret", &"[REDACTED]")
            .field("sig_sk", &"[REDACTED]")
            .field("x25519_sk", &"[REDACTED]")
            .field("nostr_sk", &"[REDACTED]")
            .finish()
    }
}

impl MemberIdentity {
    /// Derives Ed25519 signing, X25519, and Nostr mailbox keys from `master_secret`.
    pub fn from_master_secret(master_secret: [u8; 32]) -> Self {
        let sig_sk_bytes = blake3::derive_key("conclave.member-ed25519.v1", &master_secret);
        let x25519_sk_bytes = blake3::derive_key("conclave.member-x25519.v1", &master_secret);
        let nostr_sk_bytes = blake3::derive_key("conclave.member-nostr.v1", &master_secret);

        let signing_key = SigningKey::from_bytes(&sig_sk_bytes);
        let sig_pk_bytes = signing_key.verifying_key().to_bytes();

        let x25519_sk = StaticSecret::from(x25519_sk_bytes);
        let x25519_pk_bytes = X25519PublicKey::from(&x25519_sk).to_bytes();

        Self {
            master_secret,
            sig_sk_bytes,
            x25519_sk_bytes,
            nostr_sk_bytes,
            sig_pk_bytes,
            x25519_pk_bytes,
        }
    }

    /// Generates a fresh per-vault `MemberIdentity` from a cryptographically secure RNG.
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        let identity = Self::from_master_secret(secret);
        secret.zeroize();
        identity
    }

    /// Returns the raw 32-byte `master_secret`.
    pub fn master_secret(&self) -> &[u8; 32] {
        &self.master_secret
    }

    /// Constructs the Ed25519 signing key for authenticating `ConclaveFrame`s.
    pub fn sig_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.sig_sk_bytes)
    }

    /// Returns the 32-byte Ed25519 verifying key.
    pub fn sig_verifying_key_bytes(&self) -> [u8; 32] {
        self.sig_pk_bytes
    }

    /// Returns the 32-byte X25519 public key.
    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        self.x25519_pk_bytes
    }

    /// Returns the 32-byte Nostr secret key material.
    pub fn nostr_secret_bytes(&self) -> &[u8; 32] {
        &self.nostr_sk_bytes
    }

    /// Derives the real secp256k1 x-only Nostr public key for this member's per-vault mailbox.
    pub fn nostr_pubkey(&self) -> Result<[u8; 32], crate::error::CryptoError> {
        derive_secp256k1_xonly_pubkey(&self.nostr_sk_bytes)
    }

    /// Returns deterministic 32-byte placeholder Nostr public key bytes for Milestone 0 simulation.
    pub fn nostr_pubkey_placeholder(&self) -> [u8; 32] {
        blake3::derive_key("conclave.member-nostr.v1.pk", &self.nostr_sk_bytes)
    }
}

/// Validates that `pubkey` is a valid secp256k1 x-only Nostr public key.
pub fn validate_live_nostr_pubkey(pubkey: &[u8; 32]) -> Result<(), crate::error::CryptoError> {
    let parsed = nostr::key::PublicKey::from_byte_array(*pubkey);
    parsed.xonly().map_err(|e| {
        crate::error::CryptoError::InvalidKey(format!("invalid secp256k1 x-only pubkey: {e}"))
    })?;
    Ok(())
}

fn derive_secp256k1_xonly_pubkey(
    secret_bytes: &[u8; 32],
) -> Result<[u8; 32], crate::error::CryptoError> {
    let sk = nostr::key::SecretKey::from_slice(secret_bytes).map_err(|e| {
        crate::error::CryptoError::InvalidKey(format!("invalid secp256k1 secret key: {e}"))
    })?;
    let keys = nostr::key::Keys::new(sk);
    Ok(keys.public_key().to_bytes())
}

/// Derives the post-roster group AEAD key `k_vault` from `room_seed` and locked `roster_hash`.
pub fn derive_k_vault(room_seed: &[u8; 32], roster_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.vault-aead.v1");
    hasher.update(room_seed);
    hasher.update(roster_hash);
    hasher.finalize().into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn bootstrap_and_member_derivations_are_domain_separated_and_redacted() {
        let b = RoomBootstrapSecrets::from_seed([0x42; 32]);
        assert_ne!(b.vault_id(), *b.k_bootstrap());
        assert_ne!(b.k_bootstrap(), b.rendezvous_nostr_sk());
        assert_ne!(b.rendezvous_nostr_sk(), b.invite_auth_key());
        let dbg = format!("{b:?}");
        assert!(!dbg.contains("4242"));

        let id = MemberIdentity::from_master_secret([0x77; 32]);
        assert!(!format!("{id:?}").contains("7777"));
        let mac = b.compute_join_proof(&id.sig_verifying_key_bytes(), &[0x99; 32]);
        assert!(b.verify_join_proof(&id.sig_verifying_key_bytes(), &[0x99; 32], &mac));
        assert!(!b.verify_join_proof(&id.sig_verifying_key_bytes(), &[0x98; 32], &mac));
    }

    #[test]
    fn generate_and_derive_k_vault_domain_separation() {
        let mut rng = StdRng::seed_from_u64(12345);
        let b1 = RoomBootstrapSecrets::generate(&mut rng);
        let b2 = RoomBootstrapSecrets::generate(&mut rng);
        assert_ne!(b1.room_seed(), b2.room_seed());
        assert_ne!(b1.vault_id(), b2.vault_id());

        let m1 = MemberIdentity::generate(&mut rng);
        let m2 = MemberIdentity::generate(&mut rng);
        assert_ne!(m1.master_secret(), m2.master_secret());
        assert_ne!(m1.sig_verifying_key_bytes(), m2.sig_verifying_key_bytes());
        assert_ne!(m1.x25519_public_bytes(), m2.x25519_public_bytes());
        assert_ne!(m1.nostr_pubkey_placeholder(), m2.nostr_pubkey_placeholder());
        assert_eq!(m1.nostr_pubkey_placeholder(), m1.nostr_pubkey_placeholder());

        let m1_live_pk = m1.nostr_pubkey().unwrap();
        let m2_live_pk = m2.nostr_pubkey().unwrap();
        assert_ne!(m1_live_pk, m2_live_pk);
        assert_ne!(m1_live_pk, m1.nostr_pubkey_placeholder());
        assert!(validate_live_nostr_pubkey(&m1_live_pk).is_ok());
        assert!(validate_live_nostr_pubkey(&[0u8; 32]).is_err());

        let rdv_pk = b1.rendezvous_nostr_pk().unwrap();
        let rdv_placeholder =
            blake3::derive_key("conclave.rendezvous-nostr.v1.pk", b1.rendezvous_nostr_sk());
        assert_ne!(rdv_pk, rdv_placeholder);
        assert!(validate_live_nostr_pubkey(&rdv_pk).is_ok());

        let kv1 = derive_k_vault(b1.room_seed(), &[0x11; 32]);
        let kv2 = derive_k_vault(b1.room_seed(), &[0x12; 32]);
        assert_ne!(kv1, kv2);
        assert_ne!(kv1, *b1.k_bootstrap());
    }
}
