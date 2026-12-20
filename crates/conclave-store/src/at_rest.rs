use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use conclave_core::types::VaultId;
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::StoreError;

const KDF_OUTPUT_LEN: usize = 32;
const SALT_LEN: usize = 32;
const SALT_FILENAME: &str = "master.salt";
const K_STORE_DOMAIN: &str = "conclave.local-store.v1";
const NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;

/// Argon2id key-stretching parameters for deriving [`MasterKey`] from a user passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Standard production Argon2id parameters (`m = 64 MiB, t = 3, p = 4`).
    pub const fn standard() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }

    /// Fast Argon2id parameters strictly for tests (`m = 1 MiB, t = 1, p = 1`).
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1_024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// 32-byte master key stretched from the user passphrase via Argon2id.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    key: [u8; KDF_OUTPUT_LEN],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl MasterKey {
    /// Derives a [`MasterKey`] from `passphrase` and a 32-byte `salt` using Argon2id v0x13.
    pub fn derive_from_passphrase(
        passphrase: &[u8],
        salt: &[u8; SALT_LEN],
        params: KdfParams,
    ) -> Result<Self, StoreError> {
        let argon2_params = Params::new(
            params.m_cost_kib,
            params.t_cost,
            params.p_cost,
            Some(KDF_OUTPUT_LEN),
        )
        .map_err(|e| StoreError::Crypto(format!("invalid Argon2id params: {e}")))?;
        let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
        let mut key = [0u8; KDF_OUTPUT_LEN];
        if let Err(e) = ctx.hash_password_into(passphrase, salt, &mut key) {
            key.zeroize();
            return Err(StoreError::Crypto(format!(
                "Argon2id key derivation failed: {e}"
            )));
        }
        Ok(Self { key })
    }

    /// Loads `master.salt` from `data_dir` or generates and persists a new 32-byte random salt (`0600`).
    pub fn load_or_create_salt(data_dir: &Path) -> Result<[u8; SALT_LEN], StoreError> {
        ensure_private_dir(data_dir)?;
        let salt_path = data_dir.join(SALT_FILENAME);
        match std::fs::symlink_metadata(&salt_path) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("expected regular salt file at {}", salt_path.display()),
                    )
                    .into());
                }
                check_private_mode(&salt_path, &meta)?;
                let bytes = std::fs::read(&salt_path)?;
                let salt: [u8; SALT_LEN] = bytes
                    .try_into()
                    .map_err(|_| StoreError::InvalidKeyOrCorrupt)?;
                Ok(salt)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut salt = [0u8; SALT_LEN];
                OsRng.fill_bytes(&mut salt);
                write_private_file(&salt_path, &salt)?;
                Ok(salt)
            }
            Err(e) => Err(StoreError::Io(e)),
        }
    }
}

/// Per-vault `XChaCha20-Poly1305` cipher keyed with `blake3::derive_key("conclave.local-store.v1", master_key || vault_id)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultCipher {
    key: [u8; KDF_OUTPUT_LEN],
}

impl fmt::Debug for VaultCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCipher")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl VaultCipher {
    /// Derives the per-vault storage AEAD key from `master_key` and `vault_id`.
    pub fn for_vault(master_key: &MasterKey, vault_id: &VaultId) -> Self {
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&master_key.key);
        ikm[32..].copy_from_slice(vault_id);
        let key = blake3::derive_key(K_STORE_DOMAIN, &ikm);
        ikm.zeroize();
        Self { key }
    }

    /// Encrypts `plaintext` using `XChaCha20-Poly1305` with AAD `table_name || ":" || key_bytes`.
    ///
    /// Output layout: `nonce_24B || ciphertext_with_16B_tag`.
    pub fn encrypt(
        &self,
        table_name: &str,
        key_bytes: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from(nonce_bytes);
        let aad = build_aad(table_name, key_bytes);
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::Crypto("XChaCha20-Poly1305 encryption failed".into()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Derives a keyed 32-byte blind lookup key for `domain` and `data` using the vault cipher key.
    pub fn blind_index(&self, domain: &str, data: &[u8]) -> [u8; 32] {
        let mut subkey = blake3::derive_key(domain, &self.key);
        let digest = *blake3::keyed_hash(&subkey, data).as_bytes();
        subkey.zeroize();
        digest
    }

    /// Decrypts a `nonce_24B || ciphertext_with_16B_tag` blob, verifying AAD `table_name || ":" || key_bytes`.
    pub fn decrypt(
        &self,
        table_name: &str,
        key_bytes: &[u8],
        blob: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        if blob.len() < NONCE_LEN + AEAD_TAG_LEN {
            return Err(StoreError::InvalidKeyOrCorrupt);
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let nonce = XNonce::from_slice(nonce_bytes);
        let aad = build_aad(table_name, key_bytes);
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::InvalidKeyOrCorrupt)
    }
}

fn build_aad(table_name: &str, key_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(table_name.len() + 1 + key_bytes.len());
    aad.extend_from_slice(table_name.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(key_bytes);
    aad
}

fn check_private_mode(path: &Path, meta: &std::fs::Metadata) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(StoreError::InsecurePermissions {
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

/// Ensures `path` exists as a directory with private (`0700`) permissions, rejecting wider existing modes.
pub fn ensure_private_dir(path: &Path) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => verify_private_dir_permissions(path),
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
            verify_private_dir_permissions(path)
        }
        Err(e) => Err(StoreError::Io(e)),
    }
}

/// Verifies that `path` is an existing directory with no group or world permissions (`mode & 0o077 == 0`).
pub fn verify_private_dir_permissions(path: &Path) -> Result<(), StoreError> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("expected directory at {}", path.display()),
        )
        .into());
    }
    check_private_mode(path, &meta)
}

/// Writes `bytes` to `path` with private (`0600`) file permissions and calls `sync_all`.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_standard_params_and_vault_cipher_aad_isolation() {
        let salt = [0x12; 32];
        let mk = MasterKey::derive_from_passphrase(b"correct-horse", &salt, KdfParams::standard())
            .unwrap();
        let cipher = VaultCipher::for_vault(&mk, &[0xAA; 32]);
        let ct = cipher
            .encrypt("fsm_snapshot", &[0u8], b"secret-state")
            .unwrap();
        assert_eq!(
            cipher.decrypt("fsm_snapshot", &[0u8], &ct).unwrap(),
            b"secret-state"
        );
        // Review Focus #1: cross-table and cross-key swap MUST fail
        assert!(cipher.decrypt("outbox", &[0u8], &ct).is_err());
        assert!(cipher.decrypt("fsm_snapshot", &[1u8], &ct).is_err());
        let other_vault = VaultCipher::for_vault(&mk, &[0xBB; 32]);
        assert!(other_vault.decrypt("fsm_snapshot", &[0u8], &ct).is_err());

        // Redacted Debug check
        let mk_dbg = format!("{mk:?}");
        assert!(!mk_dbg.contains("1212"));
        assert!(mk_dbg.contains("REDACTED"));
        let cipher_dbg = format!("{cipher:?}");
        assert!(cipher_dbg.contains("REDACTED"));
    }

    #[test]
    fn fast_for_tests_and_short_or_corrupt_ciphertext_rejected() {
        let salt = [0x34; 32];
        let mk =
            MasterKey::derive_from_passphrase(b"test-pass", &salt, KdfParams::fast_for_tests())
                .unwrap();
        let cipher = VaultCipher::for_vault(&mk, &[0x55; 32]);
        assert!(matches!(
            cipher.decrypt("fsm_snapshot", &[0u8], &[0u8; 39]),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
        let mut ct = cipher.encrypt("fsm_snapshot", &[0u8], b"hello").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0xFF;
        assert!(matches!(
            cipher.decrypt("fsm_snapshot", &[0u8], &ct),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_or_world_readable_dir_and_creates_0700_0600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p_dir = tmp.path().join("private");
        ensure_private_dir(&p_dir).unwrap();
        assert_eq!(
            std::fs::metadata(&p_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let f = p_dir.join("master.salt");
        write_private_file(&f, &[1, 2, 3]).unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let bad_dir = tmp.path().join("bad");
        std::fs::create_dir(&bad_dir).unwrap();
        std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            verify_private_dir_permissions(&bad_dir),
            Err(StoreError::InsecurePermissions { .. })
        ));
        assert!(matches!(
            ensure_private_dir(&bad_dir),
            Err(StoreError::InsecurePermissions { .. })
        ));
    }

    #[test]
    fn load_or_create_salt_persists_and_reloads() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("conclave-data");
        let salt1 = MasterKey::load_or_create_salt(&data_dir).unwrap();
        let salt2 = MasterKey::load_or_create_salt(&data_dir).unwrap();
        assert_eq!(salt1, salt2);
        assert_ne!(salt1, [0u8; 32]);
    }
}
