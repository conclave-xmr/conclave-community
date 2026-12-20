//! Local wallet operations for hybrid vaults. An imported view has no chain freshness.
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{fmt, fs, io::Write, path::Path, process::Stdio};

use conclave_core::types::Network;
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};
use zeroize::Zeroizing;

use crate::{
    backend::WalletError,
    rpc_driver::{EmptyParams, EmptyResponse, ExportOutputsResponse, ImportOutputsResponse},
    setup::VAULT_WALLET_FILENAME,
    supervisor::RpcWallet,
};

const OUTPUT_MAGIC: &[u8] = b"Monero output export\x04";
const RAW_PREFIX: &str = "raw_multisig_monero_tx_";

/// Locally known account-zero output. Only immutable fields enter the fingerprint.
pub struct LocalOutput {
    pub public_key: [u8; 32],
    pub global_index: u64,
    pub amount: u64,
    pub major: u32,
    pub minor: u32,
    pub key_image: String,
    pub spent: bool,
    pub frozen: bool,
}

impl fmt::Debug for LocalOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalOutput").finish_non_exhaustive()
    }
}

fn invalid_output() -> WalletError {
    WalletError::InvalidResponse("invalid wallet output data".into())
}

fn check_format(data: &[u8]) -> Result<(), WalletError> {
    if !data.starts_with(OUTPUT_MAGIC) || data.len() <= OUTPUT_MAGIC.len() {
        return Err(invalid_output());
    }
    Ok(())
}

impl RpcWallet {
    pub(crate) async fn export_output_data(&self) -> Result<Vec<u8>, WalletError> {
        let result: ExportOutputsResponse = self
            .call(
                "export_outputs",
                serde_json::json!({"all":true, "start":0, "count":u32::MAX}),
            )
            .await?;
        let data = hex::decode(result.outputs_data_hex).map_err(|_| invalid_output())?;
        check_format(&data)?;
        Ok(data)
    }

    pub(crate) async fn import_output_data(&self, data: &[u8]) -> Result<[u8; 32], WalletError> {
        if !self.is_offline() {
            return Err(WalletError::Unsupported(
                "online wallet output import".into(),
            ));
        }
        check_format(data)?;
        let result: ImportOutputsResponse = self
            .call(
                "import_outputs",
                serde_json::json!({"outputs_data_hex":hex::encode(data)}),
            )
            .await?;
        let outputs = self.local_outputs().await?;
        // v0.18.5.5 returns the resulting transfer count, including prior outputs.
        if result.num_imported != outputs.len() as u64 {
            return Err(invalid_output());
        }
        Ok(fingerprint(&outputs))
    }

    /// Read the locally stored view without asking a daemon for chain state.
    pub async fn local_outputs(&self) -> Result<Vec<LocalOutput>, WalletError> {
        self.incoming_transfers()
            .await?
            .into_iter()
            .map(|t| {
                let mut public_key = [0; 32];
                hex::decode_to_slice(t.pubkey, &mut public_key).map_err(|_| invalid_output())?;
                if public_key == [0; 32] || t.subaddr_index.major != 0 {
                    return Err(invalid_output());
                }
                Ok(LocalOutput {
                    public_key,
                    global_index: t.global_index,
                    amount: t.amount,
                    major: t.subaddr_index.major,
                    minor: t.subaddr_index.minor,
                    key_image: t.key_image.ok_or_else(invalid_output)?,
                    spent: t.spent.ok_or_else(invalid_output)?,
                    frozen: t.frozen.ok_or_else(invalid_output)?,
                })
            })
            .collect()
    }

    /// Cross-wallet identity. Compact imports erase txids and block heights.
    pub async fn hybrid_output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        Ok(self.hybrid_output_view().await?.0)
    }

    pub(crate) async fn hybrid_output_view(&self) -> Result<([u8; 32], u64), WalletError> {
        let outputs = self.local_outputs().await?;
        Ok((fingerprint(&outputs), outputs.len() as u64))
    }

    pub(crate) async fn derive_signed_hash(&mut self, set: &str) -> Result<[u8; 32], WalletError> {
        if self.is_offline() {
            return Err(WalletError::Unsupported(
                "only the online broadcaster derives a signed hash".into(),
            ));
        }
        if set.is_empty() || self.wallet_password().contains(['\r', '\n', '\0']) {
            return Err(invalid_export());
        }
        let bytes = Zeroizing::new(hex::decode(set).map_err(|_| invalid_export())?);
        // The caller retains its vault lock throughout. Stop and reap before
        // opening the same keys with the CLI. Reopen even if the export fails.
        let _: EmptyResponse = self.call("close_wallet", EmptyParams {}).await?;
        self.shutdown().await?;
        let result = self.run_export(&bytes).await;
        self.restart_online().await?;
        result
    }

    async fn run_export(&self, set: &[u8]) -> Result<[u8; 32], WalletError> {
        let config = self.config();
        let root = config.wallet_dir.canonicalize()?;
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(fs::Permissions::from_mode(0o700));
        let private = builder.tempdir_in(&root)?;
        write_private(&private.path().join("signed"), set)?;

        // The CLI must come from the same installation as wallet-rpc. Never
        // use PATH to resolve a helper from the transaction directory.
        let binary = config
            .binary_path
            .canonicalize()?
            .with_file_name("monero-wallet-cli");
        let mut command = Command::new(binary);
        match config.network {
            Network::Mainnet => {}
            Network::Stagenet => {
                command.arg("--stagenet");
            }
            Network::Testnet => {
                command.arg("--testnet");
            }
        }
        let mut child = command
            .current_dir(private.path())
            .arg("--offline")
            .arg("--wallet-file")
            .arg(root.join(VAULT_WALLET_FILENAME))
            .args([
                "--log-file",
                "/dev/null",
                "export_raw_multisig_tx",
                "signed",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        // Open, confirm the filename, unlock, then confirm the loaded tx.
        // Keep both password prompts on the pipe, even if the owner crashes.
        let password = self.wallet_password().as_str();
        let prompts = Zeroizing::new(format!("{password}\nyes\n{password}\nyes\n"));
        let result = timeout(config.timeout, async {
            let mut input = child.stdin.take().ok_or_else(invalid_export)?;
            input.write_all(prompts.as_bytes()).await?;
            drop(prompts);
            drop(input);
            Ok::<_, WalletError>(child.wait().await?)
        })
        .await;
        match result {
            Ok(Ok(status)) if status.success() => {}
            _ => {
                let _ = child.kill().await;
                return Err(invalid_export());
            }
        }

        let mut hash = None;
        for entry in fs::read_dir(private.path())? {
            let entry = entry?;
            let filename = entry.file_name();
            let Some(digest) = filename.to_str().and_then(|s| s.strip_prefix(RAW_PREFIX)) else {
                continue;
            };
            if hash.is_some() || !entry.file_type()?.is_file() || entry.metadata()?.len() == 0 {
                return Err(invalid_export());
            }
            let mut id = [0; 32];
            hex::decode_to_slice(digest, &mut id).map_err(|_| invalid_export())?;
            hash = Some(id);
        }
        private.close()?;
        hash.ok_or_else(invalid_export)
    }
}

fn invalid_export() -> WalletError {
    WalletError::InvalidResponse("cannot verify one signed transaction".into())
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), WalletError> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)?.write_all(data)?;
    Ok(())
}

fn fingerprint(outputs: &[LocalOutput]) -> [u8; 32] {
    let mut keys: Vec<_> = outputs
        .iter()
        .map(|t| (t.public_key, t.global_index, t.amount, t.major, t.minor))
        .collect();
    keys.sort_unstable();
    let mut hash = blake3::Hasher::new_derive_key("conclave.wallet.hybrid-output-fingerprint.v1");
    hash.update(&(keys.len() as u64).to_le_bytes());
    for (public_key, index, amount, major, minor) in keys {
        hash.update(&public_key);
        hash.update(&index.to_le_bytes());
        hash.update(&amount.to_le_bytes());
        hash.update(&major.to_le_bytes());
        hash.update(&minor.to_le_bytes());
    }
    *hash.finalize().as_bytes()
}
