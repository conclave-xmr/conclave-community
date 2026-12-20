//! Local policy is authenticated separately from the shared invitation.
//! Offline operation has no relay client and never acknowledges an outbox entry.
use std::fs;
use std::path::Path;

use conclave_core::types::VaultId;
use conclave_crypto::invite::InviteParams;
use conclave_store::at_rest::{VaultCipher, write_private_file};
use conclave_store::error::StoreError;
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::traits::{
    InboundStream, MailboxSubscription, OutboundEnvelope, PublishReceipt, Transport, TransportError,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{
    AppError, Clock, Config, Overrides, Request, Response, SystemClock, TransportFactory,
    UnlockedRoot, VaultTransport, WalletFactory, daemon,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalMode {
    #[default]
    Online,
    Offline,
}

pub fn resolve_mode(airgap: bool, invite: &InviteParams) -> LocalMode {
    if airgap || invite.airgap_only || invite.relay_urls.is_empty() {
        LocalMode::Offline
    } else {
        LocalMode::Online
    }
}

const MODE_TABLE: &str = "root_local_mode";
const MODE_KEY: &[u8] = b"v1";

impl UnlockedRoot {
    pub(crate) fn local_mode(&self) -> Result<Option<LocalMode>, AppError> {
        let path = self.data_dir().join("mode.enc");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => daemon::verify_private_regular_file(&path, "mode.enc")?,
        }
        let cipher = VaultCipher::for_vault(self.master_key(), &[0; 32]);
        match cipher
            .decrypt(MODE_TABLE, MODE_KEY, &fs::read(path)?)?
            .as_slice()
        {
            b"online" => Ok(Some(LocalMode::Online)),
            b"offline" => Ok(Some(LocalMode::Offline)),
            _ => Err(StoreError::InvalidKeyOrCorrupt.into()),
        }
    }

    /// Called under daemon.lock, serialized with creation of other vaults.
    pub(crate) fn bind_mode(&self, mode: LocalMode) -> Result<(), AppError> {
        if let Some(existing) = self.local_mode()? {
            if existing != mode {
                return Err(AppError::InvalidInput(
                    "online and offline vaults require separate data directories".into(),
                ));
            }
            return Ok(());
        }
        let tmp = self.data_dir().join("mode.enc.tmp");
        crate::config::reject_if_symlink(&tmp, "mode.enc.tmp")?;
        let cipher = VaultCipher::for_vault(self.master_key(), &[0; 32]);
        let label: &[u8] = match mode {
            LocalMode::Online => b"online",
            LocalMode::Offline => b"offline",
        };
        write_private_file(&tmp, &cipher.encrypt(MODE_TABLE, MODE_KEY, label)?)?;
        fs::rename(tmp, self.data_dir().join("mode.enc"))?;
        fs::File::open(self.data_dir())?.sync_all()?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OfflineTransport;

impl Transport for OfflineTransport {
    async fn publish(&self, _: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        Err(TransportError::ConnectionClosed)
    }

    async fn subscribe_mailboxes(
        &self,
        _: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        Ok(mpsc::channel(1).1)
    }
}

impl VaultTransport for OfflineTransport {
    const MODE: LocalMode = LocalMode::Offline;
}

impl TransportFactory for OfflineTransport {
    type Transport = Self;

    async fn create_transport(
        &self,
        _: &VaultId,
        _: &[String],
        _: MailboxKeys,
    ) -> Result<Self, AppError> {
        Ok(Self)
    }
}

/// Explicit local execution. A failed IPC connection must never select this path.
pub async fn run_once(root: &Path, command: Request) -> Result<Response, AppError> {
    let config = Config::resolve(Overrides {
        data_dir: Some(root.to_owned()),
        ..Overrides::default()
    })?;
    let wallet = config.wallet_factory()?;
    run_once_with_services(config, wallet, SystemClock, command).await
}

pub async fn run_once_with_services<WF, C>(
    config: Config,
    wallet: WF,
    clock: C,
    command: Request,
) -> Result<Response, AppError>
where
    WF: WalletFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    let session = daemon::LocalSession::start(config, wallet, clock).await?;
    let result = session.request(command).await;
    session.finish().await?;
    result
}

/// Display only. Signing always goes through the FSM and its live ownership check.
fn next_window(
    state: &conclave_core::types::VaultState,
    now: u64,
) -> Option<crate::ipc::SigningWindow> {
    use crate::ipc::SigningWindow;
    use conclave_core::{
        baton::active_baton_owner,
        types::{EpochSubState, VaultPhase},
    };

    state.hybrid.selection.as_ref()?;
    state.check_selected_signer().ok()?;
    let local = state.local_index?;
    let VaultPhase::Active {
        epoch,
        substate: EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
    } = &state.phase
    else {
        return None;
    };
    let baton = &active.baton;
    if baton.step >= state.threshold_m
        || state.signed_epochs.contains(epoch)
        || state
            .tampered_baton_checkpoints
            .contains(&(active.proposal_id, baton.step))
    {
        return None;
    }
    let remaining = active
        .intent
        .eligible_signers
        .iter()
        .copied()
        .filter(|m| !baton.signers.contains(m) && !state.exhausted_signers.contains(m))
        .collect::<Vec<_>>();
    if !remaining.contains(&local) {
        return None;
    }
    let cfg = &state.config;
    let guard = cfg.clock_skew_guard_secs.checked_mul(1_000)?;
    let slot = cfg.baton_fallback_slot_secs.checked_mul(1_000)?;
    let mut base = baton.emitted_at_ms;
    if let Some((holder, until)) = baton.assigned_next {
        let end = until.checked_sub(guard)?;
        if holder == local
            && now.max(base) < end
            && active_baton_owner(baton, &remaining, now.max(base), cfg) == Some(local)
        {
            return Some(SigningWindow {
                start_ms: base,
                end_exclusive_ms: end,
            });
        }
        base = until;
    }
    // At most one rotation, plus the current slot if already past its guard.
    let current = now.saturating_sub(base).checked_div(slot)?;
    for i in 0..=remaining.len() {
        let start = base.checked_add(current.checked_add(i as u64)?.checked_mul(slot)?)?;
        let start_ms = start.checked_add(guard)?;
        let end_exclusive_ms = start.checked_add(slot)?.checked_sub(guard)?;
        if now.max(start_ms) < end_exclusive_ms
            && active_baton_owner(baton, &remaining, start_ms, cfg) == Some(local)
        {
            return Some(SigningWindow {
                start_ms,
                end_exclusive_ms,
            });
        }
    }
    None
}

pub(crate) fn status<W: crate::VaultWalletBackend, T: VaultTransport>(
    runtime: &crate::VaultRuntime<W, T>,
    now_ms: u64,
) -> Result<crate::ipc::AirgapStatus, AppError> {
    use crate::ipc::{AirgapStatus, FilePeer, LastImport, SelectedSigner};
    let state = runtime.state();
    let store = runtime.coordinator().store();
    let counts = store.pending_counts()?;
    let peers = if !state.pinned_roster {
        vec![FilePeer {
            seat: None,
            pending: counts.get(&[0; 32]).copied().unwrap_or(0),
        }]
    } else {
        crate::delivery::file_peers(state)
            .map(|key| FilePeer {
                seat: state.member_index_by_sig_pk(&key).map(|s| s.0),
                pending: counts.get(&key).copied().unwrap_or(0),
            })
            .collect()
    };
    let view = state.accepted_view();
    let selected_signers = state
        .members
        .iter()
        .filter(|m| {
            state
                .hybrid
                .selection
                .as_ref()
                .is_some_and(|s| s.signers.contains(&m.index))
        })
        .map(|m| SelectedSigner {
            seat: m.index.0,
            alias: m.alias.clone(),
            sig_pk: hex::encode(m.sig_pk),
        })
        .collect();
    Ok(AirgapStatus {
        peers,
        last_import: store
            .last_import()?
            .map(|(at_ms, report)| LastImport { at_ms, report }),
        view_source: state
            .hybrid
            .agreement
            .as_ref()
            .and_then(|a| a.source)
            .map(|s| s.0),
        view_epoch: view.map(|v| v.epoch),
        view_sequence: view.map(|v| v.sequence),
        view_digest: view.map(|v| hex::encode(v.digest(state.vault_id))),
        view_usable: state.usable_view().is_some(),
        single_source_warning: state.single_source_warning().map(str::to_owned),
        output_sync_halt: state.output_sync_halt().map(str::to_owned),
        selected_signers,
        next_signing_window: if runtime.is_halted_pending_recovery() {
            None
        } else {
            next_window(state, now_ms)
        },
        pending_handoff: state.hybrid.pending_hash.is_some() && state.local_offline(),
        relay_free: state.hybrid.relay_free,
    })
}
