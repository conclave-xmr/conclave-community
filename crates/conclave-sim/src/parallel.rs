//! Independent mock contributions for a fixed synthetic spend. Each simulation
//! owns a ledger and one encrypted in-memory store per participant.
use crate::mock_wallet::{MockLedger, MockMoneroWallet};
use conclave_core::{
    parallel::{Collector, Context},
    types::*,
};
use conclave_store::{
    SignOnceCompletion, TransitionBatch, VaultStore,
    at_rest::{KdfParams, MasterKey},
};
use conclave_wallet::{
    backend::SigningTopology,
    parallel::{matches_mock_token, mock_token},
    verifier::{TransferVerifier, VerifierConfig},
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Ledger = Arc<Mutex<BTreeMap<(VaultId, u64), ProposalId>>>;

#[derive(Debug)]
struct Node {
    wallet: MockMoneroWallet,
    store: VaultStore,
    verified: Mutex<Option<LocalApprovalIntent>>,
}
#[derive(Debug)]
pub struct Simulation {
    vault: VaultId,
    threshold: u16,
    nodes: BTreeMap<MemberIndex, Node>,
    ledger: Ledger,
}
/// Opaque so only the guarded driver can mint a contribution.
#[derive(Debug)]
pub struct Share {
    token: String,
    ledger: Ledger,
    context: Context,
    signer: MemberIndex,
}
#[derive(Debug)]
pub struct Round {
    expected: LocalApprovalIntent,
    ledger: Ledger,
    collector: Collector,
}
impl Round {
    pub fn receive(&mut self, s: &Share) -> bool {
        Arc::ptr_eq(&s.ledger, &self.ledger)
            && matches_mock_token(&s.token, s.signer, &self.expected)
            && self.collector.receive(s.context, s.signer)
    }
}

impl Simulation {
    pub fn new(vault: VaultId, threshold: u16, total: u16) -> Result<Self> {
        if threshold < 2 || threshold > total {
            return Err("invalid threshold".into());
        }
        let mut nodes = BTreeMap::new();
        let ledger = MockLedger::new(0);
        for i in 0..total {
            let key = MasterKey::derive_from_passphrase(
                &i.to_be_bytes(),
                &vault,
                KdfParams::fast_for_tests(),
            )?;
            let mut wallet = MockMoneroWallet::new(ledger.clone(), Network::Stagenet)?;
            wallet.topology = SigningTopology::ParallelAggregation;
            wallet.set_member_index(MemberIndex(i));
            nodes.insert(
                MemberIndex(i),
                Node {
                    wallet,
                    store: VaultStore::open_in_memory(vault, &key)?,
                    verified: Mutex::default(),
                },
            );
        }
        Ok(Self {
            vault,
            threshold,
            nodes,
            ledger: Ledger::default(),
        })
    }
    fn node(&self, i: u16) -> Result<&Node> {
        self.nodes
            .get(&MemberIndex(i))
            .ok_or_else(|| "ineligible signer".into())
    }
    pub fn summary(&self) -> VerifiedTransferSummary {
        VerifiedTransferSummary {
            recipients: vec![("recipient".into(), 100)],
            fee: 1,
            change_address: "vault".into(),
            change_amount: 9,
            amount_in: 110,
            unlock_time: 0,
            dummy_outputs: 0,
            payment_id: String::new(),
        }
    }
    fn proposal(&self, epoch: u64, created: u64) -> Result<LocalApprovalIntent> {
        let verified_intent_hash =
            compute_verified_intent_hash(&self.vault, epoch, &self.summary())?;
        Ok(LocalApprovalIntent {
            vault_id: self.vault,
            epoch,
            proposal_id: compute_proposal_id(
                &self.vault,
                epoch,
                MemberIndex(0),
                &verified_intent_hash,
                created,
            ),
            verified_intent_hash,
            approved_at_ms: created,
        })
    }
    fn context(&self, epoch: u64, created: u64) -> Result<Context> {
        Ok(Context {
            vault: self.vault,
            epoch,
            proposal: self.proposal(epoch, created)?.proposal_id,
        })
    }
    pub fn round(&self, epoch: u64, created: u64) -> Result<Round> {
        Ok(Round {
            expected: self.proposal(epoch, created)?,
            ledger: self.ledger.clone(),
            collector: Collector::new(
                self.context(epoch, created)?,
                self.nodes.keys().copied().collect(),
                self.threshold,
            ),
        })
    }
    pub fn verify(
        &self,
        i: u16,
        epoch: u64,
        created: u64,
        actual: &VerifiedTransferSummary,
    ) -> Result<()> {
        let node = self.node(i)?;
        let mut verified = node.verified.lock().map_err(|_| "verification lock")?;
        *verified = None;
        let expected = self.summary();
        let approval = self.proposal(epoch, created)?;
        let intent = CanonicalSpendIntent {
            recipients: expected.recipients,
            fee: expected.fee,
            change_address: expected.change_address,
            change_amount: expected.change_amount,
            unlock_time: 0,
            eligible_signers: self.nodes.keys().copied().collect(),
            encrypted_memo: vec![],
        };
        TransferVerifier::verify(
            &self.vault,
            epoch,
            "vault",
            &intent,
            &approval.verified_intent_hash,
            std::slice::from_ref(actual),
            &VerifierConfig::default(),
        )?;
        *verified = Some(approval);
        Ok(())
    }
    fn verified(&self, i: u16, epoch: u64, created: u64) -> Result<LocalApprovalIntent> {
        let expected = self.proposal(epoch, created)?;
        if self
            .node(i)?
            .verified
            .lock()
            .map_err(|_| "verification lock")?
            .as_ref()
            != Some(&expected)
        {
            return Err("verification required".into());
        }
        Ok(expected)
    }
    pub fn approve(&self, i: u16, epoch: u64, created: u64) -> Result<()> {
        self.node(i)?
            .store
            .save_approval_intent(&self.verified(i, epoch, created)?)?;
        Ok(())
    }
    pub fn share(&self, i: u16, epoch: u64, created: u64) -> Result<Share> {
        let node = self.node(i)?;
        let verified = self.verified(i, epoch, created)?;
        let proposal_id = verified.proposal_id;
        let approved = node
            .store
            .load_approval_intent(epoch, proposal_id)?
            .filter(|a| a == &verified)
            .ok_or("approval required")?;
        node.store
            .reserve_sign_once(epoch, proposal_id, verified.verified_intent_hash, created)?;
        let signer = MemberIndex(i);
        let signed_txset_hex = mock_token(&node.wallet, signer, &verified, &approved)?;
        node.store.commit_transition(&TransitionBatch {
            sign_once_completion: Some(SignOnceCompletion {
                epoch,
                proposal_id,
                signed_txset_hex: signed_txset_hex.clone(),
                tx_hashes: vec![],
                completed_at_ms: created,
            }),
            ..Default::default()
        })?;
        Ok(Share {
            token: signed_txset_hex,
            ledger: self.ledger.clone(),
            context: self.context(epoch, created)?,
            signer,
        })
    }
    pub fn approved_share(&self, i: u16, epoch: u64, created: u64) -> Result<Share> {
        self.verify(i, epoch, created, &self.summary())?;
        self.approve(i, epoch, created)?;
        self.share(i, epoch, created)
    }
    pub fn submit(&self, round: &Round) -> bool {
        if !Arc::ptr_eq(&self.ledger, &round.ledger) {
            return false;
        }
        let Some(ctx) = round.collector.aggregate() else {
            return false;
        };
        let Ok(mut ledger) = self.ledger.lock() else {
            return false;
        };
        if let std::collections::btree_map::Entry::Vacant(entry) =
            ledger.entry((ctx.vault, ctx.epoch))
        {
            entry.insert(ctx.proposal);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn substituted_token_is_rejected() -> Result<()> {
        let v = Simulation::new([1; 32], 2, 3)?;
        let mut a = v.approved_share(0, 1, 0)?;
        let b = v.approved_share(1, 1, 0)?;
        a.token = b.token.clone();
        let mut round = v.round(1, 0)?;
        assert!(!round.receive(&a));
        assert!(round.receive(&b));
        assert!(!v.submit(&round));
        Ok(())
    }
}
