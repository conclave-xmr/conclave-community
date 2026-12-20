//! Pure simulation-only collector. Transport authentication belongs to the driver.
use crate::types::{MemberIndex, ProposalId, VaultId};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Context {
    pub vault: VaultId,
    pub epoch: u64,
    pub proposal: ProposalId,
}

#[derive(Debug)]
pub struct Collector {
    context: Context,
    eligible: BTreeSet<MemberIndex>,
    threshold: u16,
    received: BTreeSet<MemberIndex>,
}

impl Collector {
    pub fn new(context: Context, eligible: BTreeSet<MemberIndex>, threshold: u16) -> Self {
        Self {
            context,
            eligible,
            threshold,
            received: BTreeSet::new(),
        }
    }
    pub fn receive(&mut self, context: Context, member: MemberIndex) -> bool {
        context == self.context && self.eligible.contains(&member) && self.received.insert(member)
    }
    pub fn aggregate(&self) -> Option<Context> {
        (self.threshold >= 2 && self.received.len() >= usize::from(self.threshold))
            .then_some(self.context)
    }
}
