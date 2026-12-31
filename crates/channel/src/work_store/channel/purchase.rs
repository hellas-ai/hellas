//! The jobs this side buys, and what became of them.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurchaseState {
    Proposed,
    Accepted,
    /// The proposal ended without an answer from the provider. It can no longer
    /// be paid for.
    NotAccepted,
    Unpaid,
    Paid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoughtJob {
    pub nonce: u64,
    pub work: Digest,
    /// The commitment to the request the job was proposed for.
    pub request: Digest,
    pub state: PurchaseState,
}

impl BoughtJob {
    /// `None` for a job this side sells.
    pub(super) fn of(channel: &Channel, work: &Digest) -> Option<Self> {
        let (authorization, state) = if let Some(job) = channel.book.jobs.get(work) {
            let state = match job.phase() {
                JobPhase::HalfSigned => PurchaseState::Proposed,
                _ => PurchaseState::Accepted,
            };
            (&job.authorization, state)
        } else {
            let ended = channel.book.terminals.get(work)?;
            let state = match (ended.phase, &ended.outcome) {
                (JobPhase::HalfSigned, _) => PurchaseState::NotAccepted,
                (_, TerminalOutcome::Certified { .. }) => PurchaseState::Paid,
                _ => PurchaseState::Unpaid,
            };
            (&ended.proposal.authorization, state)
        };
        (authorization.worker != channel.side).then_some(Self {
            nonce: authorization.proposal_nonce,
            work: *work,
            request: authorization.request_commitment,
            state,
        })
    }
}

impl PurchaseState {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::NotAccepted => "not accepted",
            Self::Unpaid => "unpaid",
            Self::Paid => "paid",
        }
    }

    pub(super) fn from_name(name: &str) -> Option<Self> {
        [
            Self::Proposed,
            Self::Accepted,
            Self::NotAccepted,
            Self::Unpaid,
            Self::Paid,
        ]
        .into_iter()
        .find(|state| state.name() == name)
    }
}
