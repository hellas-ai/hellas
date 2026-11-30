//! Canonical move, carrying the terms witness on every path.
use crate::{
    Cost, EdgeId, PartyAuth, Side, SignedLane, StartId, Terms, Validity, WorkViolation,
    channel::fields,
};
crate::canonical::tagged_codec! {
/// Registry transition requested by a channel transaction.
#[allow(
    clippy::large_enum_variant,
    reason = "consensus witnesses are bounded and stored inline in the allocation-free kernel"
)]
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub enum ChannelAction, envelope = None::<u8>; {
    /// Open the contest with a statement of both lanes.
    0 => Start {
        /// Side claiming its debt.
        opener: Side,
        /// Debt the opener admits.
        own: u64,
        /// Highest incoming certificate presented.
        owed: Option<SignedLane>,
        /// Inclusive signed height interval.
        validity: Validity,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Start without a statement at or after the horizon.
    1 => Expire,
    /// Raise the opposite payer's lane, discharging an outstanding turn.
    2 => Raise {
        /// Record identity.
        start_id: StartId,
        /// Side making the statement.
        side: Side,
        /// Payer's certificate raising the floor.
        cert: SignedLane,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Discharge this side's turn without raising a lane.
    3 => Concede {
        /// Record identity.
        start_id: StartId,
        /// Side making the statement.
        side: Side,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Strip the delegation from the owner's payout.
    4 => Exit {
        /// Record identity.
        start_id: StartId,
        /// Side making the statement.
        side: Side,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Record a first covered violation against a worker.
    5 => Violate {
        /// Accused worker.
        against: Side,
        /// Authenticated evidence.
        evidence: WorkViolation,
    },
}
}

/// One contest action on an edge.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct Move {
    /// Live edge to advance.
    pub edge: EdgeId,
    /// Terms matching the live edge commitment.
    pub terms: Terms,
    /// Signed or permissionless transition.
    pub action: ChannelAction,
}
fields!(Move {
    edge: EdgeId,
    terms: Terms,
    action: ChannelAction
});
const SIGNED_MOVE: Cost = Cost::new(1, 2, 1);
const CERTIFIED_MOVE: Cost = Cost::new(1, 2, 2);
const TERMS_VIOLATION: Cost = Cost::new(1, 2, 3);
const EQUIVOCATION: Cost = Cost::new(1, 2, 4);

const fn sum_costs(mut costs: &[Cost]) -> Cost {
    let mut total = Cost::new(0, 0, 0);
    while let [cost, rest @ ..] = costs {
        total = Cost::new(
            total.base() + cost.base(),
            total.slots() + cost.slots(),
            total.proofs() + cost.proofs(),
        );
        costs = rest;
    }
    total
}

// Fixed opening tariff for one start, two answers, two violations and two exits.
// Further raises consume the same block cost as the first.
pub(super) const OPEN_MOVE_TARIFF: Cost = sum_costs(&[
    CERTIFIED_MOVE,
    CERTIFIED_MOVE,
    CERTIFIED_MOVE,
    EQUIVOCATION,
    EQUIVOCATION,
    SIGNED_MOVE,
    SIGNED_MOVE,
]);
impl Move {
    /// Actual block-admission cost, independent of prepayment.
    #[must_use]
    pub const fn cost(&self) -> Cost {
        match &self.action {
            ChannelAction::Start { owed: Some(_), .. } | ChannelAction::Raise { .. } => {
                CERTIFIED_MOVE
            }
            ChannelAction::Start { .. }
            | ChannelAction::Concede { .. }
            | ChannelAction::Exit { .. } => SIGNED_MOVE,
            ChannelAction::Expire => Cost::new(1, 2, 0),
            ChannelAction::Violate { evidence, .. } => match evidence.kind {
                crate::WorkViolationKind::Equivocation(_) => EQUIVOCATION,
                crate::WorkViolationKind::TermsViolation => TERMS_VIOLATION,
            },
        }
    }
}

impl Move {
    /// Validates a move against finalized or staged state without writing any effects.
    ///
    /// # Errors
    /// Returns the same rejection as applying the move at this height.
    pub fn validate<B: crate::Batch, V: crate::SigVerifier + ?Sized>(
        &self,
        context: crate::Context,
        verifier: &V,
        batch: &B,
    ) -> Result<(), crate::ApplyError> {
        super::work::apply_move(self, context, verifier, batch).map(|_| ())
    }
}
