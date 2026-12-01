//! Exact funding, prepaid movement fees and lifetime rent at the including height.

use super::{Funding, units};
use crate::{
    consts::{MAX_EDGE_OUTPUTS, MAX_PARTY_INPUTS},
    context::{BlockHeight, Cost, Fees},
    error::InvalidOpenReason,
    list::List,
    object::{Edge, EdgeValues},
    primitive::{CoinId, EdgeId},
    terms::{Terms, TermsProfile},
    tx::{CloseKind, Payout, Tx},
};

/// Coin IDs and finalized values for each side's contribution.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct OpenFunding([List<(CoinId, u64), MAX_PARTY_INPUTS>; 2]);

impl OpenFunding {
    /// Creates the priced inputs in side order.
    #[must_use]
    pub const fn new(
        a: List<(CoinId, u64), MAX_PARTY_INPUTS>,
        b: List<(CoinId, u64), MAX_PARTY_INPUTS>,
    ) -> Self {
        Self([a, b])
    }

    /// Returns the transaction funding in canonical order.
    #[must_use]
    pub fn funding(&self) -> Funding {
        let [a, b] = &self.0;
        Funding::new(ids(a), ids(b))
    }

    const fn len(&self) -> usize {
        let [a, b] = &self.0;
        a.len() + b.len()
    }

    fn side_value(&self, side: crate::Side) -> Option<u64> {
        side.get(&self.0).checked_sum(|(_, value)| *value)
    }

    fn total(&self) -> Option<u64> {
        self.side_value(crate::Side::A)?
            .checked_add(self.side_value(crate::Side::B)?)
    }
}

fn ids(coins: &List<(CoinId, u64), MAX_PARTY_INPUTS>) -> List<CoinId, MAX_PARTY_INPUTS> {
    coins.clone().map(CoinId::ZERO, |(id, _)| id)
}

/// What the kernel would compute for a prospective [`Tx::Open`].
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct OpenProjection {
    edge: EdgeId,
    open_fee: u64,
    lifetime_fee: u64,
    values: EdgeValues,
    timeout_payout: Option<u64>,
}

impl OpenProjection {
    /// Returns the id the produced edge will have.
    #[must_use]
    pub const fn edge(&self) -> EdgeId {
        self.edge
    }

    /// Returns the fee charged for executing the open itself.
    #[must_use]
    pub const fn open_fee(&self) -> u64 {
        self.open_fee
    }

    /// Returns the prepaid lifetime rent.
    #[must_use]
    pub const fn lifetime_fee(&self) -> u64 {
        self.lifetime_fee
    }

    /// Returns the principal, close reserve and committed fee schedule.
    #[must_use]
    pub const fn values(&self) -> EdgeValues {
        self.values
    }

    /// Returns the required Basic timeout payout, if any.
    #[must_use]
    pub const fn timeout_payout(&self) -> Option<u64> {
        self.timeout_payout
    }
}

/// Returns what the kernel would compute for the open of `terms` funded
/// by `funding` at `height` under `fees`.
///
/// # Errors
///
/// The same [`InvalidOpenReason`] `apply_open` would return for the same
/// inputs, for every rule that reads only values and terms. See the module documentation for the rules that
/// read state, signatures, or the terms' own payout list, and that this
/// therefore does not apply.
pub fn open_projection(
    height: BlockHeight,
    fees: Fees,
    funding: &OpenFunding,
    terms: &Terms,
) -> Result<OpenProjection, InvalidOpenReason> {
    let debits = open_debits(height, fees, funding.len(), funding.total(), terms)?;
    check_channel_funding(
        terms,
        &debits,
        [
            funding.side_value(crate::Side::A),
            funding.side_value(crate::Side::B),
        ],
    )?;
    Ok(OpenProjection {
        edge: Tx::edge_id_of(&funding.funding(), terms),
        open_fee: debits.open_fee,
        lifetime_fee: debits.lifetime_fee,
        values: debits.edge.values(),
        timeout_payout: debits.timeout_payout,
    })
}

/// The three debits an open charges, the edge they leave behind, and the
/// timeout payout that edge requires.
pub(super) struct OpenDebits {
    pub(super) open_fee: u64,
    pub(super) lifetime_fee: u64,
    pub(super) edge: Edge,
    pub(super) timeout_payout: Option<u64>,
}

/// Charges an open and builds the edge it produces.
///
/// `coins` is how many funding coins it spends and `total` what they are
/// worth — `None` for a sum that overflowed, which is a rejection here
/// rather than at the summing site so the reason is named once.
pub(super) fn open_debits(
    height: BlockHeight,
    fees: Fees,
    coins: usize,
    total: Option<u64>,
    terms: &Terms,
) -> Result<OpenDebits, InvalidOpenReason> {
    let charges = open_charges(height, fees, coins, terms.profile(), terms.timeout())?;
    let OpenCharges {
        open_fee,
        lifetime_fee,
        reserve,
    } = charges;
    let total = total.ok_or(InvalidOpenReason::FundingOverflow)?;
    let edge = Edge::open(
        total,
        terms.parties(),
        terms.hash(),
        (open_fee, lifetime_fee, reserve, fees),
        terms.timeout(),
        terms.allowed_closes(),
    )?;
    let timeout_payout = timeout_payout(edge.values(), terms)?;
    Ok(OpenDebits {
        open_fee,
        lifetime_fee,
        edge,
        timeout_payout,
    })
}

#[derive(Clone, Copy)]
struct OpenCharges {
    open_fee: u64,
    lifetime_fee: u64,
    reserve: u64,
}

impl OpenCharges {
    fn funding_value(
        self,
        c: &crate::ChannelTerms,
        side: crate::Side,
    ) -> Result<u64, InvalidOpenReason> {
        let locked = side
            .get(&c.side)
            .locked()
            .ok_or(InvalidOpenReason::FundingOverflow)?;
        if side != c.fee_payer {
            return Ok(locked);
        }
        locked
            .checked_add(self.open_fee)
            .and_then(|n| n.checked_add(self.lifetime_fee))
            .and_then(|n| n.checked_add(self.reserve))
            .ok_or(InvalidOpenReason::FundingOverflow)
    }
}

pub(super) fn open_cost(coins: usize) -> Cost {
    Cost::new(1, units(coins).saturating_add(1), 2)
}

fn open_charges(
    height: BlockHeight,
    fees: Fees,
    coins: usize,
    profile: TermsProfile<'_>,
    end: BlockHeight,
) -> Result<OpenCharges, InvalidOpenReason> {
    let actual = open_cost(coins);
    let (priced, close) = match profile {
        TermsProfile::Basic => (actual, CloseKind::Mutual),
        TermsProfile::Channel(c) => {
            c.validate(height)?;
            let prepaid = super::action::OPEN_MOVE_TARIFF;
            (
                actual
                    .checked_add(prepaid)
                    .ok_or(InvalidOpenReason::FeeOverflow)?,
                CloseKind::Agreed,
            )
        }
    };
    let open_fee = fees.charge(priced).ok_or(InvalidOpenReason::FeeOverflow)?;
    let blocks = end
        .get()
        .checked_sub(height.get())
        .filter(|v| *v > 0)
        .ok_or(InvalidOpenReason::TimeoutNotFuture)?;
    let lifetime_fee = fees
        .lifetime()
        .checked_mul(blocks)
        .ok_or(InvalidOpenReason::LifetimeFeeOverflow)?;
    let reserve = fees
        .charge(close.close_cost(MAX_EDGE_OUTPUTS))
        .ok_or(InvalidOpenReason::ReserveOverflow)?;
    Ok(OpenCharges {
        open_fee,
        lifetime_fee,
        reserve,
    })
}

/// Returns the total a shape's committed timeout payouts must sum to, or
/// `None` for a shape that commits none.
///
/// The same price the timeout close will actually be charged. A profile
/// whose timeout touches extra slots requires a smaller payout, and
/// reading that price from anywhere but the one function that computes
/// it would let an open commit a payout its own close could never
/// satisfy.
///
/// A shape with no committed timeout payout has nothing to require: its
/// value is settled by the close paths its own set admits, not by a
/// payout fixed at open. It still pays lifetime rent to its horizon.
fn timeout_payout(values: EdgeValues, terms: &Terms) -> Result<Option<u64>, InvalidOpenReason> {
    let Some(outputs) = terms.timeout_outputs() else {
        return Ok(None);
    };
    let cost = CloseKind::Timeout.close_cost(outputs.len());
    values
        .close_value(cost)
        .map(Some)
        .ok_or(InvalidOpenReason::ReserveOverflow)
}

/// Checks the terms' committed timeout payouts against the total this
/// open requires, and against the two destinations the terms commit.
///
/// A timeout close needs no signature, so whatever these payouts name is
/// paid to whoever it names. Every one of them must therefore land
/// exactly at one party's committed destination — owner and delegate
/// both — or the timeout becomes a way to pay a key the parties never
/// committed.
///
/// Timeout-vs-height rejection happens earlier, in `open_lifetime_fee`:
/// a non-future timeout cannot price a lifetime fee. By the time this
/// runs, `terms.timeout() > height` already holds.
pub(super) fn check_timeout_payout(
    debits: &OpenDebits,
    terms: &Terms,
) -> Result<(), InvalidOpenReason> {
    let (Some(required), Some(outputs)) = (debits.timeout_payout, terms.timeout_outputs()) else {
        return Ok(());
    };
    let committed = payout_total(outputs).ok_or(InvalidOpenReason::TermsPayoutOverflow)?;
    if committed != required {
        return Err(InvalidOpenReason::TermsValueMismatch);
    }
    let parties = terms.parties();
    if outputs.iter().all(|p| parties.is_destination(*p, false)) {
        Ok(())
    } else {
        Err(InvalidOpenReason::TimeoutPayoutNotCommitted)
    }
}

fn payout_total<const N: usize>(outputs: &List<Payout, N>) -> Option<u64> {
    outputs.checked_sum(|output| output.value())
}

pub(super) fn check_channel_funding(
    terms: &Terms,
    debits: &OpenDebits,
    actual: [Option<u64>; 2],
) -> Result<(), InvalidOpenReason> {
    if let TermsProfile::Channel(c) = terms.profile() {
        for side in crate::Side::ALL {
            let charges = OpenCharges {
                open_fee: debits.open_fee,
                lifetime_fee: debits.lifetime_fee,
                reserve: debits.edge.reserve(),
            };
            if *side.get(&actual) != Some(charges.funding_value(c, side)?) {
                return Err(InvalidOpenReason::ChannelFunding);
            }
        }
    }
    Ok(())
}

impl crate::ChannelTerms {
    /// Amount this side must fund, including the fee payer's exact rent, reserve and move prepayment.
    /// The input count covers both parties' funding lists.
    ///
    /// # Errors
    /// Returns the same policy, height or arithmetic rejection as the kernel open.
    pub fn funding_value(
        &self,
        side: crate::Side,
        now: BlockHeight,
        input_count: usize,
        fees: Fees,
    ) -> Result<u64, InvalidOpenReason> {
        let end = self.rent_until().ok_or(InvalidOpenReason::ChannelTiming)?;
        open_charges(now, fees, input_count, TermsProfile::Channel(self), end)?
            .funding_value(self, side)
    }
    /// Checks policy and timing before funding is priced.
    ///
    /// # Errors
    /// Returns the policy, timing or funding arithmetic rule that failed.
    pub fn validate(&self, now: BlockHeight) -> Result<(), InvalidOpenReason> {
        let staked = self.side.iter().any(|x| x.penalty.violation > 0);
        self.timing.validate(self.horizon, now, staked)?;
        crate::SideTerms::validate_pair(&self.side)
    }
}

impl crate::ChannelTiming {
    /// Checks deadline arithmetic, the edge lifetime and the evidence filing window.
    ///
    /// # Errors
    /// Returns the open timing rejection for an inadmissible window.
    pub fn validate(
        &self,
        horizon: BlockHeight,
        now: BlockHeight,
        staked: bool,
    ) -> Result<(), InvalidOpenReason> {
        let t = self;
        let span = t
            .admission
            .checked_add(t.dispatch)
            .and_then(|n| n.checked_add(t.delivery))
            .ok_or(InvalidOpenReason::ChannelTiming)?;
        if [t.admission, t.dispatch, t.delivery, t.grace].contains(&0)
            || t.response < Self::MIN_RESPONSE_BLOCKS
            || span.checked_add(t.grace).is_none()
            || horizon <= now
            || self
                .rent_until(horizon)
                .and_then(|h| h.get().checked_sub(now.get()))
                .is_none_or(|blocks| blocks > crate::MAX_EDGE_LIFETIME_BLOCKS)
        {
            return Err(InvalidOpenReason::ChannelTiming);
        }
        if (staked && span.checked_add(t.filing).is_none_or(|n| n > t.evidence))
            || (!staked && (t.evidence != 0 || t.filing != 0))
        {
            return Err(InvalidOpenReason::ChannelTiming);
        }
        Ok(())
    }
}

impl crate::SideTerms {
    /// Checks both funded lanes, their penalties, routes and job price bounds.
    ///
    /// # Errors
    /// Returns [`InvalidOpenReason::ChannelPolicy`] for inadmissible terms.
    pub fn validate_pair(sides: &[Self; 2]) -> Result<(), InvalidOpenReason> {
        if sides.iter().all(|x| x.cap == 0) {
            return Err(InvalidOpenReason::ChannelPolicy);
        }
        for side in crate::Side::ALL {
            let x = *side.get(sides);
            let p = x.penalty;
            let largest_fault = p
                .violation
                .saturating_add(p.understate.max(p.miss))
                .min(x.deposit);
            if [p.violation, p.understate, p.miss, x.route.award]
                .iter()
                .any(|n| *n > x.deposit)
                || (p.violation > 0 && x.job_price_max == 0)
                || x.job_price_max > side.other().get(sides).cap
                || (x.deposit == 0 && x.route.remainder.is_some())
                || (largest_fault > x.route.award && x.route.remainder.is_none())
            {
                return Err(InvalidOpenReason::ChannelPolicy);
            }
        }
        Ok(())
    }
}
