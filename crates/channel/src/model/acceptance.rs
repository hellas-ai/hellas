//! The limits one side applies to every channel term the other side offers.
//!
//! Both sides run the same check on the complete terms, each from its own
//! side. A payer builds its limits from its owner's flags; a provider builds
//! them from its owner policy and its own watcher poll.
use super::paid_policy::{OfferTiming, SideName};
use hellas_kernel::{
    BlockHeight, ChannelTerms, CoinDelegation, DepositScope, Key, PayoutDestination, Side,
    SideTerms, WorkJobDeadlines,
};
use serde::{Deserialize, Serialize};
use std::{fmt, num::NonZeroU64, time::Duration};

/// Jobs at the quoted price a payer funds when it sets no funding limit.
pub const DEFAULT_FUNDED_JOBS: u64 = 100;

/// Most finalized blocks a payer accepts between now and the horizon when
/// it sets no limit: ten times the shipped channel lifetime.
pub const DEFAULT_MAX_HORIZON_BLOCKS: u64 = 100_000;

/// The most a side commits to one channel, its own collateral included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundingLimit {
    /// At most this value.
    Total(u64),
    /// The own deposit limit plus this many jobs at the quoted price.
    Jobs(u64),
}

/// Where a side's own forfeits may go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OwnRemainder {
    /// To this side's owner, held at most by its own signer, or nowhere: the
    /// rule for terms the counterparty writes.
    #[default]
    OwnerOrNowhere,
    /// Exactly here: what the side's own policy names for terms it writes.
    Exactly(Option<PayoutDestination>),
}

/// Every bound one side holds the offered terms to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermsAcceptance {
    /// Shortest real time the response window must span after its Start's
    /// block, at the certified block interval sampled from a fresh tip.
    /// Zero leaves only the kernel minimum.
    pub min_response_wait: Duration,
    /// Most finalized blocks from a job's proposal to its payment deadline.
    pub max_payment_blocks: u64,
    /// Longest unilateral close wait `max(W, E)`, in finalized blocks.
    pub max_close_window: u64,
    /// Fewest filing blocks accepted when the counterparty is staked.
    pub min_filing_blocks: u64,
    /// Most finalized blocks from now to the channel horizon.
    pub max_horizon_blocks: u64,
    /// Own funding: cap, deposit and any fees this side pays.
    pub max_funding: FundingLimit,
    /// Own collateral. The kernel keeps the award and every penalty within it.
    pub max_deposit: u64,
    /// Own missed-turn penalty, the realistic loss of an offline side.
    pub max_miss_penalty: u64,
    /// Whether this side does jobs. A side that never works accepts no job
    /// price ceiling, which forces its violation penalty to zero.
    pub works: bool,
    /// Where this side's own forfeits may go.
    pub own_remainder: OwnRemainder,
    /// Accept counterparty collateral that does not deter every
    /// simultaneous fault.
    pub allow_uncovered: bool,
    /// Fewest units the counterparty forfeits for a proven violation.
    pub min_counterparty_violation: u64,
}

/// What a side read before judging terms: its own position and a fresh tip.
#[derive(Clone, Copy, Debug)]
pub struct Offered<'a> {
    pub terms: &'a ChannelTerms,
    pub own: Side,
    /// Height of the fresh certified tip the terms are judged at.
    pub now: BlockHeight,
    /// Certified block interval sampled at that tip, or why the chain cannot
    /// give one yet.
    pub block_ms: Result<u64, ChainNotReady>,
    /// What this side funds at `now`.
    pub own_funding: u64,
    /// The quoted price of one job.
    pub price: u64,
}

/// Why the chain cannot yet give the block rate a response window is sized
/// by. Temporary: a later finalized block can end it, so it is waited out
/// rather than read as refused terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ChainNotReady {
    #[error("the chain is at height {height}, and a block rate needs three finalized blocks")]
    TooYoung { height: u64 },
    #[error("the certified tip is too old to measure a block rate from")]
    StaleTip,
    #[error("no two adjoining certified block intervals are within 10 ms to 60 s, as after a halt")]
    Intervals,
    #[error("the source cannot yet serve the certified blocks a block rate is measured from")]
    MissingBlocks,
    #[error("the source is at height {height}, behind the quote's height {required}")]
    BehindQuote { height: u64, required: u64 },
    #[error("the source is at height {height}, behind the provider's journal at height {required}")]
    BehindJournal { height: u64, required: u64 },
}

/// An offer this side cannot judge yet, or one it refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptanceError {
    ChainNotReady(ChainNotReady),
    Refused(TermsRefusal),
}

/// The first offered term outside a side's limits. Read it through
/// [`TermsRefused::read_by`], which knows whose limits refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TermsRefusal {
    /// Finalized blocks from now to the horizon.
    Horizon {
        quoted: u64,
        maximum: u64,
    },
    JobFit,
    /// Finalized blocks from a job's proposal to its payment deadline.
    PaymentSpan {
        quoted: u64,
        maximum: u64,
    },
    /// `max(W, E)`, in finalized blocks.
    CloseWindow {
        quoted: u64,
        maximum: u64,
    },
    /// Response blocks against those the judge's watcher needs.
    Response {
        quoted: u64,
        minimum: u64,
    },
    Filing {
        quoted: u64,
        minimum: u64,
    },
    Funding {
        quoted: u64,
        maximum: u64,
    },
    Deposit {
        quoted: u64,
        maximum: u64,
    },
    /// The award a scope lets the counterparty claim from the deposit.
    Award {
        quoted: u64,
        maximum: u64,
    },
    Miss {
        quoted: u64,
        maximum: u64,
    },
    /// Own job price ceiling.
    JobPrice {
        quoted: u64,
        maximum: u64,
    },
    /// Own forfeits go somewhere the judge does not accept.
    Remainder,
    /// What the counterparty's deposit and violation penalty lack to deter
    /// every simultaneous fault.
    Uncovered {
        deposit: u64,
        violation: u64,
    },
    CounterpartyStake {
        quoted: u64,
        minimum: u64,
    },
    SameSigner,
    /// A deposit scope that ends before the lock it would fund: `expiry`
    /// against the first height it must still hold at.
    ScopeExpiry {
        expiry: u64,
        required: u64,
    },
}

/// A refusal with the side whose limits refused, as it travels to the
/// counterparty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsRefused {
    #[serde(with = "SideName")]
    pub by: Side,
    pub refusal: TermsRefusal,
}

/// Limits a buyer sets before requesting a paid channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PaidAcceptance {
    pub max_payment_blocks: NonZeroU64,
    pub max_close_window: u64,
    pub max_horizon_blocks: u64,
    /// An explicit total, including collateral and fees. When omitted, use
    /// the deposit limit plus a budget for jobs at the quoted price.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_funding: Option<u64>,
    pub max_deposit: u64,
    pub max_miss_penalty: u64,
    pub min_filing_blocks: u64,
    pub min_response_wait_ms: NonZeroU64,
    pub min_provider_violation_penalty: u64,
    pub allow_uncovered_deposit: bool,
}

impl Default for PaidAcceptance {
    fn default() -> Self {
        Self {
            max_payment_blocks: const { NonZeroU64::new(10_000).unwrap() },
            max_close_window: 10_000,
            max_horizon_blocks: DEFAULT_MAX_HORIZON_BLOCKS,
            max_funding: None,
            max_deposit: 0,
            max_miss_penalty: 0,
            min_filing_blocks: 0,
            min_response_wait_ms: const { NonZeroU64::new(crate::work::OBSERVATION_POLL_MS).unwrap() },
            min_provider_violation_penalty: 0,
            allow_uncovered_deposit: false,
        }
    }
}

impl From<PaidAcceptance> for TermsAcceptance {
    fn from(buyer: PaidAcceptance) -> Self {
        Self {
            max_payment_blocks: buyer.max_payment_blocks.get(),
            max_close_window: buyer.max_close_window,
            max_horizon_blocks: buyer.max_horizon_blocks,
            max_funding: buyer
                .max_funding
                .map_or(FundingLimit::Jobs(DEFAULT_FUNDED_JOBS), FundingLimit::Total),
            max_deposit: buyer.max_deposit,
            max_miss_penalty: buyer.max_miss_penalty,
            min_filing_blocks: buyer.min_filing_blocks,
            min_response_wait: Duration::from_millis(buyer.min_response_wait_ms.get()),
            min_counterparty_violation: buyer.min_provider_violation_penalty,
            allow_uncovered: buyer.allow_uncovered_deposit,
            works: false,
            own_remainder: OwnRemainder::OwnerOrNowhere,
        }
    }
}

impl Default for TermsAcceptance {
    fn default() -> Self {
        PaidAcceptance::default().into()
    }
}

impl TermsAcceptance {
    /// Checks every rule in order and returns the job deadlines as offsets
    /// from a proposal anchor. The response window is checked last: it needs
    /// a block rate, so a chain not ready yet is reported only for terms that
    /// pass every other rule.
    pub fn check(&self, offered: Offered<'_>) -> Result<WorkJobDeadlines, AcceptanceError> {
        let offsets = self
            .check_terms(offered)
            .map_err(AcceptanceError::Refused)?;
        if !self.min_response_wait.is_zero() {
            let block_ms = offered.block_ms.map_err(AcceptanceError::ChainNotReady)?;
            let minimum = OfferTiming::response_blocks_spanning(self.min_response_wait, block_ms)
                .ok_or(AcceptanceError::ChainNotReady(ChainNotReady::Intervals))?;
            if offered.terms.timing.response < minimum {
                return Err(AcceptanceError::Refused(TermsRefusal::Response {
                    quoted: offered.terms.timing.response,
                    minimum,
                }));
            }
        }
        Ok(offsets)
    }

    fn check_terms(&self, offered: Offered<'_>) -> Result<WorkJobDeadlines, TermsRefusal> {
        let Offered {
            terms,
            own,
            now,
            block_ms: _,
            own_funding,
            price,
        } = offered;
        let other = own.other();
        let mine = *own.get(&terms.side);
        let theirs = *other.get(&terms.side);
        let timing = terms.timing;

        let horizon = terms.horizon.get().saturating_sub(now.get());
        if horizon > self.max_horizon_blocks {
            return Err(TermsRefusal::Horizon {
                quoted: horizon,
                maximum: self.max_horizon_blocks,
            });
        }
        timing
            .deadlines(now, terms.horizon)
            .ok_or(TermsRefusal::JobFit)?;
        let offsets = timing
            .deadlines(BlockHeight::new(0), BlockHeight::new(u64::MAX))
            .ok_or(TermsRefusal::JobFit)?;
        if offsets.payment.get() > self.max_payment_blocks {
            return Err(TermsRefusal::PaymentSpan {
                quoted: offsets.payment.get(),
                maximum: self.max_payment_blocks,
            });
        }
        let close_window = timing.response.max(timing.evidence);
        if close_window > self.max_close_window {
            return Err(TermsRefusal::CloseWindow {
                quoted: close_window,
                maximum: self.max_close_window,
            });
        }
        if theirs.penalty.violation > 0 && timing.filing < self.min_filing_blocks {
            return Err(TermsRefusal::Filing {
                quoted: timing.filing,
                minimum: self.min_filing_blocks,
            });
        }
        let max_funding = match self.max_funding {
            FundingLimit::Total(total) => total,
            FundingLimit::Jobs(jobs) => jobs.saturating_mul(price).saturating_add(self.max_deposit),
        };
        if own_funding > max_funding {
            return Err(TermsRefusal::Funding {
                quoted: own_funding,
                maximum: max_funding,
            });
        }
        if mine.deposit > self.max_deposit {
            return Err(TermsRefusal::Deposit {
                quoted: mine.deposit,
                maximum: self.max_deposit,
            });
        }
        if mine.penalty.miss > self.max_miss_penalty {
            return Err(TermsRefusal::Miss {
                quoted: mine.penalty.miss,
                maximum: self.max_miss_penalty,
            });
        }
        if !self.works && mine.job_price_max != 0 {
            return Err(TermsRefusal::JobPrice {
                quoted: mine.job_price_max,
                maximum: 0,
            });
        }
        let party = terms.parties.get(own);
        let remainder_accepted = match self.own_remainder {
            OwnRemainder::OwnerOrNowhere => mine.route.remainder.is_none_or(|destination| {
                destination.owner == party.owner()
                    && destination
                        .delegation
                        .key()
                        .is_none_or(|key| key == party.signer())
            }),
            OwnRemainder::Exactly(expected) => mine.route.remainder == expected,
        };
        if !remainder_accepted {
            return Err(TermsRefusal::Remainder);
        }
        if !self.allow_uncovered && !theirs.covered() {
            let shortfall = theirs.shortfall();
            return Err(TermsRefusal::Uncovered {
                deposit: shortfall.deposit,
                violation: shortfall.violation,
            });
        }
        if theirs.penalty.violation < self.min_counterparty_violation {
            return Err(TermsRefusal::CounterpartyStake {
                quoted: theirs.penalty.violation,
                minimum: self.min_counterparty_violation,
            });
        }
        if terms.parties.get(other).signer() == party.signer() {
            return Err(TermsRefusal::SameSigner);
        }
        Ok(offsets)
    }

    /// The funding authority this side's owner grants its signer, from these
    /// limits alone: plain when it accepts no collateral, otherwise scoped to
    /// the deposit limit, no own work, forfeits to nobody, and a lock no
    /// longer than the horizon and close window limits allow from `now`.
    /// `None` when a scope is needed and no certified height is known.
    pub fn funding_delegation(
        &self,
        signer: Key,
        now: Option<BlockHeight>,
    ) -> Option<CoinDelegation> {
        if self.max_deposit == 0 {
            return Some(CoinDelegation::Plain(signer));
        }
        Some(CoinDelegation::Scoped(
            signer,
            DepositScope {
                max_deposit: self.max_deposit,
                max_award: self.max_deposit,
                remainder: PayoutDestination::commitment(None),
                max_job_price: 0,
                expiry: BlockHeight::new(
                    now?.get()
                        .saturating_add(self.max_horizon_blocks)
                        .saturating_add(self.max_close_window),
                ),
            },
        ))
    }
}

/// Holds `side` to the deposit scope its owner granted, bound by bound, as
/// [`DepositScope::admits`] does: a lock from `now` that must hold through
/// `until`. No scope admits no deposit.
pub fn check_scope(
    scope: Option<&DepositScope>,
    side: &SideTerms,
    now: BlockHeight,
    until: BlockHeight,
) -> Result<(), TermsRefusal> {
    let Some(scope) = scope else {
        return Err(TermsRefusal::Deposit {
            quoted: side.deposit,
            maximum: 0,
        });
    };
    if side.deposit > scope.max_deposit {
        return Err(TermsRefusal::Deposit {
            quoted: side.deposit,
            maximum: scope.max_deposit,
        });
    }
    if side.route.award > scope.max_award {
        return Err(TermsRefusal::Award {
            quoted: side.route.award,
            maximum: scope.max_award,
        });
    }
    if PayoutDestination::commitment(side.route.remainder) != scope.remainder {
        return Err(TermsRefusal::Remainder);
    }
    if side.job_price_max > scope.max_job_price {
        return Err(TermsRefusal::JobPrice {
            quoted: side.job_price_max,
            maximum: scope.max_job_price,
        });
    }
    if now >= scope.expiry || until > scope.expiry {
        return Err(TermsRefusal::ScopeExpiry {
            expiry: scope.expiry.get(),
            required: until.get().max(now.get().saturating_add(1)),
        });
    }
    Ok(())
}

impl TermsRefused {
    /// One sentence for a reader on side `reader`: the term, the offered
    /// value and the limit, and, when the reader set that limit, the flag
    /// or paid-policy field that sets it.
    pub fn read_by(self, reader: Side) -> impl fmt::Display {
        Reading {
            refused: self,
            reader,
        }
    }
}

struct Reading {
    refused: TermsRefused,
    reader: Side,
}

/// Digits grouped in thousands.
struct Grouped(u64);

impl fmt::Display for Grouped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = self.0.to_string();
        for (index, digit) in digits.chars().enumerate() {
            if index > 0 && (digits.len() - index).is_multiple_of(3) {
                f.write_str(",")?;
            }
            write!(f, "{digit}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Reading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use TermsRefusal::*;
        let TermsRefused { by, refusal } = self.refused;
        let own = self.reader == by;
        let role = |side| match side {
            Side::A => "client",
            Side::B => "provider",
        };
        let judge = format!("{} {}", if own { "this" } else { "the" }, role(by));
        let other = role(by.other());
        let n = Grouped;
        match refusal {
            Horizon { quoted, maximum } => write!(
                f,
                "the offer's horizon is {} blocks away, more than the {} {judge} allows",
                n(quoted),
                n(maximum)
            ),
            JobFit => f.write_str("no job fits before the offer's horizon"),
            PaymentSpan { quoted, maximum } => write!(
                f,
                "the offer's payment deadline is {} blocks after a job's proposal, more than the {} {judge} allows",
                n(quoted),
                n(maximum)
            ),
            CloseWindow { quoted, maximum } => write!(
                f,
                "the offer's close window is {} blocks, more than the {} {judge} allows",
                n(quoted),
                n(maximum)
            ),
            Response { quoted, minimum } => write!(
                f,
                "the offer's response window is {} blocks, fewer than the {} {judge} needs to answer a close",
                n(quoted),
                n(minimum)
            ),
            Filing { quoted, minimum } => write!(
                f,
                "the offer's filing window is {} blocks, fewer than the {} {judge} needs",
                n(quoted),
                n(minimum)
            ),
            Funding { quoted, maximum } => write!(
                f,
                "the offer asks {judge} to fund {}, more than the {} it allows",
                n(quoted),
                n(maximum)
            ),
            Deposit { quoted, maximum } => write!(
                f,
                "the offer asks {judge} for a {} deposit, more than the {} it allows",
                n(quoted),
                n(maximum)
            ),
            Award { quoted, maximum } => write!(
                f,
                "the offer awards the {other} up to {} of {judge}'s deposit, more than the {} it allows",
                n(quoted),
                n(maximum)
            ),
            Miss { quoted, maximum } => write!(
                f,
                "the offer asks {judge} for a {} missed-turn penalty, more than the {} it allows",
                n(quoted),
                n(maximum)
            ),
            JobPrice { quoted, maximum } => write!(
                f,
                "the offer sets {judge}'s job price ceiling to {}, more than the {} it allows",
                n(quoted),
                n(maximum)
            ),
            Remainder => match by {
                Side::A => write!(
                    f,
                    "the offer pays {judge}'s forfeits to someone other than its owner"
                ),
                Side::B => write!(
                    f,
                    "the offer pays {judge}'s forfeits somewhere its paid policy does not name"
                ),
            },
            Uncovered { deposit, violation } => write!(
                f,
                "the {other}'s deposit is {} short and its violation penalty {} short of deterring every simultaneous fault, as {judge} requires",
                n(deposit),
                n(violation)
            ),
            CounterpartyStake { quoted, minimum } => write!(
                f,
                "the {other}'s violation penalty is {}, less than the {} {judge} requires",
                n(quoted),
                n(minimum)
            ),
            SameSigner => f.write_str("the client and the provider sign with the same key"),
            ScopeExpiry { expiry, required } => write!(
                f,
                "the offer locks {judge}'s funding until height {}, past the height {} at which its deposit scope expires",
                n(required),
                n(expiry)
            ),
        }?;
        if let (true, Some(knob)) = (own, knob(by, refusal)) {
            write!(f, " ({knob})")?;
        }
        Ok(())
    }
}

/// Where a side's owner sets the limit a refusal names: a payer's flag or a
/// provider's paid-policy field.
fn knob(by: Side, refusal: TermsRefusal) -> Option<&'static str> {
    use TermsRefusal::*;
    Some(match (by, refusal) {
        (Side::A, Horizon { .. }) => "--max-horizon-blocks",
        (Side::A, PaymentSpan { .. }) => "--max-payment-blocks",
        (Side::A, CloseWindow { .. }) => "--max-close-window",
        (Side::A, Response { .. }) => "--min-response-wait",
        (Side::A, Filing { .. }) => "--min-filing-blocks",
        (Side::A, Funding { .. }) => "--max-funding",
        (Side::A, Deposit { .. } | Award { .. }) => "--max-deposit",
        (Side::A, Miss { .. }) => "--max-miss-penalty",
        (Side::A, Uncovered { .. }) => "--allow-uncovered-deposit",
        (Side::A, CounterpartyStake { .. }) => "--min-provider-violation-penalty",
        (Side::A, ScopeExpiry { .. }) => "--max-horizon-blocks and --max-close-window",
        (Side::B, Horizon { .. }) => "paid policy offers.channel_lifetime_blocks",
        (Side::B, PaymentSpan { .. }) => "paid policy timing",
        (Side::B, CloseWindow { .. }) => "paid policy timing.response and timing.evidence",
        (Side::B, Response { .. }) => "paid policy offers.min_response_wait_ms",
        (Side::B, Filing { .. }) => "paid policy timing.filing",
        (Side::B, Deposit { .. }) => "paid policy offers.b.deposit",
        (Side::B, Miss { .. }) => "paid policy offers.b.penalty.miss",
        (Side::B, Remainder) => "paid policy offers.b.route.remainder",
        (Side::B, CounterpartyStake { .. }) => "paid policy offers.a.penalty.violation",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_kernel::{ChannelTiming, Parties, PartyKeys, PenaltyRoute};

    const NOW: u64 = 1_000;
    const PRICE: u64 = 10;

    /// One side's view of terms that sit exactly at its limits.
    struct Case {
        terms: ChannelTerms,
        limits: TermsAcceptance,
        own: Side,
        block_ms: Result<u64, ChainNotReady>,
        own_funding: u64,
    }

    impl Case {
        /// The counterparty is staked and covered; this side has no
        /// collateral and does no work.
        fn at_bounds(own: Side) -> Self {
            let mut terms = crate::test_support::channel::payment_terms();
            terms.horizon = BlockHeight::new(NOW + 500);
            terms.timing = ChannelTiming {
                admission: 10,
                dispatch: 10,
                delivery: 10,
                grace: 10,
                // A 7.5 s poll spans 8 one-second blocks, then inclusion after the block seen.
                response: 10,
                filing: 4,
                evidence: 10,
            };
            *own.get_mut(&mut terms.side) = hellas_kernel::SideTerms {
                cap: 100,
                route: PenaltyRoute::default(),
                ..Default::default()
            };
            let theirs = own.other().get_mut(&mut terms.side);
            theirs.deposit = 10;
            theirs.penalty = hellas_kernel::Penalty {
                understate: 5,
                violation: 5,
                miss: 0,
            };
            theirs.route.award = 10;
            theirs.job_price_max = PRICE;
            Self {
                terms,
                limits: TermsAcceptance {
                    max_payment_blocks: 40,
                    max_close_window: 10,
                    min_filing_blocks: 4,
                    max_horizon_blocks: 500,
                    min_counterparty_violation: 5,
                    ..Default::default()
                },
                own,
                block_ms: Ok(1_000),
                own_funding: DEFAULT_FUNDED_JOBS * PRICE,
            }
        }

        fn check(&self) -> Result<WorkJobDeadlines, AcceptanceError> {
            self.limits.check(Offered {
                terms: &self.terms,
                own: self.own,
                now: BlockHeight::new(NOW),
                block_ms: self.block_ms,
                own_funding: self.own_funding,
                price: PRICE,
            })
        }

        fn mine(&mut self) -> &mut hellas_kernel::SideTerms {
            self.own.get_mut(&mut self.terms.side)
        }
    }

    #[test]
    fn each_offered_term_is_held_to_its_own_limit_from_either_side() {
        use TermsRefusal::*;
        type Row = (fn(&mut Case), TermsRefusal);
        let rows: &[Row] = &[
            (
                |c| c.terms.horizon = BlockHeight::new(NOW + 501),
                Horizon {
                    quoted: 501,
                    maximum: 500,
                },
            ),
            (|c| c.terms.horizon = BlockHeight::new(NOW + 40), JobFit),
            (
                |c| c.limits.max_payment_blocks = 39,
                PaymentSpan {
                    quoted: 40,
                    maximum: 39,
                },
            ),
            (
                |c| c.terms.timing.evidence = 11,
                CloseWindow {
                    quoted: 11,
                    maximum: 10,
                },
            ),
            (
                |c| c.terms.timing.response = 9,
                Response {
                    quoted: 9,
                    minimum: 10,
                },
            ),
            (
                |c| c.terms.timing.filing = 3,
                Filing {
                    quoted: 3,
                    minimum: 4,
                },
            ),
            (
                |c| c.own_funding += 1,
                Funding {
                    quoted: 1_001,
                    maximum: 1_000,
                },
            ),
            (
                |c| c.mine().deposit = 1,
                Deposit {
                    quoted: 1,
                    maximum: 0,
                },
            ),
            (
                |c| {
                    c.limits.max_deposit = 1;
                    c.own_funding = 1;
                    c.mine().deposit = 1;
                    c.mine().penalty.miss = 1;
                },
                Miss {
                    quoted: 1,
                    maximum: 0,
                },
            ),
            (
                |c| c.mine().job_price_max = 1,
                JobPrice {
                    quoted: 1,
                    maximum: 0,
                },
            ),
            (
                |c| {
                    let owner = c.terms.parties.get(c.own.other()).owner();
                    c.mine().route.remainder = Some(PayoutDestination {
                        owner,
                        delegation: CoinDelegation::None,
                    });
                },
                Remainder,
            ),
            (
                |c| c.own.other().get_mut(&mut c.terms.side).deposit = 9,
                Uncovered {
                    deposit: 1,
                    violation: 0,
                },
            ),
            (
                |c| c.limits.min_counterparty_violation = 6,
                CounterpartyStake {
                    quoted: 5,
                    minimum: 6,
                },
            ),
            (
                |c| {
                    let [a, b] = [Side::A, Side::B].map(|side| c.terms.parties.get(side));
                    let alias = |owner: &PartyKeys, signer: &PartyKeys| {
                        PartyKeys::new(owner.owner(), signer.signer(), owner.payout_delegation())
                    };
                    c.terms.parties = Parties::new(alias(&a, &b), b);
                },
                SameSigner,
            ),
        ];
        for own in Side::ALL {
            Case::at_bounds(own)
                .check()
                .unwrap_or_else(|refusal| panic!("{own:?} at every bound: {refusal:?}"));
            let mut young = Case::at_bounds(own);
            let reason = ChainNotReady::TooYoung { height: 2 };
            young.block_ms = Err(reason);
            assert_eq!(young.check(), Err(AcceptanceError::ChainNotReady(reason)));

            // The same owner on both sides is a deliberate self-purchase.
            let mut same_owner = Case::at_bounds(own);
            let owner = same_owner.terms.parties.get(own).owner();
            let other = same_owner.terms.parties.get(own.other());
            let renamed = PartyKeys::new(owner, other.signer(), other.payout_delegation());
            same_owner.terms.parties = match own {
                Side::A => Parties::new(same_owner.terms.parties.get(Side::A), renamed),
                Side::B => Parties::new(renamed, same_owner.terms.parties.get(Side::B)),
            };
            same_owner.check().unwrap();
            // A side that writes its own terms routes its forfeits where its policy says.
            let mut routed = Case::at_bounds(own);
            let elsewhere = Some(PayoutDestination {
                owner: routed.terms.parties.get(own.other()).owner(),
                delegation: CoinDelegation::None,
            });
            routed.mine().route.remainder = elsewhere;
            routed.limits.own_remainder = OwnRemainder::Exactly(elsewhere);
            routed.check().unwrap();
            for (mutate, expected) in rows {
                let mut case = Case::at_bounds(own);
                mutate(&mut case);
                assert_eq!(
                    case.check(),
                    Err(AcceptanceError::Refused(*expected)),
                    "{own:?}"
                );
            }
        }
    }

    #[test]
    fn each_refusal_reads_as_one_sentence_naming_the_term_value_limit_and_knob() {
        use Side::{A, B};
        use TermsRefusal::*;
        // (whose limits, reader, refusal, sentence)
        #[rustfmt::skip]
        let rows: &[(Side, Side, TermsRefusal, &str)] = &[
            (A, A, Horizon { quoted: 100_001, maximum: 100_000 },
                "the offer's horizon is 100,001 blocks away, more than the 100,000 this client allows (--max-horizon-blocks)"),
            (B, B, Horizon { quoted: 501, maximum: 500 },
                "the offer's horizon is 501 blocks away, more than the 500 this provider allows (paid policy offers.channel_lifetime_blocks)"),
            (A, B, JobFit, "no job fits before the offer's horizon"),
            (A, A, PaymentSpan { quoted: 40, maximum: 39 },
                "the offer's payment deadline is 40 blocks after a job's proposal, more than the 39 this client allows (--max-payment-blocks)"),
            (A, A, CloseWindow { quoted: 11, maximum: 10 },
                "the offer's close window is 11 blocks, more than the 10 this client allows (--max-close-window)"),
            (B, A, Response { quoted: 9, minimum: 10 },
                "the offer's response window is 9 blocks, fewer than the 10 the provider needs to answer a close"),
            (B, B, Response { quoted: 9, minimum: 10 },
                "the offer's response window is 9 blocks, fewer than the 10 this provider needs to answer a close (paid policy offers.min_response_wait_ms)"),
            (A, A, Filing { quoted: 3, minimum: 4 },
                "the offer's filing window is 3 blocks, fewer than the 4 this client needs (--min-filing-blocks)"),
            (A, A, Funding { quoted: 1_001, maximum: 1_000 },
                "the offer asks this client to fund 1,001, more than the 1,000 it allows (--max-funding)"),
            (A, A, Deposit { quoted: 5_000, maximum: 0 },
                "the offer asks this client for a 5,000 deposit, more than the 0 it allows (--max-deposit)"),
            (A, B, Deposit { quoted: 5_000, maximum: 0 },
                "the offer asks the client for a 5,000 deposit, more than the 0 it allows"),
            (A, A, Award { quoted: 6, maximum: 5 },
                "the offer awards the provider up to 6 of this client's deposit, more than the 5 it allows (--max-deposit)"),
            (A, A, Miss { quoted: 1, maximum: 0 },
                "the offer asks this client for a 1 missed-turn penalty, more than the 0 it allows (--max-miss-penalty)"),
            (A, A, JobPrice { quoted: 1, maximum: 0 },
                "the offer sets this client's job price ceiling to 1, more than the 0 it allows"),
            (A, A, Remainder, "the offer pays this client's forfeits to someone other than its owner"),
            (B, B, Remainder,
                "the offer pays this provider's forfeits somewhere its paid policy does not name (paid policy offers.b.route.remainder)"),
            (A, A, Uncovered { deposit: 1, violation: 0 },
                "the provider's deposit is 1 short and its violation penalty 0 short of deterring every simultaneous fault, as this client requires (--allow-uncovered-deposit)"),
            (A, A, CounterpartyStake { quoted: 5, minimum: 6 },
                "the provider's violation penalty is 5, less than the 6 this client requires (--min-provider-violation-penalty)"),
            (B, A, SameSigner, "the client and the provider sign with the same key"),
            (A, A, ScopeExpiry { expiry: 1_500, required: 1_600 },
                "the offer locks this client's funding until height 1,600, past the height 1,500 at which its deposit scope expires (--max-horizon-blocks and --max-close-window)"),
        ];
        for &(by, reader, refusal, text) in rows {
            let refused = TermsRefused { by, refusal };
            assert_eq!(refused.read_by(reader).to_string(), text);
            let wire = crate::model::offer::OfferRefusal::Terms(refused)
                .to_wire()
                .unwrap();
            assert_eq!(
                crate::model::offer::OfferRefusal::from_wire(&wire),
                Some(crate::model::offer::OfferRefusal::Terms(refused))
            );
        }
    }
}
