//! Bilateral paid-channel terms and consensus encodings.

use crate::{
    Authority, BlockHeight, CoinDelegation, Decode, DecodeError, EdgeId, Encode, Key, NetworkId,
    Parties, PayloadHash, Payout, Writer,
    canonical::{channel_digest as digest, decode_field},
};

/// Stable position in a channel. A side may pay and work simultaneously.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq, Ord, PartialOrd)]
pub enum Side {
    /// First funding and signature slot.
    A,
    /// Second funding and signature slot.
    B,
}

impl Side {
    /// Both slots in canonical order.
    pub const ALL: [Self; 2] = [Self::A, Self::B];
    /// Index into per-side state.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
    /// Counterparty of this side.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// Reads this side's slot from an ordered pair.
    #[must_use]
    pub const fn get<T>(self, pair: &[T; 2]) -> &T {
        let [a, b] = pair;
        match self {
            Self::A => a,
            Self::B => b,
        }
    }
    /// Mutably borrows this side's slot in an ordered pair.
    pub const fn get_mut<T>(self, pair: &mut [T; 2]) -> &mut T {
        let [a, b] = pair;
        match self {
            Self::A => a,
            Self::B => b,
        }
    }
}
impl Encode for Side {
    const MAX_ENCODED_SIZE: usize = 1;
    fn encoded_size(&self) -> usize {
        1
    }
    fn encode_to<W: Writer + ?Sized>(&self, w: &mut W) {
        (*self as u8).encode_to(w);
    }
}
impl Decode for Side {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        match u8::decode(buf)? {
            (0, n) => Ok((Self::A, n)),
            (1, n) => Ok((Self::B, n)),
            (tag, _) => Err(DecodeError::InvalidTag { tag }),
        }
    }
}

// Only the field order varies between these product types. Encoding and decoding
// share a declaration so a signed field cannot accidentally be omitted from one.
macro_rules! fields {
    ($name:ty { $($field:ident : $ty:ty),+ $(,)? }) => {
        impl crate::Encode for $name {
            const MAX_ENCODED_SIZE: usize = 0 $(+ <$ty as crate::Encode>::MAX_ENCODED_SIZE)+;

            fn encoded_size(&self) -> usize {
                0 $(+ self.$field.encoded_size())+
            }

            fn encode_to<W: crate::Writer + ?Sized>(&self, writer: &mut W) {
                $(self.$field.encode_to(writer);)+
            }
        }

        impl crate::Decode for $name {
            fn decode(bytes: &[u8]) -> Result<(Self, usize), crate::DecodeError> {
                let mut offset = 0;
                let value = Self {
                    $($field: crate::canonical::decode_field(bytes, &mut offset)?),+
                };
                Ok((value, offset))
            }
        }
    }
}
pub(crate) use fields;

macro_rules! pair_codec {
    ($ty:ty) => {
        impl Encode for [$ty; 2] {
            const MAX_ENCODED_SIZE: usize = 2 * <$ty>::MAX_ENCODED_SIZE;
            fn encoded_size(&self) -> usize {
                self[0].encoded_size() + self[1].encoded_size()
            }
            fn encode_to<W: Writer + ?Sized>(&self, w: &mut W) {
                for value in self {
                    value.encode_to(w);
                }
            }
        }
        impl Decode for [$ty; 2] {
            fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
                let mut n = 0;
                Ok(([decode_field(buf, &mut n)?, decode_field(buf, &mut n)?], n))
            }
        }
    };
}
pair_codec!(u64);
pair_codec!(SideTerms);
pair_codec!(crate::PartyAuth);
pair_codec!(crate::Sig);

/// Value-free payout identity, including its owner's complete delegation.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct PayoutDestination {
    /// Principal that receives the output.
    pub owner: Key,
    /// Authority carried by the new coin.
    pub delegation: CoinDelegation,
}
fields!(PayoutDestination {
    owner: Key,
    delegation: CoinDelegation
});
impl PayoutDestination {
    /// Binds the full optional destination without nesting another scope inside the scope.
    #[must_use]
    pub fn commitment(destination: Option<Self>) -> PayloadHash {
        PayloadHash::from_bytes(
            crate::canonical::hash(b"hellas.channel.remainder.v1", &destination).into_bytes(),
        )
    }
    /// Issues the committed identity for a settlement amount.
    #[must_use]
    pub const fn payout(self, value: u64) -> Payout {
        Payout::with_delegation(self.owner, self.delegation, value)
    }
}

/// Finalized block counts committed by both sides.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct ChannelTiming {
    /// Anchor to acceptance.
    pub admission: u64,
    /// Acceptance to dispatch.
    pub dispatch: u64,
    /// Dispatch to terminal delivery.
    pub delivery: u64,
    /// Terminal delivery to payment.
    pub grace: u64,
    /// Exclusive response window starting at the first contest record.
    pub response: u64,
    /// Minimum promised filing opportunity.
    pub filing: u64,
    /// Earliest evidence maturity from the first record.
    pub evidence: u64,
}
fields!(ChannelTiming {
    admission: u64,
    dispatch: u64,
    delivery: u64,
    grace: u64,
    response: u64,
    filing: u64,
    evidence: u64
});

/// Charges taken from this side's single collateral pot.
#[derive(Debug, Clone, Copy, Default, Eq, Hash, PartialEq)]
pub struct Penalty {
    /// Proven understatement at a signed start.
    pub understate: u64,
    /// Proven violation of an accepted job.
    pub violation: u64,
    /// Failure to answer this side's turn.
    pub miss: u64,
}
fields!(Penalty {
    understate: u64,
    violation: u64,
    miss: u64
});

/// One distribution rule for all proven faults of a side.
#[derive(Debug, Clone, Copy, Default, Eq, Hash, PartialEq)]
pub struct PenaltyRoute {
    /// Maximum forfeiture paid to the counterparty.
    pub award: u64,
    /// Destination of any excess forfeiture.
    pub remainder: Option<PayoutDestination>,
}
fields!(PenaltyRoute {award:u64,remainder:Option<PayoutDestination>});

/// Financial terms for one payer and worker.
#[derive(Debug, Clone, Copy, Default, Eq, Hash, PartialEq)]
pub struct SideTerms {
    /// Maximum cumulative debt this side can sign.
    pub cap: u64,
    /// Collateral from which all proven penalties are paid.
    pub deposit: u64,
    /// Charges for distinct proven faults.
    pub penalty: Penalty,
    /// Maximum price on a job worked by this side.
    pub job_price_max: u64,
    /// Recipients of this side's forfeiture.
    pub route: PenaltyRoute,
}
fields!(SideTerms {
    cap: u64,
    deposit: u64,
    penalty: Penalty,
    job_price_max: u64,
    route: PenaltyRoute
});

/// What a side's terms lack to be [`SideTerms::covered`].
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct Shortfall {
    /// Deposit missing to pay every simultaneously provable fault in full.
    pub deposit: u64,
    /// Violation penalty missing to deter a self-slash below the understatement penalty.
    pub violation: u64,
}

impl SideTerms {
    /// What these terms lack to be covered.
    #[must_use]
    pub fn shortfall(self) -> Shortfall {
        let p = self.penalty;
        Shortfall {
            // Above `u64::MAX` the need exceeds any deposit, so the clamp stays non-zero.
            deposit: u64::try_from(
                (u128::from(p.understate.max(p.miss)) + u128::from(p.violation))
                    .saturating_sub(u128::from(self.deposit)),
            )
            .unwrap_or(u64::MAX),
            violation: if p.violation == 0 {
                0
            } else {
                p.understate.saturating_sub(p.violation)
            },
        }
    }
    /// Whether all simultaneously provable faults retain their full nominal charge.
    #[must_use]
    pub fn covered(self) -> bool {
        self.shortfall() == Shortfall::default()
    }
    /// Funding excluding rent and fees.
    #[must_use]
    pub const fn locked(self) -> Option<u64> {
        self.cap.checked_add(self.deposit)
    }
}

/// One edge carries both directions of debt and collateral.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct ChannelTerms {
    /// Keys and payout delegations in canonical side order.
    pub parties: Parties,
    /// New jobs must finish payment strictly before this height.
    pub horizon: BlockHeight,
    /// Block counts for all jobs and contests.
    pub timing: ChannelTiming,
    /// Independent lane and collateral policies.
    pub side: [SideTerms; 2],
    /// Side that funds and recovers fees.
    pub fee_payer: Side,
    /// Shared off-chain work policy commitment.
    pub private_policy_commitment: [u8; 32],
}
fields!(ChannelTerms {
    parties: Parties,
    horizon: BlockHeight,
    timing: ChannelTiming,
    side: [SideTerms; 2],
    fee_payer: Side,
    private_policy_commitment: [u8; 32]
});

impl ChannelTerms {
    /// Hash of the signed economic and timing terms.
    #[must_use]
    pub fn hash(&self) -> crate::TermsHash {
        crate::TermsHash::from_bytes(
            crate::canonical::hash(crate::consts::CHANNEL_TERMS_DOMAIN, self).into_bytes(),
        )
    }

    /// Last prepaid height.
    #[must_use]
    pub fn rent_until(&self) -> Option<BlockHeight> {
        self.timing.rent_until(self.horizon)
    }
}
impl ChannelTiming {
    /// A party observing a finalized Start at H can first answer at H + 1.
    pub const MIN_RESPONSE_BLOCKS: u64 = 2;

    pub(crate) fn rent_until(&self, horizon: BlockHeight) -> Option<BlockHeight> {
        horizon
            .get()
            .checked_add(self.response.max(self.evidence))
            .map(BlockHeight::new)
    }
}

/// Binds job authorizations and results to the network, edge and committed terms.
#[must_use]
pub fn channel_id(
    network: NetworkId,
    edge: EdgeId,
    terms: crate::TermsHash,
) -> hellas_xet::XetHash {
    hellas_xet::XetHash::from_bytes(
        digest(b"hellas.work.channel.v4", network, edge, terms, |_| {}).to_bytes(),
    )
}

/// Inclusive signed height interval for starts and cooperative closes.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct Validity {
    /// First permitted inclusion height.
    pub from: u64,
    /// Last permitted inclusion height.
    pub through: u64,
}
fields!(Validity {
    from: u64,
    through: u64
});
impl Validity {
    /// True when the interval is short enough and covers the including block.
    #[must_use]
    pub fn contains(self, now: BlockHeight) -> bool {
        self.through
            .checked_sub(self.from)
            .is_some_and(|span| span <= crate::MAX_START_VALIDITY_BLOCKS)
            && (self.from..=self.through).contains(&now.get())
    }
}

/// P7 binds a bilateral signature to its authority and slot, including coincident keys.
#[must_use]
pub fn consent_digest(
    network: NetworkId,
    body: PayloadHash,
    side: Side,
    authority: Authority,
) -> PayloadHash {
    let mut h = hellas_xet::SingleChunkHasher::new();
    h.update(b"hellas.channel.consent.v1");
    network.encode_to(&mut h);
    body.encode_to(&mut h);
    side.encode_to(&mut h);
    authority.encode_to(&mut h);
    PayloadHash::from_bytes(h.finalize().into_bytes())
}
