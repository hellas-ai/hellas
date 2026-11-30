//! Cooperative settlement. Each participant freezes its own journal before signing.
use super::*;
use crate::model::work::encode_kernel;
use hellas_kernel::{Cursor, PayloadHash, agreed_digest, consent_digest, verify_party};

/// One side's consent to the canonical final lane amounts and contest facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgreedConsent {
    pub contest: PayloadHash,
    pub lanes: [u64; 2],
    pub validity: Validity,
    pub side: Side,
    pub auth: PartyAuth,
}

impl AgreedConsent {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_kernel(&self.contest);
        out.extend(encode_kernel(&self.lanes));
        out.extend(encode_kernel(&self.validity));
        out.extend(encode_kernel(&self.side));
        out.extend(encode_kernel(&self.auth));
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut cur = Cursor::new(bytes);
        let value = Self {
            contest: cur.field()?,
            lanes: cur.field()?,
            validity: cur.field()?,
            side: cur.field()?,
            auth: cur.field()?,
        };
        cur.is_empty().then_some(value)
    }

    pub(crate) fn check<V: SigVerifier>(&self, channel: &PaidChannel, v: &V) -> bool {
        let body = agreed_digest(
            channel.network(),
            channel.payment_edge(),
            channel.payment_terms_hash(),
            self.contest,
            self.lanes,
            self.validity,
        );
        verify_party(
            v,
            &self.auth,
            channel.payment_terms().parties.get(self.side),
            consent_digest(channel.network(), body, self.side, self.auth.authority()),
        )
    }
}

pub(crate) fn facts(state: &Channel) -> PayloadHash {
    let channel = state.channel();
    contest_digest(
        channel.network(),
        channel.payment_edge(),
        channel.payment_terms_hash(),
        state.pending().as_ref(),
        BlockHeight::new(state.cursor().0),
        channel.payment_terms().timing.response,
    )
}

/// Prepare a new offer, or cosign the peer's offer after checking its signature.
pub async fn prepare_agreed(
    store: &mut ChannelStore,
    signer: &Secp256k1Signer,
    peer: Option<&AgreedConsent>,
) -> Result<AgreedConsent, CloseError> {
    let state = store.state();
    let side = state.side();
    let authority = state
        .channel()
        .payment_terms()
        .parties
        .get(side)
        .authority_of(signer.party_key())
        .ok_or(CloseError::UnauthorizedSigner)?;
    let height = state.cursor().0;
    let contest = facts(state);
    let verifier = hellas_kernel::Secp256k1Verifier::new();
    let validity = if let Some(other) = peer {
        if other.side != side.other()
            || !other.check(state.channel(), &verifier)
            || contest != other.contest
            || !other.validity.contains(BlockHeight::new(height))
        {
            return Err(CloseError::Unpayable);
        }
        other.validity
    } else if let Some(held) = state.close_intent() {
        held
    } else {
        Validity {
            from: height,
            through: height
                .checked_add(hellas_kernel::MAX_START_VALIDITY_BLOCKS)
                .ok_or(CloseError::WindowOverflow { height })?,
        }
    };
    let lanes = peer.map_or_else(
        || {
            Side::ALL.map(|payer| {
                state
                    .max_executable_certificate(payer)
                    .max(state.pending().map_or(0, |r| r.lanes[payer.index()]))
            })
        },
        |p| p.lanes,
    );
    if let Some(held) = state
        .agreed_consent()
        .filter(|s| s.validity.contains(BlockHeight::new(height)))
    {
        return if held.lanes == lanes && held.contest == contest && held.validity == validity {
            Ok(held.clone())
        } else {
            Err(CloseError::Unpayable)
        };
    }
    state
        .check_agreed_lanes(lanes)
        .map_err(WorkStoreError::from)?;
    if state.close_intent() != Some(validity) {
        store
            .commit(ChannelRecord::CloseIntent { validity }, &verifier)
            .await?;
    }
    let state = store.state();
    state.check_drained().map_err(|_| CloseError::Draining)?;
    let channel = state.channel();
    let body = agreed_digest(
        channel.network(),
        channel.payment_edge(),
        channel.payment_terms_hash(),
        contest,
        lanes,
        validity,
    );
    let sig = signer.sign(consent_digest(channel.network(), body, side, authority));
    let consent = AgreedConsent {
        contest,
        lanes,
        validity,
        side,
        auth: PartyAuth::new(authority, sig.into()),
    };
    store
        .commit(
            ChannelRecord::AgreedConsent {
                consent: Box::new(consent.clone()),
            },
            &verifier,
        )
        .await?;
    Ok(consent)
}

/// Combine independently checked consents at the certified state used to price settlement.
pub fn agreed_close(
    channel: &PaidChannel,
    observed: &ObservedChannel<'_>,
    [a, b]: [AgreedConsent; 2],
) -> Result<Tx, CloseError> {
    let edge = observed
        .payment
        .filter(|e| e.terms() == channel.payment_terms_hash())
        .ok_or(CloseError::Unpayable)?;
    let now = BlockHeight::new(observed.height);
    let verifier = hellas_kernel::Secp256k1Verifier::new();
    if a.side != Side::A
        || b.side != Side::B
        || a.contest != b.contest
        || a.lanes != b.lanes
        || a.validity != b.validity
        || !a.validity.contains(now)
        || !a.check(channel, &verifier)
        || !b.check(channel, &verifier)
        || a.contest
            != contest_digest(
                channel.network(),
                channel.payment_edge(),
                edge.terms(),
                observed.record,
                now,
                channel.payment_terms().timing.response,
            )
    {
        return Err(CloseError::Unpayable);
    }
    let outputs = settle(
        channel.payment_terms(),
        edge.values(),
        observed.record,
        now,
        a.lanes,
        Some([a.auth.authority(), b.auth.authority()]),
    )
    .map_err(|_| CloseError::Unpayable)?;
    Ok(Tx::close(
        channel.payment_edge(),
        Proof::Agreed {
            terms: Terms::channel(*channel.payment_terms()),
            contest: a.contest,
            lanes: a.lanes,
            validity: a.validity,
            auth: [a.auth, b.auth],
        },
        outputs,
    ))
}
