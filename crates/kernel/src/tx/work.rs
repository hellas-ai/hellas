//! Paid-edge transitions. Registry effects are returned only after every guard succeeds.
use super::{ChannelAction, Move, Payouts, verify_party};
use crate::{
    ApplyError, Batch, BlockHeight, ChannelRecord, ChannelTerms, Context, Edge, EdgeId,
    InvalidMoveReason as M, InvalidProofReason as K, KernelResult, NetworkId, PartyAuth,
    PayloadHash, RecordFault, RegistryDiff, RegistryMutation, Side, SigVerifier, SignedLane,
    StartId, StartKind, TermsHash, TermsProfile, TurnStatus, agreed_digest, channel_record_slot,
    concede_digest, consent_digest, contest_digest, event::Change, exit_digest,
    parse_channel_record, respond_digest, settle, start_digest,
};

struct Contest<'a, V: ?Sized> {
    input: EdgeId,
    th: TermsHash,
    terms: &'a ChannelTerms,
    network: NetworkId,
    now: BlockHeight,
    verifier: &'a V,
}
impl<V: SigVerifier + ?Sized> Contest<'_, V> {
    fn new_record(&self, kind: StartKind, cause: PayloadHash) -> Result<ChannelRecord, M> {
        let t = self.terms.timing;
        self.now
            .get()
            .checked_add(t.response.max(t.evidence))
            .ok_or(M::DeadlineOverflow)?;
        Ok(ChannelRecord::new(
            self.network,
            self.input,
            self.th,
            kind,
            cause,
            self.now,
        ))
    }
    fn certificate(&self, signed: &SignedLane, payer: Side) -> Result<u64, M> {
        let cert = &signed.cert;
        if cert.edge != self.input || cert.terms_hash != self.th || cert.payer != payer {
            return Err(M::CertificateNotBound);
        }
        if cert.cumulative > payer.get(&self.terms.side).cap {
            return Err(M::CertificateOverCapacity);
        }
        if !verify_party(
            self.verifier,
            &signed.auth,
            self.terms.parties.get(payer),
            cert.digest(self.network),
        ) {
            return Err(M::BadCertificateSignature);
        }
        Ok(cert.cumulative)
    }
    fn statement(&self, side: Side, auth: &PartyAuth, body: PayloadHash) -> Result<(), M> {
        let party = self.terms.parties.get(side);
        // With identical keys only Owner is canonical on an exit-bearing statement.
        // Relabelling its witness can never preserve signature validity and change exit.
        if (party.owner() == party.signer() && !auth.is_owner())
            || !verify_party(self.verifier, auth, party, body)
        {
            return Err(M::BadSignature);
        }
        Ok(())
    }
    fn advance(
        &self,
        current: Option<ChannelRecord>,
        action: &ChannelAction,
    ) -> Result<ChannelRecord, M> {
        let net = self.network;
        let edge = self.input;
        let th = self.th;
        match action {
            ChannelAction::Start {
                opener,
                own,
                owed,
                validity,
                auth,
            } => self.start(current, *opener, *own, owed.as_ref(), *validity, auth),
            ChannelAction::Expire => {
                if current.is_some() {
                    return Err(M::RecordExists);
                }
                if self.now < self.terms.horizon {
                    return Err(M::HorizonNotReached);
                }
                self.new_record(StartKind::Expiry, PayloadHash::default())
            }
            ChannelAction::Respond {
                start_id,
                side,
                cert,
                auth,
            } => {
                let mut r = self.open_turn(current, *start_id, *side)?;
                let payer = side.other();
                let value = self.certificate(cert, payer)?;
                if value <= *payer.get(&r.lanes) {
                    return Err(M::CertificateNotIncreasing);
                }
                self.statement(
                    *side,
                    auth,
                    respond_digest(net, edge, th, *start_id, *side, &cert.cert),
                )?;
                *payer.get_mut(&mut r.lanes) = value;
                *side.get_mut(&mut r.spoke) = true;
                *side.get_mut(&mut r.exit) |= auth.is_owner();
                Ok(r)
            }
            ChannelAction::Concede {
                start_id,
                side,
                auth,
            } => {
                let mut r = self.open_turn(current, *start_id, *side)?;
                self.statement(*side, auth, concede_digest(net, edge, th, *start_id, *side))?;
                *side.get_mut(&mut r.spoke) = true;
                *side.get_mut(&mut r.exit) |= auth.is_owner();
                Ok(r)
            }
            ChannelAction::Exit {
                start_id,
                side,
                auth,
            } => {
                let mut r = matching(current, *start_id)?;
                if *side.get(&r.exit) {
                    return Err(M::AlreadyExited);
                }
                if !auth.is_owner() {
                    return Err(M::BadSignature);
                }
                self.statement(*side, auth, exit_digest(net, edge, th, *start_id, *side))?;
                *side.get_mut(&mut r.exit) = true;
                Ok(r)
            }
            ChannelAction::Violate { against, evidence } => {
                self.violate(current, *against, evidence)
            }
        }
    }
    fn start(
        &self,
        current: Option<ChannelRecord>,
        opener: Side,
        own: u64,
        owed: Option<&SignedLane>,
        validity: crate::Validity,
        auth: &PartyAuth,
    ) -> Result<ChannelRecord, M> {
        let net = self.network;
        let edge = self.input;
        let th = self.th;
        if current.is_some() {
            return Err(M::RecordExists);
        }
        if !validity.contains(self.now) {
            return Err(M::OutsideValidityWindow);
        }
        if own > opener.get(&self.terms.side).cap {
            return Err(M::ClaimOverCap);
        }
        let debt = owed
            .map(|c| self.certificate(c, opener.other()))
            .transpose()?
            .unwrap_or(0);
        let cause = start_digest(net, edge, th, opener, own, owed.map(|s| &s.cert), validity);
        self.statement(opener, auth, cause)?;
        let mut r = self.new_record(StartKind::By(opener), cause)?;
        r.claim = own;
        *opener.get_mut(&mut r.lanes) = own;
        *opener.other().get_mut(&mut r.lanes) = debt;
        *opener.get_mut(&mut r.spoke) = true;
        *opener.get_mut(&mut r.exit) = auth.is_owner();
        Ok(r)
    }
    fn violate(
        &self,
        current: Option<ChannelRecord>,
        against: Side,
        evidence: &crate::WorkViolation,
    ) -> Result<ChannelRecord, M> {
        let net = self.network;
        let edge = self.input;
        let th = self.th;
        let t = *against.get(&self.terms.side);
        if current.is_some_and(|r| *against.get(&r.slashed)) {
            return Err(M::AlreadySlashed);
        }
        let job = &evidence.authorization;
        let anchor = job.anchor.height;
        let start = current.map_or_else(|| self.now.get(), |r| r.start_height);
        if t.penalty.violation == 0
            || job.worker != against
            || job.price == 0
            || job.price > t.job_price_max
            || anchor > self.now
            || anchor.get() >= start
            || self
                .terms
                .timing
                .deadlines(anchor, self.terms.horizon)
                .is_none()
        {
            return Err(M::UncoveredJob);
        }
        evidence
            .verify(
                self.verifier,
                net,
                crate::channel_id(net, edge, self.th),
                self.terms.parties,
            )
            .map_err(|e| {
                if e == K::BadSignature {
                    M::BadSignature
                } else {
                    M::InvalidViolation
                }
            })?;
        let mut r = if let Some(r) = current {
            r
        } else {
            let cause = crate::violation_cause(net, edge, th, against, evidence);
            self.new_record(StartKind::Evidence, cause)?
        };
        *against.get_mut(&mut r.slashed) = true;
        Ok(r)
    }
    fn open_turn(
        &self,
        current: Option<ChannelRecord>,
        id: StartId,
        side: Side,
    ) -> Result<ChannelRecord, M> {
        let r = matching(current, id)?;
        if r.turn(side, self.now, self.terms.timing.response) != TurnStatus::Open {
            return Err(M::TurnClosed);
        }
        Ok(r)
    }
}
fn matching(current: Option<ChannelRecord>, id: StartId) -> Result<ChannelRecord, M> {
    let r = current.ok_or(M::NoRecord)?;
    if r.start_id != id {
        return Err(M::StartIdMismatch);
    }
    Ok(r)
}

pub(super) fn apply_move<B: Batch, V: SigVerifier + ?Sized>(
    movement: &Move,
    context: Context,
    verifier: &V,
    batch: &B,
) -> KernelResult<Change> {
    let input = movement.edge;
    let edge = batch
        .edge(input)
        .ok_or(ApplyError::MissingEdge { id: input })?;
    let reject = |reason| ApplyError::InvalidMove { input, reason };
    if movement.terms.hash() != edge.terms() {
        return Err(reject(M::TermsMismatch));
    }
    let TermsProfile::Channel(terms) = movement.terms.profile() else {
        return Err(reject(M::NotAChannel));
    };
    let slot = channel_record_slot(context.network(), input);
    let current = parse_channel_record(batch.registry_chunk(slot), input)
        .map_err(|fault| reject(M::InvalidRecord { fault }))?;
    let transition = Contest {
        input,
        th: edge.terms(),
        terms,
        network: context.network(),
        now: context.block_height(),
        verifier,
    };
    let next = transition
        .advance(current, &movement.action)
        .map_err(reject)?;
    let chunk = next.to_chunk().ok_or_else(|| {
        reject(M::InvalidRecord {
            fault: RecordFault::Body,
        })
    })?;
    Ok(Change::private(&RegistryDiff::from(Some(
        RegistryMutation::write(slot, chunk),
    ))))
}

pub(super) enum Resolution<'a> {
    Agreed {
        validity: crate::Validity,
        lanes: [u64; 2],
        auth: &'a [PartyAuth; 2],
    },
    Contested,
}

pub(super) struct ChannelClose<'a> {
    pub terms: &'a crate::Terms,
    pub commitment: PayloadHash,
    pub resolution: Resolution<'a>,
}

pub(super) fn check_close<B: Batch, V: SigVerifier + ?Sized>(
    input: EdgeId,
    edge: &Edge,
    outputs: &Payouts,
    close: ChannelClose<'_>,
    context: Context,
    verifier: &V,
    batch: &B,
) -> Result<Option<RegistryMutation>, K> {
    let ChannelClose {
        terms,
        commitment,
        resolution,
    } = close;
    if terms.hash() != edge.terms() {
        return Err(K::TermsMismatch);
    }
    let TermsProfile::Channel(channel) = terms.profile() else {
        return Err(K::TermsMismatch);
    };
    let net = context.network();
    let now = context.block_height();
    let slot = channel_record_slot(net, input);
    let r = parse_channel_record(batch.registry_chunk(slot), input)
        .map_err(|fault| K::InvalidRecord { fault })?;
    if contest_digest(
        net,
        input,
        edge.terms(),
        r.as_ref(),
        now,
        channel.timing.response,
    ) != commitment
    {
        return Err(K::ContestMismatch);
    }
    let (lanes, auth) = match resolution {
        Resolution::Agreed {
            validity,
            lanes,
            auth,
        } => {
            if !validity.contains(now) {
                return Err(K::OutsideValidityWindow);
            }
            let body = agreed_digest(net, input, edge.terms(), commitment, lanes, validity);
            for side in Side::ALL {
                let witness = side.get(auth);
                if !verify_party(
                    verifier,
                    witness,
                    channel.parties.get(side),
                    consent_digest(net, body, side, witness.authority()),
                ) {
                    return Err(K::BadSignature);
                }
            }
            (lanes, Some([auth[0].authority(), auth[1].authority()]))
        }
        Resolution::Contested => {
            let record = r.ok_or(K::NoRecord)?;
            if now.get().saturating_sub(record.start_height) < channel.timing.evidence
                || Side::ALL.iter().any(|side| {
                    record.turn(*side, now, channel.timing.response) == TurnStatus::Open
                })
            {
                return Err(K::ContestImmature);
            }
            (record.lanes, None)
        }
    };
    if &settle(channel, edge.values(), r.as_ref(), now, lanes, auth)? != outputs {
        return Err(K::PayoutMismatch);
    }
    Ok(r.map(|_| RegistryMutation::delete(slot)))
}

#[cfg(all(test, feature = "secp256k1"))]
mod tests {
    use super::*;
    use crate::{
        Authority, ChannelTiming, Parties, PartyKeys, Secp256k1Signer, Secp256k1Verifier, SideTerms,
    };

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "fixtures must construct valid keys and admit the canonical proof"
    )]
    fn aliased_key_concede_requires_owner_and_sets_exit() {
        let signer = Secp256k1Signer::from_secret_scalar([1; 32]).expect("valid scalar");
        let sole = PartyKeys::sole(signer.party_key());
        let channel = ChannelTerms {
            parties: Parties::new(
                sole,
                PartyKeys::sole(crate::Key::from_bytes([2; crate::Key::LENGTH])),
            ),
            horizon: BlockHeight::new(10),
            timing: ChannelTiming {
                admission: 1,
                dispatch: 1,
                delivery: 1,
                grace: 1,
                response: 3,
                evidence: 0,
                filing: 0,
            },
            side: [SideTerms::default(); 2],
            fee_payer: Side::A,
            private_policy_commitment: [0; 32],
        };
        let network = NetworkId::new("aliased-key-test").expect("valid network");
        let input = EdgeId::from_bytes([3; 32]);
        let th = crate::Terms::channel(channel).hash();
        let now = BlockHeight::new(2);
        let verifier = Secp256k1Verifier::new();
        let contest = Contest {
            input,
            th,
            terms: &channel,
            network,
            now,
            verifier: &verifier,
        };
        let record = ChannelRecord::new(
            network,
            input,
            th,
            StartKind::Expiry,
            PayloadHash::default(),
            BlockHeight::new(1),
        );
        let start_id = record.start_id;
        let signature = signer.sign(concede_digest(network, input, th, start_id, Side::A));
        let concede = |authority| {
            contest.advance(
                Some(record),
                &ChannelAction::Concede {
                    start_id,
                    side: Side::A,
                    auth: PartyAuth::new(authority, crate::Auth::native(signature)),
                },
            )
        };
        assert_eq!(concede(Authority::Signer), Err(M::BadSignature));
        let after = concede(Authority::Owner).expect("canonical owner consent");
        assert_eq!(after.exit, [true, false]);
        assert_eq!(after.spoke, [true, false]);
    }
}
