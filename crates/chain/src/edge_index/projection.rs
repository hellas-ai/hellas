//! Canonical kernel-to-public projections; no persistence or state lookup occurs here.
use super::types::*;
use hellas_kernel::{self as kernel, Decode, Encode, TermsProfile};

pub(super) fn encode_kernel<E: Encode>(value: &E) -> Vec<u8> {
    let mut bytes = vec![0; value.encoded_size()];
    let written = value.write_to(&mut bytes);
    bytes.truncate(written);
    bytes
}

/// Verify each evidence block once and retain its decoded transactions for the
/// projection checks. Discovery and current objects remain indexer-reported.
pub fn verify_metadata(
    metadata: &EdgeIndexMetadata,
    verifier: &crate::proof_verify::ProofVerifier,
    trust: &hellas_genesis::TrustDocument,
) -> Result<Vec<crate::proof_verify::VerifiedBlock>, ProjectionError> {
    metadata
        .validate()
        .map_err(|e| ProjectionError::Malformed(e.into()))?;
    if metadata.genesis_sha256 != trust.genesis_sha256
        || metadata.network_id != trust.network_id
        || metadata.trust_sha256 != verifier.trust_sha256()
    {
        return Err(ProjectionError::Binding);
    }
    let snapshot = required(&metadata.snapshot)?;
    std::iter::once(required(&snapshot.block_proof)?)
        .chain(&metadata.evidence)
        .map(|proof| {
            verifier
                .verify(
                    proof.clone(),
                    crate::proof_verify::ProofQuery::Block(crate::FinalizedBlockQuery::Payload(
                        digest(&proof.payload)?,
                    )),
                )
                .map_err(|e| ProjectionError::Malformed(e.to_string()))
        })
        .collect()
}
fn required<T>(value: &Option<T>) -> Result<&T, ProjectionError> {
    value.as_ref().ok_or(ProjectionError::Binding)
}
fn check_ref(
    reference: &TransactionRef,
    metadata: &EdgeIndexMetadata,
) -> Result<(), ProjectionError> {
    validate_id(&reference.payload).map_err(|e| ProjectionError::Malformed(e.into()))?;
    validate_id(&reference.transaction_digest).map_err(|e| ProjectionError::Malformed(e.into()))?;
    if reference.height > required(&metadata.snapshot)?.height {
        return Err(ProjectionError::Binding);
    }
    Ok(())
}
fn check_summary(
    summary: &EdgeSummary,
    metadata: &EdgeIndexMetadata,
) -> Result<(), ProjectionError> {
    for id in [&summary.edge_id, &summary.terms_hash].into_iter() {
        validate_id(id).map_err(|e| ProjectionError::Malformed(e.into()))?;
    }
    let opened = required(&summary.opened)?;
    if summary.side_a.len() != kernel::Key::LENGTH
        || summary.side_b.len() != kernel::Key::LENGTH
        || !matches!(summary.kind.as_str(), "basic" | "channel")
        || !matches!(
            (summary.lifecycle.as_str(), &summary.closed),
            ("open", None) | ("closed", Some(_))
        )
    {
        return Err(ProjectionError::Binding);
    }
    check_ref(opened, metadata)?;
    if let Some(closed) = &summary.closed {
        check_ref(closed, metadata)?;
        if (closed.height, closed.transaction_index) <= (opened.height, opened.transaction_index) {
            return Err(ProjectionError::Binding);
        }
    }
    Ok(())
}
pub fn check_list(response: &ListEdgesResponse) -> Result<(), ProjectionError> {
    let metadata = required(&response.envelope)?;
    let data = required(&response.data)?;
    if data.items.len() > 64 || !data.items.windows(2).all(|v| v[0].edge_id < v[1].edge_id) {
        return Err(ProjectionError::Binding);
    }
    for summary in &data.items {
        check_summary(summary, metadata)?;
    }
    Ok(())
}
/// Checks reported event bytes and ordering; linked evidence must be fetched separately
/// before calling any individual event consensus-included.
pub fn check_events(
    response: &ListEdgeEventsResponse,
    expected_edge_id: &str,
) -> Result<(), ProjectionError> {
    use commonware_codec::{DecodeExt as _, Encode as _};
    let metadata = required(&response.envelope)?;
    let snapshot = required(&metadata.snapshot)?;
    let data = required(&response.data)?;
    validate_id(expected_edge_id).map_err(|e| ProjectionError::Malformed(e.into()))?;
    if data.items.len() > 64 {
        return Err(ProjectionError::Binding);
    }
    let mut previous = None;
    for event in &data.items {
        let transaction = required(&event.transaction)?;
        check_ref(transaction, metadata)?;
        let position = (transaction.height, transaction.transaction_index);
        if previous.is_some_and(|p| p >= position) {
            return Err(ProjectionError::Binding);
        }
        previous = Some(position);
        if transaction.height > snapshot.height {
            return Err(ProjectionError::Binding);
        }
        validate_id(&transaction.payload).map_err(|e| ProjectionError::Malformed(e.into()))?;
        let tx = crate::domain::Transaction::decode(commonware_codec::Copying(
            event.canonical_transaction.as_slice(),
        ))
        .map_err(|e| ProjectionError::Malformed(e.to_string()))?;
        if tx.encode().as_ref() != event.canonical_transaction
            || crate::proof_verify::transaction_digest(&tx)
                != digest(&transaction.transaction_digest)?
        {
            return Err(ProjectionError::Binding);
        }
        let (id, kind) = match tx {
            crate::domain::Transaction::Kernel(kernel::Tx::Open { funding, terms, .. }) => {
                (kernel::Tx::edge_id_of(&funding, &terms), "open")
            }
            crate::domain::Transaction::Kernel(kernel::Tx::Close { input, .. }) => (input, "close"),
            crate::domain::Transaction::Kernel(kernel::Tx::Move { action }) => {
                (action.edge, "move")
            }
            _ => return Err(ProjectionError::Binding),
        };
        if hex::encode(id.as_bytes()) != expected_edge_id || event.kind != kind {
            return Err(ProjectionError::Binding);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn payment_terms() -> kernel::Terms {
        kernel::Terms::channel(kernel::ChannelTerms {
            parties: kernel::Parties::new(
                kernel::PartyKeys::sole(kernel::Key::from_bytes([2; kernel::Key::LENGTH])),
                kernel::PartyKeys::sole(kernel::Key::from_bytes([1; kernel::Key::LENGTH])),
            ),
            horizon: kernel::BlockHeight::new(100),
            timing: kernel::ChannelTiming {
                admission: 1,
                dispatch: 1,
                delivery: 1,
                grace: 1,
                response: 4,
                evidence: 0,
                filing: 0,
            },
            side: [
                kernel::SideTerms {
                    cap: 4,
                    ..Default::default()
                },
                kernel::SideTerms::default(),
            ],
            fee_payer: kernel::Side::A,
            private_policy_commitment: [4; 32],
        })
    }
    #[test]
    fn channel_projection_preserves_the_slots_and_admission_boundary() {
        let terms = payment_terms();
        let Some(TermsKind::Channel(c)) = public_terms(&terms).unwrap().terms else {
            panic!("channel terms");
        };
        assert_eq!(c.horizon, 100);
        assert_eq!(c.response, 4);
        assert_eq!(c.a.unwrap().cap, 4);
        assert_eq!(c.b.unwrap().cap, 0);
        assert_eq!(admission_at(99, &terms, false, false), "before_horizon");
        assert_eq!(admission_at(100, &terms, false, false), "ended");
        assert_eq!(admission_at(99, &terms, true, false), "contested");
        assert_eq!(admission_at(99, &terms, false, true), "closed");
    }
    #[test]
    fn basic_protocol_is_decoded_without_reclassifying_unsupported_terms() {
        let terms = kernel::Terms::basic(
            kernel::ProtocolCode::new(7),
            kernel::Parties::new(
                kernel::PartyKeys::sole(kernel::Key::from_bytes([1; kernel::Key::LENGTH])),
                kernel::PartyKeys::sole(kernel::Key::from_bytes([2; kernel::Key::LENGTH])),
            ),
            kernel::BlockHeight::new(8),
            kernel::List::take([kernel::Payout::default(); kernel::MAX_EDGE_OUTPUTS], 0),
        );
        let public = public_terms(&terms).unwrap();
        assert!(matches!(
            public.terms,
            Some(TermsKind::Basic(BasicTerms { protocol: 7, .. }))
        ));
        let mut bytes = encode_kernel(&terms);
        bytes[2] = 255;
        assert!(decode_canonical::<kernel::Terms>(&bytes).is_err());
    }
    #[test]
    fn summary_checks_kernel_id_and_preserves_party_order() {
        let terms = payment_terms();
        let funding = kernel::Funding::new(
            kernel::List::take(
                [kernel::CoinId::from_bytes([5; 32]); kernel::MAX_PARTY_INPUTS],
                1,
            ),
            kernel::List::take(
                [kernel::CoinId::from_bytes([6; 32]); kernel::MAX_PARTY_INPUTS],
                0,
            ),
        );
        let edge_id = hex::encode(kernel::Tx::edge_id_of(&funding, &terms).as_bytes());
        let opened = TransactionRef {
            height: 4,
            payload: "ab".repeat(32),
            transaction_digest: "cd".repeat(32),
            transaction_index: 0,
        };
        let summary =
            summary_from_open(&edge_id, &opened, None, &funding, &terms, &"ef".repeat(32)).unwrap();
        assert_eq!(summary.kind, "channel");
        assert_eq!(summary.lifecycle, "open");
        assert_eq!(summary.side_a, vec![2; kernel::Key::LENGTH]);
        assert!(
            summary_from_open(
                &"00".repeat(32),
                &opened,
                None,
                &funding,
                &terms,
                &"ef".repeat(32)
            )
            .is_err()
        );
    }
}

fn digest(value: &str) -> Result<crate::domain::Digest, ProjectionError> {
    parse_id(value)
        .map(crate::domain::Digest::from)
        .map_err(|e| ProjectionError::Malformed(e.into()))
}

fn referenced_transaction<'a>(
    reference: &TransactionRef,
    blocks: &'a [crate::proof_verify::VerifiedBlock],
) -> Result<&'a crate::domain::Transaction, ProjectionError> {
    let block = blocks
        .iter()
        .find(|b| b.bundle().payload == reference.payload)
        .ok_or(ProjectionError::Binding)?;
    if reference.height != block.view().height() {
        return Err(ProjectionError::Binding);
    }
    let tx = block
        .view()
        .txs()
        .get(reference.transaction_index as usize)
        .ok_or(ProjectionError::Binding)?;
    if crate::proof_verify::transaction_digest(tx) != digest(&reference.transaction_digest)? {
        return Err(ProjectionError::Binding);
    }
    Ok(tx)
}
/// Checks public projections against their canonical evidence. Does not verify consensus
/// signatures, current-state membership, global discovery, or completeness.
pub fn check_detail(
    detail: &EdgeDetail,
    envelope: &EdgeIndexMetadata,
    blocks: &[crate::proof_verify::VerifiedBlock],
) -> Result<(), ProjectionError> {
    let summary = required(&detail.summary)?;
    check_summary(summary, envelope)?;
    let snapshot = required(&envelope.snapshot)?;
    let object = required(&detail.object_at_snapshot)?;
    let opening = required(&detail.opening)?;
    let transaction = required(&opening.transaction)?;
    if Some(transaction) != summary.opened.as_ref()
        || transaction.height > snapshot.height
        || detail.closing.as_ref().is_some_and(|c| {
            c.transaction
                .as_ref()
                .is_none_or(|t| t.height > snapshot.height)
        })
    {
        return Err(ProjectionError::Binding);
    }
    let tx = referenced_transaction(transaction, blocks)?;
    let crate::domain::Transaction::Kernel(kernel::Tx::Open { funding, terms, .. }) = tx else {
        return Err(ProjectionError::Binding);
    };
    let expected_opening = opening_projection(transaction.clone(), funding, terms)?;
    if &expected_opening != opening {
        return Err(ProjectionError::Binding);
    }
    let edge_id = hex::encode(kernel::Tx::edge_id_of(funding, terms).as_bytes());
    let expected = summary_from_open(
        &edge_id,
        transaction,
        summary.closed.as_ref(),
        funding,
        terms,
        &snapshot.payload,
    )?;
    if summary != &expected {
        return Err(ProjectionError::Binding);
    }
    match (&detail.closing, &summary.closed) {
        (None, None) if summary.lifecycle == "open" => {}
        (Some(closing), Some(reference)) if summary.lifecycle == "closed" => {
            if closing.transaction.as_ref() != Some(reference)
                || (reference.height, reference.transaction_index)
                    <= (transaction.height, transaction.transaction_index)
            {
                return Err(ProjectionError::Binding);
            }
            let close = referenced_transaction(reference, blocks)?;
            match close {
                crate::domain::Transaction::Kernel(kernel::Tx::Close { input, .. })
                    if hex::encode(input.as_bytes()) == edge_id => {}
                _ => return Err(ProjectionError::Binding),
            }
        }
        _ => return Err(ProjectionError::Binding),
    }
    match &object.answer {
        Some(ObjectState::Present(present)) => {
            if present.provenance != "indexer-reported" || summary.lifecycle != "open" {
                return Err(ProjectionError::Binding);
            }
            let edge: kernel::Edge = decode_canonical(&present.canonical)?;
            if Some(edge_projection(&edge)) != present.decoded
                || edge.parties() != terms.parties()
                || edge.terms() != terms.hash()
                || edge.timeout() != terms.timeout()
                || edge.allowed_closes() != terms.allowed_closes()
            {
                return Err(ProjectionError::Binding);
            }
        }
        Some(ObjectState::Absent(absent))
            if absent.provenance == "indexer-reported" && summary.lifecycle == "closed" => {}
        _ => return Err(ProjectionError::Binding),
    }
    Ok(())
}
fn edge_id(value: &str) -> Result<kernel::EdgeId, ProjectionError> {
    parse_id(value)
        .map(kernel::EdgeId::from_bytes)
        .map_err(|e| ProjectionError::Malformed(e.into()))
}

/// Checks ordered raw objects and parser answers from a single claimed snapshot.
pub fn check_work_channel(
    detail: &WorkChannelDetail,
    network: kernel::NetworkId,
    envelope: &EdgeIndexMetadata,
    blocks: &[crate::proof_verify::VerifiedBlock],
) -> Result<(), ProjectionError> {
    let height = required(&envelope.snapshot)?.height;
    let payment_detail = required(&detail.payment)?;
    check_detail(payment_detail, envelope, blocks)?;
    let payment_summary = required(&payment_detail.summary)?;
    let payment_opening = required(&payment_detail.opening)?;
    let pending_slot = required(&detail.pending_slot)?;
    let payment_id = edge_id(&payment_summary.edge_id)?;
    let terms: kernel::Terms = decode_canonical(&payment_opening.canonical_terms)?;
    let TermsProfile::Channel(c) = terms.profile() else {
        return Err(ProjectionError::Binding);
    };
    if pending_slot.object_id
        != hex::encode(kernel::channel_record_slot(network, payment_id).as_bytes())
    {
        return Err(ProjectionError::Binding);
    }
    let pending = pending_slot
        .chunk
        .as_ref()
        .map(|b| decode_canonical::<kernel::RegistryChunk>(b))
        .transpose()?;
    if detail.pending.as_ref() != Some(&pending_projection(pending, payment_id, height, c.timing))
        || detail.admission
            != admission_at(
                height,
                &terms,
                pending.is_some(),
                payment_detail.closing.is_some(),
            )
    {
        return Err(ProjectionError::Binding);
    }
    if detail.funding_query.len() > kernel::MAX_EDGE_INPUTS
        || !detail.funding_query.windows(2).all(|v| v[0] < v[1])
        || !detail.live_funding.windows(2).all(|v| v[0] < v[1])
    {
        return Err(ProjectionError::Binding);
    }
    for id in &detail.funding_query {
        validate_id(id).map_err(|e| ProjectionError::Malformed(e.into()))?;
    }
    if detail
        .live_funding
        .iter()
        .any(|id| detail.funding_query.binary_search(id).is_err())
    {
        return Err(ProjectionError::Binding);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ProjectionError {
    #[error("malformed canonical data: {0}")]
    Malformed(String),
    #[error("unsupported terms projection")]
    Unsupported,
    #[error("edge ID does not match its retained opening")]
    Binding,
}
pub(crate) fn decode_canonical<T: Decode + Encode>(bytes: &[u8]) -> Result<T, ProjectionError> {
    let (value, consumed) =
        T::decode(bytes).map_err(|e| ProjectionError::Malformed(format!("{e:?}")))?;
    if consumed != bytes.len() || encode_kernel(&value) != bytes {
        return Err(ProjectionError::Malformed(
            "noncanonical or trailing bytes".into(),
        ));
    }
    Ok(value)
}
pub(crate) fn close_kinds(kinds: kernel::CloseKindSet) -> Vec<String> {
    kernel::CloseKind::ALL
        .into_iter()
        .filter(|kind| kinds.contains(*kind))
        .map(|kind| {
            match kind {
                kernel::CloseKind::Mutual => "mutual",
                kernel::CloseKind::Timeout => "timeout",
                kernel::CloseKind::Agreed => "agreed",
                kernel::CloseKind::Contested => "contested",
            }
            .to_owned()
        })
        .collect()
}
pub(crate) fn edge_projection(edge: &kernel::Edge) -> EdgeProjection {
    let fees = edge.close_fees();
    EdgeProjection {
        value: edge.value(),
        reserve: edge.reserve(),
        close_fees: Some(CloseFees {
            base: fees.base(),
            slot: fees.slot(),
            proof: fees.proof(),
            lifetime: fees.lifetime(),
        }),
        timeout: edge.timeout().get(),
        side_a: owner_bytes(edge.parties(), hellas_kernel::Side::A),
        side_b: owner_bytes(edge.parties(), hellas_kernel::Side::B),
        terms_hash: hex::encode(edge.terms().as_bytes()),
        allowed_close_kinds: close_kinds(edge.allowed_closes()),
    }
}
#[cfg(feature = "indexer-api")]
pub(crate) fn object_answer(edge: Option<&kernel::Edge>) -> ObjectAnswer {
    ObjectAnswer {
        answer: Some(match edge {
            Some(edge) => ObjectState::Present(PresentEdge {
                canonical: encode_kernel(edge),
                decoded: Some(edge_projection(edge)),
                provenance: "indexer-reported".into(),
            }),
            None => ObjectState::Absent(AbsentObject {
                provenance: "indexer-reported".into(),
            }),
        }),
    }
}
fn scope(s: kernel::DepositScope) -> DepositScope {
    DepositScope {
        max_deposit: s.max_deposit,
        max_award: s.max_award,
        remainder_commitment: s.remainder.as_bytes().to_vec(),
        max_job_price: s.max_job_price,
        expiry: s.expiry.get(),
    }
}
fn destination(d: kernel::PayoutDestination) -> Destination {
    Destination {
        owner: d.owner.as_bytes().to_vec(),
        delegate: d.delegation.key().map(|k| k.as_bytes().to_vec()),
        deposit_scope: d.delegation.scope().map(scope),
    }
}
fn payout(p: kernel::Payout) -> PublicPayout {
    PublicPayout {
        owner: p.owner().as_bytes().to_vec(),
        delegate: p.delegate().map(|k| k.as_bytes().to_vec()),
        deposit_scope: p.delegation().scope().map(scope),
        value: p.value(),
    }
}
fn payouts(values: &[kernel::Payout]) -> Vec<PublicPayout> {
    values.iter().copied().map(payout).collect()
}
fn side_name(side: kernel::Side) -> &'static str {
    match side {
        kernel::Side::A => "a",
        kernel::Side::B => "b",
    }
}
fn channel_side(c: &kernel::ChannelTerms, side: kernel::Side) -> ChannelSide {
    let t = side.get(&c.side);
    let party = c.parties.get(side);
    ChannelSide {
        owner: party.owner().as_bytes().to_vec(),
        signer: party.signer().as_bytes().to_vec(),
        payout: Some(destination(kernel::PayoutDestination {
            owner: party.owner(),
            delegation: party.payout_delegation(),
        })),
        cap: t.cap,
        deposit: t.deposit,
        understate: t.penalty.understate,
        miss: t.penalty.miss,
        violation: t.penalty.violation,
        job_price_max: t.job_price_max,
        award: t.route.award,
        remainder: t.route.remainder.map(destination),
    }
}
pub(crate) fn public_terms(terms: &kernel::Terms) -> Result<PublicTerms, ProjectionError> {
    let projection = match terms.profile() {
        TermsProfile::Basic => {
            let protocol = terms.basic_protocol().ok_or(ProjectionError::Unsupported)?;
            TermsKind::Basic(BasicTerms {
                protocol: u32::from(protocol.get()),
                side_a: owner_bytes(terms.parties(), hellas_kernel::Side::A),
                side_b: owner_bytes(terms.parties(), hellas_kernel::Side::B),
                timeout: terms.timeout().get(),
                timeout_payouts: payouts(
                    terms
                        .timeout_outputs()
                        .ok_or(ProjectionError::Unsupported)?
                        .as_slice(),
                ),
            })
        }
        TermsProfile::Channel(c) => TermsKind::Channel(Box::new(ChannelTerms {
            a: Some(channel_side(c, kernel::Side::A)),
            b: Some(channel_side(c, kernel::Side::B)),
            fee_payer: side_name(c.fee_payer).into(),
            private_policy_commitment: hex::encode(c.private_policy_commitment),
            horizon: c.horizon.get(),
            admission: c.timing.admission,
            dispatch: c.timing.dispatch,
            delivery: c.timing.delivery,
            grace: c.timing.grace,
            response: c.timing.response,
            evidence: c.timing.evidence,
            filing: c.timing.filing,
        })),
    };
    Ok(PublicTerms {
        terms: Some(projection),
    })
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn summary_from_open(
    edge_id: &str,
    opened: &TransactionRef,
    closed: Option<&TransactionRef>,
    funding: &kernel::Funding,
    terms: &kernel::Terms,
    payload: &str,
) -> Result<EdgeSummary, ProjectionError> {
    for id in [
        edge_id,
        payload,
        &opened.payload,
        &opened.transaction_digest,
    ] {
        validate_id(id).map_err(|e| ProjectionError::Malformed(e.into()))?;
    }
    if hex::encode(kernel::Tx::edge_id_of(funding, terms).as_bytes()) != edge_id {
        return Err(ProjectionError::Binding);
    }
    let kind = match terms.profile() {
        TermsProfile::Basic => "basic",
        TermsProfile::Channel(_) => "channel",
    };
    let side_a = owner_bytes(terms.parties(), hellas_kernel::Side::A);
    let side_b = owner_bytes(terms.parties(), hellas_kernel::Side::B);
    Ok(EdgeSummary {
        edge_id: edge_id.into(),
        kind: kind.into(),
        side_a,
        side_b,
        opened: Some(opened.clone()),
        closed: closed.cloned(),
        lifecycle: if closed.is_some() { "closed" } else { "open" }.into(),
        terms_hash: hex::encode(terms.hash().as_bytes()),
    })
}
fn owner_bytes(parties: kernel::Parties, side: hellas_kernel::Side) -> Vec<u8> {
    parties.get(side).owner().as_bytes().to_vec()
}
fn coin_hexes(funding: &kernel::Funding, side: hellas_kernel::Side) -> Vec<String> {
    funding
        .get(side)
        .as_slice()
        .iter()
        .map(|id| hex::encode(id.as_bytes()))
        .collect()
}
pub(crate) fn opening_projection(
    transaction: TransactionRef,
    funding: &kernel::Funding,
    terms: &kernel::Terms,
) -> Result<Opening, ProjectionError> {
    Ok(Opening {
        transaction: Some(transaction),
        funding_side_a: coin_hexes(funding, hellas_kernel::Side::A),
        funding_side_b: coin_hexes(funding, hellas_kernel::Side::B),
        canonical_terms: encode_kernel(terms),
        terms: Some(public_terms(terms)?),
    })
}
pub(crate) fn admission_at(
    height: u64,
    terms: &kernel::Terms,
    pending: bool,
    closed: bool,
) -> &'static str {
    let TermsProfile::Channel(c) = terms.profile() else {
        return "not_applicable";
    };
    if closed {
        "closed"
    } else if pending {
        "contested"
    } else if height < c.horizon.get() {
        "before_horizon"
    } else {
        "ended"
    }
}
pub(crate) fn pending_projection(
    chunk: Option<kernel::RegistryChunk>,
    edge: kernel::EdgeId,
    height: u64,
    timing: kernel::ChannelTiming,
) -> PendingAnswer {
    let state = match kernel::parse_channel_record(chunk, edge) {
        Ok(None) => PendingState::Absent(ParserAbsent {}),
        Err(reason) => PendingState::Invalid(ParserInvalid {
            reason: format!("{reason:?}"),
        }),
        Ok(Some(r)) => {
            let side = |x: kernel::Side| ContestSide {
                floor: *x.get(&r.lanes),
                turn: match r.turn(x, kernel::BlockHeight::new(height), timing.response) {
                    kernel::TurnStatus::Spoke => "spoke",
                    kernel::TurnStatus::Open => "open",
                    kernel::TurnStatus::Defaulted => "defaulted",
                }
                .into(),
                slashed: *x.get(&r.slashed),
                exit: *x.get(&r.exit),
            };
            match (
                r.start_height.checked_add(timing.response),
                r.start_height.checked_add(timing.evidence),
            ) {
                (Some(turn_deadline), Some(evidence_maturity)) => {
                    PendingState::Present(PendingProjection {
                        edge_id: hex::encode(edge.as_bytes()),
                        start_id: hex::encode(r.start_id.to_bytes()),
                        start_height: r.start_height,
                        kind: match r.kind {
                            kernel::StartKind::By(s) => side_name(s),
                            kernel::StartKind::Expiry => "expiry",
                            kernel::StartKind::Evidence => "evidence",
                        }
                        .into(),
                        claim: r.claim,
                        a: Some(side(kernel::Side::A)),
                        b: Some(side(kernel::Side::B)),
                        turn_deadline,
                        evidence_maturity,
                    })
                }
                _ => PendingState::Invalid(ParserInvalid {
                    reason: "deadline overflow".into(),
                }),
            }
        }
    };
    PendingAnswer {
        answer: Some(state),
    }
}
