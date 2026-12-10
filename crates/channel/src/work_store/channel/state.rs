use super::*;

fn check_selection(
    auth: &WorkAuthorization,
    selection: Option<FetchSelection>,
) -> Result<(), ChannelStateError> {
    let route = match selection {
        Some(selection) => selection.commitment().map_err(PaidWorkError::from)?,
        None => hellas_auth::hash_tuple(
            "hellas.work.compute-route.v1",
            &[auth.environment_commitment.as_bytes()],
        ),
    };
    if route != auth.route_commitment {
        return Err(ChannelStateError::Malformed);
    }
    Ok(())
}

impl Channel<PaymentFunding> {
    pub(crate) fn accepted_facts(
        &self,
        job: &JobState,
        input: &PreparedInvocation,
    ) -> Result<
        (
            hellas_rpc::protocol::invocation::InvocationPolicy,
            hellas_rpc::protocol::invocation::AdmissionFacts,
        ),
        PaidWorkError,
    > {
        match job.selection {
            Some(selection) => {
                let policy =
                    hellas_rpc::protocol::invocation::InvocationPolicy::from_canonical_bytes(
                        input.application_policy.as_bytes(),
                    )?;
                if crate::job::prepared_input_digest(self.channel(), input)?
                    != job.authorization.prepared_input_digest
                {
                    return Err(PaidWorkError::Mismatch {
                        field: "accepted input",
                    });
                }
                let facts = policy.accepted_fetch(input, selection)?;
                Ok((policy, facts))
            }
            None => crate::job::job_facts(self.channel(), &job.authorization, input),
        }
    }

    pub(super) fn restore_input(
        &mut self,
        work_id: Digest,
        input: bytes::Bytes,
    ) -> Result<(), ChannelStateError> {
        let job = self.book.open_job(work_id, "restoring caller input")?;
        let prepared =
            PreparedInvocation::from_canonical_bytes(&input, crate::content::MAX_CONTENT_BYTES)
                .map_err(PaidWorkError::from)?;
        self.accepted_facts(&job, &prepared)?;
        self.book
            .jobs
            .get_mut(&work_id)
            .ok_or(ChannelStateError::Malformed)?
            .prepared_input = input;
        Ok(())
    }

    fn check_result_payload(
        &self,
        job: &JobState,
        result: &WorkResult,
        transcript: &[u8],
        replaying: bool,
        supplied: Option<&PreparedInvocation>,
    ) -> Result<(), ChannelStateError> {
        if result.work_id != job.work_id || result.violates(&job.authorization) {
            return Err(ChannelStateError::WrongChannel {
                field: "result work_id",
            });
        }
        if replaying {
            return if transcript.is_empty() {
                Ok(())
            } else {
                Err(ChannelStateError::Malformed)
            };
        }
        let decoded;
        let input = match supplied {
            Some(input) => input,
            None => {
                decoded = PreparedInvocation::from_canonical_bytes(
                    &job.prepared_input,
                    crate::content::MAX_CONTENT_BYTES,
                )
                .map_err(PaidWorkError::from)?;
                &decoded
            }
        };
        let (policy, facts) = self.accepted_facts(job, input)?;
        let events = decode_transcript(
            transcript,
            usize::try_from(facts.max_spool_bytes).unwrap_or(usize::MAX),
        )?;
        if crate::job::admitted_terminal_result(
            &crate::job::WorkContext::paid(&self.funding.channel, job.authorization.worker),
            job.work_id,
            &policy,
            input,
            &events,
            facts,
        )?
        .0 != *result
        {
            return Err(ChannelStateError::WrongChannel {
                field: "result against its transcript",
            });
        }
        Ok(())
    }

    pub(super) fn new(channel: PaidChannel, side: Side, origin: SetupOrigin) -> Self {
        Self {
            funding: PaymentState {
                channel,
                origin_height: origin.height,
                highest_signed: [0; 2],
                cursor: (origin.height, origin.payload),
                pending: None,
                close_prepared: None,
                unpaid_through: 0,
                close_intent: None,
                agreed_consent: None,
                close_responded: None,
                edge_consumed: None,
                settlement: None,
                retained_roots: BTreeMap::new(),
                pruned_losses: [0; 2],
                result_witnesses: BTreeMap::new(),
                violation: [None, None],
            },
            side,
            ledger: Default::default(),
            book: JobBook::default(),
        }
    }

    /// Reads a checkpoint and reruns every rule replay would have run to
    /// reach it.
    ///
    /// # Errors
    ///
    /// Whatever [`Self::decode_checkpoint`] refuses about the bytes, and
    /// whatever [`Self::revalidate`] refuses about the state.
    pub(super) fn from_checkpoint<V: SigVerifier>(
        bytes: &[u8],
        channel: PaidChannel,
        side: Side,
        verifier: &V,
    ) -> Result<Self, ChannelStateError> {
        let state = Self::decode_checkpoint(bytes, channel, side)?;
        state.revalidate(verifier, true)?;
        Ok(state)
    }

    /// Refuses a checkpoint whose stored fields are not the ones its own
    /// contents produce.
    ///
    /// Every signature this journal ever verified is verified again,
    /// against the party the channel names and over the same digest —
    /// the client's authorization, the provider's co-signature, the
    /// provider's result, and the client's binding and certificate. The
    /// live result is authenticated against its complete transcript by
    /// [`crate::job::paid_terminal_result`]. Metadata replay verifies the signed
    /// receipt and its job binding; retained bodies are independently checked
    /// when the content store recovers them. The retained close start is checked against this channel and
    /// this role, and the fixed answer is re-derived from the contest
    /// and the certificate that determine it.
    ///
    /// What cannot be rerun is the height each of those steps was legal
    /// at: a checkpoint is the state a replay reached, not the blocks it
    /// crossed, and judging an old step by the cursor the checkpoint
    /// carries would refuse a journal that was legal at every step. That
    /// is the one thing this does not claim, and it is the reason the
    /// deadline rules stay where they are — on the records, at the
    /// heights they were taken.
    fn revalidate<V: SigVerifier>(
        &self,
        verifier: &V,
        metadata_only: bool,
    ) -> Result<(), ChannelStateError> {
        if let Some(id) = self.book.pending_proposal {
            let job = self.book.open_job(id, "replaying pending proposal")?;
            self.book
                .revalidate_exchange(self.job_role(job.authorization.worker))?;
        }
        if let Some(pending) = self.funding.pending {
            self.check_pending(&pending)?;
        }
        // The one number consensus sees, against the one terminal that
        // could have moved it. A ledger the terminal does not produce is
        // a channel that would credit a second payment.
        if [Side::A, Side::B].into_iter().any(|payer| {
            self.ledger(payer).credited_cumulative() > self.highest_signed_cumulative(payer)
                || (self.settlement().is_none()
                    && self.ledger(payer).credited_cumulative() != 0
                    && !self
                        .book
                        .terminals
                        .values()
                        .filter_map(Self::payment_from_terminal)
                        .any(|payment| {
                            payment.certificate.payer == payer
                                && payment.certificate.cumulative
                                    == self.ledger(payer).credited_cumulative()
                        }))
        }) {
            return Err(ChannelStateError::WrongChannel {
                field: "credited cumulative against the terminal",
            });
        }
        for job in self.book.jobs.values() {
            if job.work_id != work_id(&self.funding.channel, &job.authorization) {
                return Err(ChannelStateError::WrongChannel { field: "work_id" });
            }
            self.check_authorization(&job.authorization, &job.prepared_input, metadata_only)?;
            check_selection(&job.authorization, job.selection)?;
            if job
                .phase
                .only_role()
                .is_some_and(|role| role != self.job_role(job.authorization.worker))
                || job.provider_signature.is_some() != (job.phase != JobPhase::HalfSigned)
                || job.result.is_some() != job.phase.has_result()
            {
                return Err(ChannelStateError::WrongPhase {
                    step: "replaying a checkpoint",
                    phase: job.phase.name(),
                });
            }
            if !verifier.verify_sig(
                job.client_signature,
                self.channel().signer(job.authorization.worker.other()),
                self.channel()
                    .job_consent(job.work_id, job.authorization.worker.other()),
            ) {
                return Err(ChannelStateError::BadSignature {
                    slot: "authorization",
                    party: "the client",
                });
            }
            if let Some(provider_signature) = job.provider_signature
                && !verifier.verify_sig(
                    provider_signature,
                    self.channel().signer(job.authorization.worker),
                    self.channel()
                        .job_consent(job.work_id, job.authorization.worker),
                )
            {
                return Err(ChannelStateError::BadSignature {
                    slot: "authorization",
                    party: "the provider",
                });
            }
            if let Some((result, provider_signature)) = &job.result {
                if job.phase == JobPhase::Verified && result.outcome != WorkResultOutcome::Finished
                {
                    return Err(ChannelStateError::WrongChannel {
                        field: "verified failed result",
                    });
                }
                self.check_result_payload(job, result, &job.transcript, metadata_only, None)?;
                if !verifier.verify_sig(
                    *provider_signature,
                    self.channel().signer(job.authorization.worker),
                    signing_hash(result_digest(&self.funding.channel, result)),
                ) {
                    return Err(ChannelStateError::BadSignature {
                        slot: "result",
                        party: "the provider",
                    });
                }
            }
        }
        let mut losses = self.funding.pruned_losses;
        for (id, terminal) in &self.book.terminals {
            let proposal = &terminal.proposal;
            let auth = &proposal.authorization;
            let payer = auth.worker.other();
            self.check_authorization(auth, &[], true)?;
            check_selection(auth, terminal.proposal.selection)?;
            if work_id(self.channel(), auth) != *id
                || ((terminal.phase != JobPhase::HalfSigned) != proposal.worker_signature.is_some())
                || !verifier.verify_sig(
                    proposal.payer_signature,
                    self.channel().signer(payer),
                    self.channel().job_consent(*id, payer),
                )
                || proposal.worker_signature.is_some_and(|sig| {
                    !verifier.verify_sig(
                        sig,
                        self.channel().signer(auth.worker),
                        self.channel().job_consent(*id, auth.worker),
                    )
                })
            {
                return Err(ChannelStateError::Malformed);
            }
        }
        for signed in self.funding.result_witnesses.values() {
            self.check_result_witness(signed, verifier)?;
        }
        for side in Side::ALL {
            if let Some(evidence) = &self.funding.violation[side.index()]
                && (evidence.authorization.worker != side
                    || !self.valid_violation(evidence, verifier))
            {
                return Err(ChannelStateError::Malformed);
            }
        }
        if (self.funding.edge_consumed.is_some() && !self.funding.retained_roots.is_empty())
            || self.funding.retained_roots.values().any(|root| {
                root.bytes() == 0 || root.bytes() > hellas_store::content::MAX_TREE_BYTES as u64
            })
        {
            return Err(ChannelStateError::Malformed);
        }
        for terminal in self.book.terminals.values() {
            if self.book.jobs.contains_key(&terminal.work_id) {
                return Err(ChannelStateError::Terminated {
                    step: "replaying a checkpoint with a job still open",
                    outcome: terminal.outcome.name(),
                });
            }
            if let TerminalOutcome::ReleasedUnpaid { payer, price, .. } = &terminal.outcome {
                if terminal.phase != JobPhase::Delivered
                    || terminal.proposal.authorization.price != *price
                {
                    return Err(ChannelStateError::Malformed);
                }
                losses[payer.index()] = losses[payer.index()].saturating_add(*price);
            }
            if let TerminalOutcome::Certified {
                settlement: _,
                signed_result,
                certificate,
                binding,
                binding_signature,
                certificate_signature,
            } = &terminal.outcome
            {
                let (result, signature) = **signed_result;
                let certificate_digest = certificate.digest(self.network());
                let received_result = result_digest(self.channel(), &result);
                if certificate.edge != self.channel().edge()
                    || certificate.terms_hash != self.channel().payment_terms_hash()
                    || certificate.cumulative < terminal.proposal.authorization.price
                    || certificate.payer != terminal.proposal.authorization.worker.other()
                    || result.outcome != WorkResultOutcome::Finished
                    || result.work_id != terminal.work_id
                    || binding.work_id != terminal.work_id
                    || binding.result_digest != received_result
                    || binding.certificate_digest != certificate_digest
                    || !verifier.verify_sig(
                        signature,
                        self.channel().signer(certificate.payer.other()),
                        signing_hash(received_result),
                    )
                {
                    return Err(ChannelStateError::WrongChannel {
                        field: "certified success receipt",
                    });
                }
                for (slot, signature, hash) in [
                    (
                        "binding",
                        *binding_signature,
                        signing_hash(payment_binding_digest(&self.funding.channel, binding)),
                    ),
                    ("certificate", *certificate_signature, certificate_digest),
                ] {
                    if !verifier.verify_sig(
                        signature,
                        self.channel().signer(certificate.payer),
                        hash,
                    ) {
                        return Err(ChannelStateError::BadSignature {
                            slot,
                            party: "the client",
                        });
                    }
                }
            }
        }
        if matches!(
            self.funding.settlement.as_deref(),
            Some(Settlement::Unverifiable)
        ) {
            if self.edge_consumed().is_none()
                || self.book.terminals.values().any(|job| {
                    matches!(&job.outcome, TerminalOutcome::Certified { settlement, .. }
                        if *settlement != Some(ReceiptSettlement::Unverifiable))
                })
            {
                return Err(ChannelStateError::Malformed);
            }
        } else if let Some(evidence) = self.settlement() {
            if self.edge_consumed().is_none()
                || evidence.edge != self.channel().edge()
                || evidence.height > self.cursor().0
                || self
                    .receipt_outcomes(evidence)
                    .into_iter()
                    .any(|(id, outcome)| self.receipt_settlement(id) != Some(outcome))
                || Side::ALL.into_iter().any(|payer| {
                    self.banked_cumulative(payer)
                        != self
                            .highest_signed_cumulative(payer)
                            .min(evidence.lanes[payer.index()])
                })
            {
                return Err(ChannelStateError::Malformed);
            }
        } else if self
            .book
            .terminals
            .keys()
            .any(|id| self.receipt_settlement(*id).is_some())
        {
            return Err(ChannelStateError::Malformed);
        }
        if losses != self.ledger.each_ref().map(CreditLedger::released_unpaid) {
            return Err(ChannelStateError::Malformed);
        }

        if let Some(consent) = self.agreed_consent()
            && (consent.side != self.side
                || !consent.check(self.channel(), verifier)
                || self.funding.close_intent != Some(consent.validity))
        {
            return Err(ChannelStateError::Malformed);
        }
        if let Some(start) = &self.funding.close_prepared {
            self.check_close_start(start, verifier)?;
        }
        if let Some(answer) = &self.funding.close_responded {
            self.check_answer(answer, verifier)?;
        }
        Ok(())
    }

    /// Returns the channel every record here is bound to.
    #[must_use]
    pub const fn channel(&self) -> &PaidChannel {
        &self.funding.channel
    }

    /// Returns what this endpoint has credited.
    #[must_use]
    pub const fn ledger(&self, payer: Side) -> &CreditLedger {
        &self.ledger[payer.index()]
    }

    /// Retained evidence outlives active jobs and bounded terminal metadata.
    pub fn retained_roots(&self) -> &BTreeMap<Digest, ContentRef> {
        &self.funding.retained_roots
    }
    fn validate_root(
        &self,
        work: Digest,
        retention: hellas_rpc::Retention,
        tree: Option<ContentRef>,
        replace: bool,
    ) -> Result<(), ChannelStateError> {
        if let Some(tree) = tree {
            if retention != hellas_rpc::Retention::Retain
                || tree.bytes() == 0
                || tree.bytes() > hellas_store::content::MAX_TREE_BYTES as u64
            {
                return Err(ChannelStateError::Malformed);
            }
            if !replace
                && self
                    .funding
                    .retained_roots
                    .get(&work)
                    .is_some_and(|old| *old != tree)
            {
                return Err(ChannelStateError::Conflict {
                    what: "retained content tree",
                });
            }
        }
        Ok(())
    }
    fn record_root(&mut self, work: Digest, tree: Option<ContentRef>, applied: Applied) -> Applied {
        if let Some(tree) = tree
            && self.funding.retained_roots.insert(work, tree) != Some(tree)
        {
            return Applied::Changed;
        }
        applied
    }

    /// Returns which half of the channel this journal is.
    #[must_use]
    pub const fn side(&self) -> Side {
        self.side
    }

    pub fn job_role(&self, worker: Side) -> Role {
        if self.side == worker {
            Role::Provider
        } else {
            Role::Client
        }
    }

    /// Returns what the funded edge can settle.
    ///
    /// Fixed when the store was opened, from the finalized read that
    /// established the channel is live. An endpoint built over a
    /// readiness decision taken at other funding would bound its
    /// payments by a different number than this one.
    #[must_use]
    pub fn job_by_id(&self, work_id: Digest) -> Option<&JobState> {
        self.book.jobs.get(&work_id)
    }

    /// Iterates all active jobs in deterministic work-id order.
    pub fn jobs(&self) -> impl ExactSizeIterator<Item = &JobState> {
        self.book.jobs.values()
    }

    /// Open jobs authorized by this payer, independent of which side owns the journal.
    pub fn jobs_paid_by(&self, payer: Side) -> impl Iterator<Item = &JobState> {
        self.jobs()
            .filter(move |job| job.authorization.worker.other() == payer)
    }

    /// Returns an archived terminal by work ID.
    #[must_use]
    pub fn terminal_by_id(&self, work_id: Digest) -> Option<&JobTerminal> {
        self.book.terminals.get(&work_id)
    }

    /// Iterates the retained terminals in deterministic order.
    pub fn terminals(&self) -> impl ExactSizeIterator<Item = &JobTerminal> {
        self.book.terminals.values()
    }

    /// Returns the largest proposal nonce ever admitted.
    #[must_use]
    pub fn proposal_nonce_high_water(&self, payer: Side) -> u64 {
        self.book.proposal_nonce_high_water(payer)
    }

    /// Returns the retained payment with the largest cumulative amount.
    ///
    /// What a recovered endpoint re-sends. The job it paid for is closed
    /// by its own terminal, so these bytes are the only remaining copy of
    /// what was agreed, and offering them again is idempotent rather than
    /// a second payment.
    #[must_use]
    pub fn last_payment(&self, payer: Side) -> Option<PaidCertificate> {
        self.book
            .terminals
            .values()
            .filter_map(Self::payment_from_terminal)
            .filter(|payment| payment.certificate.payer == payer)
            .max_by_key(|payment| payment.certificate.cumulative)
    }

    /// Returns the retained payment for one work ID.
    #[must_use]
    pub fn payment(&self, work_id: Digest) -> Option<PaidCertificate> {
        self.book
            .terminals
            .get(&work_id)
            .and_then(Self::payment_from_terminal)
    }

    fn payment_from_terminal(terminal: &JobTerminal) -> Option<PaidCertificate> {
        let TerminalOutcome::Certified {
            certificate,
            binding,
            binding_signature,
            certificate_signature,
            ..
        } = &terminal.outcome
        else {
            return None;
        };
        Some(PaidCertificate {
            work_id: terminal.work_id,
            certificate: *certificate,
            binding: **binding,
            binding_signature: *binding_signature,
            certificate_signature: *certificate_signature,
        })
    }

    /// Returns whether the job in flight was left running by a process
    /// that did not come back.
    ///
    /// True means exactly one thing: the backend may or may not have
    /// been invoked, and nothing local can say which. No automatic step
    /// resolves it, and a [`ChannelRecord::JobResult`] is refused while
    /// it holds.
    #[must_use]
    pub fn is_indeterminate(&self) -> bool {
        !self.book.indeterminate.is_empty()
    }

    /// Whether one active invocation was interrupted by a restart.
    #[must_use]
    pub fn job_is_indeterminate(&self, work_id: Digest) -> bool {
        self.book.indeterminate.contains(&work_id)
    }

    /// Highest payment credited as enforceable by this endpoint. Retained
    /// certificates above this amount remain available for Raise or Agreed.
    #[must_use]
    pub fn banked_cumulative(&self, payer: Side) -> u64 {
        self.ledger(payer).credited_cumulative()
    }

    pub(crate) fn highest_signed_cumulative(&self, payer: Side) -> u64 {
        self.funding.highest_signed[payer.index()]
    }

    pub(crate) fn highest_certificate(&self, payer: Side) -> Option<(LaneCert, Sig)> {
        self.last_payment(payer)
            .map(|p| (p.certificate, p.certificate_signature))
    }

    /// The maximum amount secured by the live close options at this cursor.
    fn secured_limit(&self, payer: Side) -> u64 {
        let now = hellas_kernel::BlockHeight::new(self.cursor().0);
        if self.edge_consumed().is_some() {
            return self.ledger(payer).credited_cumulative();
        }
        let mut limit = u64::MAX;
        if let Some(record) = self.pending() {
            limit = record.lanes[payer.index()];
        } else if let Some(start) = self.includable_close_start(now.get())
            && let ChannelAction::Start {
                opener, own, owed, ..
            } = &start.action
        {
            limit = if payer == *opener {
                *own
            } else {
                owed.as_ref().map_or(0, |p| p.cert.cumulative)
            };
        }
        if let Some(agreed) = self.agreed_consent()
            && agreed.validity.contains(now)
            && agreed.contest == crate::work_close::agreed_facts(self)
        {
            limit = limit.min(agreed.lanes[payer.index()]);
        }
        limit
    }

    fn confirm_payments(&mut self, payer: Side) {
        let banked = self.ledger(payer).credited_cumulative();
        let signed = self.highest_signed_cumulative(payer);
        if signed <= banked {
            return;
        }
        let limit = self.secured_limit(payer);
        if limit <= banked {
            return;
        }
        if signed <= limit {
            self.ledger[payer.index()].confirm(signed);
            return;
        }
        if let Some(covered) = self
            .book
            .terminals
            .values()
            .filter_map(Self::payment_from_terminal)
            .filter(|p| p.certificate.payer == payer)
            .map(|p| p.certificate.cumulative)
            .filter(|amount| *amount > banked && *amount <= limit)
            .max()
        {
            self.ledger[payer.index()].confirm(covered);
        }
    }

    /// Returns the certified block this endpoint last read its channel
    /// at.
    ///
    /// It only moves forward. The store starts at the block the channel
    /// was first seen live in, so there is no "before the first block"
    /// case: an endpoint whose clock could be absent is an endpoint
    /// every deadline rule passes for.
    #[must_use]
    pub const fn cursor(&self) -> (u64, [u8; 32]) {
        self.funding.cursor
    }

    pub const fn pending(&self) -> Option<Contest> {
        self.funding.pending
    }

    pub fn agreed_consent(&self) -> Option<&crate::work_close::AgreedConsent> {
        self.funding.agreed_consent.as_deref()
    }

    pub(crate) fn check_agreed_lanes(&self, lanes: [u64; 2]) -> Result<(), ChannelStateError> {
        for payer in Side::ALL {
            let i = payer.index();
            if lanes[i] > self.channel().payment_terms().side[i].cap
                || lanes[i] < self.highest_signed_cumulative(payer)
                || self.pending().is_some_and(|r| lanes[i] < r.lanes[i])
            {
                return Err(ChannelStateError::Malformed);
            }
        }
        if lanes[self.side.index()]
            != self
                .highest_signed_cumulative(self.side)
                .max(self.pending().map_or(0, |r| r.lanes[self.side.index()]))
        {
            return Err(ChannelStateError::Malformed);
        }
        Ok(())
    }

    /// Whether a new job anchored at the certified cursor can finish before the horizon.
    #[must_use]
    pub fn has_job_window(&self) -> bool {
        let terms = self.channel().payment_terms();
        let height = hellas_kernel::BlockHeight::new(self.cursor().0);
        terms.timing.deadlines(height, terms.horizon).is_some()
    }

    pub(crate) fn check_drained(&self) -> Result<(), ChannelStateError> {
        if self.funding.unpaid_through != 0 && self.cursor().0 <= self.funding.unpaid_through {
            return Err(ChannelStateError::WrongPhase {
                step: "draining payer jobs",
                phase: "unpaid",
            });
        }
        for job in self
            .jobs()
            .filter(|j| j.authorization().worker != self.side)
        {
            if self.channel().deadlines(job.authorization())?.payment.get() >= self.cursor().0 {
                return Err(ChannelStateError::WrongPhase {
                    step: "draining payer jobs",
                    phase: job.phase().name(),
                });
            }
        }
        Ok(())
    }

    pub fn signatures_frozen(&self) -> bool {
        let now = hellas_kernel::BlockHeight::new(self.cursor().0);
        self.pending().is_some()
            || self.edge_consumed().is_some()
            || self.includable_close_start(now.get()).is_some()
            || self
                .agreed_consent()
                .is_some_and(|s| s.validity.contains(now))
    }

    pub fn close_prepared(&self) -> Option<&Move> {
        self.funding.close_prepared.as_deref()
    }

    pub fn close_intent(&self) -> Option<Validity> {
        self.funding
            .close_intent
            .filter(|v| self.cursor().0 <= v.through)
    }

    pub fn includable_close_start(&self, height: u64) -> Option<&Move> {
        self.close_prepared().filter(
            |m| matches!(m.action, ChannelAction::Start{validity,..} if height<=validity.through),
        )
    }

    pub fn close_responded(&self) -> Option<&Move> {
        self.funding.close_responded.as_deref()
    }

    /// Returns the finalized close of this channel's edge.
    #[must_use]
    pub const fn edge_consumed(&self) -> Option<EdgeConsumed> {
        self.funding.edge_consumed
    }

    /// The verified Close that consumed the edge.
    pub fn settlement(&self) -> Option<&SettlementEvidence> {
        match self.funding.settlement.as_deref()? {
            Settlement::Verified(evidence) => Some(evidence),
            Settlement::Unverifiable => None,
        }
    }

    /// Whether the channel has ended: its Close verified, or unverifiable
    /// because no source retains it.
    pub fn is_settled(&self) -> bool {
        self.funding.settlement.is_some()
    }

    pub fn receipt_settlement(&self, work: Digest) -> Option<ReceiptSettlement> {
        match &self.book.terminals.get(&work)?.outcome {
            TerminalOutcome::Certified { settlement, .. } => *settlement,
            _ => None,
        }
    }

    /// Returns the banked certificate, with the client signature that makes
    /// it spendable. A higher retained certificate may still await coverage.
    ///
    /// The pair rather than the amount, because a close carries both:
    /// [`Self::banked_cumulative`] answers "how much", and this
    /// answers "with what".
    #[must_use]
    pub fn banked_certificate(&self, payer: Side) -> Option<(LaneCert, Sig)> {
        let amount = self.ledger(payer).credited_cumulative();
        self.book
            .terminals
            .values()
            .filter_map(Self::payment_from_terminal)
            .find(|p| p.certificate.payer == payer && p.certificate.cumulative == amount)
            .map(|p| (p.certificate, p.certificate_signature))
    }

    /// New work stops during a drain, during a live consent or Start, and after a contest begins.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        self.funding.pending.is_some()
            || self.funding.edge_consumed.is_some()
            || self.close_intent().is_some()
            || (self.funding.close_intent.is_some()
                && self.funding.close_prepared.is_none()
                && self.agreed_consent().is_none())
    }

    fn refuse_if_closing(&self, step: &'static str) -> Result<(), ChannelStateError> {
        if self.is_closing() {
            return Err(ChannelStateError::Closing { step });
        }
        Ok(())
    }

    const fn network(&self) -> NetworkId {
        self.funding.channel.network()
    }

    fn require_role(
        &self,
        id: Digest,
        step: &'static str,
        role: Role,
    ) -> Result<(), ChannelStateError> {
        let job = self.book.open_job(id, step)?;
        if self.job_role(job.authorization.worker) == role {
            Ok(())
        } else {
            Err(ChannelStateError::WrongRole {
                step,
                expected: match role {
                    Role::Client => "client",
                    Role::Provider => "provider",
                },
            })
        }
    }

    /// Whether this record would apply as [`Applied::Redundant`], answered
    /// without cloning the state. Only checks that stay cheap at the largest
    /// legal state belong here; anything else falls through to the full
    /// [`Self::apply`], which decides.
    pub(super) fn is_redundant(&self, record: &ChannelRecord) -> bool {
        match record {
            // The stream replay path commits a release per emitted frame,
            // and every one after the first is redundant. Detecting that
            // here keeps a full-state clone — transcript included — off
            // the per-frame hot path. The arms mirror apply_plaintext:
            // any doubt falls through to the full apply and its refusal.
            ChannelRecord::PlaintextReleased { work_id } => {
                self.book.jobs.get(work_id).is_some_and(|job| {
                    job.authorization.worker == self.side && job.phase.delivered()
                })
            }
            _ => false,
        }
    }

    /// Applies one record, or says why it may not be applied.
    ///
    /// Every rule this endpoint has is here, and replay runs it too, so
    /// a journal that could not have been written a record at a time is
    /// not read back whole.
    pub(super) fn apply<V: SigVerifier>(
        &mut self,
        record: &ChannelRecord,
        verifier: &V,
        metadata_only: bool,
    ) -> Result<Applied, ChannelStateError> {
        self.apply_with_input(record, verifier, metadata_only, None)
    }

    pub(super) fn apply_with_input<V: SigVerifier>(
        &mut self,
        record: &ChannelRecord,
        verifier: &V,
        metadata_only: bool,
        supplied: Option<&PreparedInvocation>,
    ) -> Result<Applied, ChannelStateError> {
        match record {
            ChannelRecord::ProposalExchange { work_id, pending } => {
                self.require_role(*work_id, "recording proposal exchange", Role::Client)?;
                self.book.proposal_exchange(*work_id, *pending)
            }
            ChannelRecord::Anchored {
                recent,
                height,
                payload,
                pending,
            } => self.apply_anchored(*height, payload, *pending, *recent),
            ChannelRecord::JobProposed {
                selection,
                authorization,
                client_signature,
                prepared_input,
                retained_tree,
            } => {
                let work = work_id(&self.funding.channel, authorization);
                let later = self
                    .book
                    .jobs
                    .get(&work)
                    .is_some_and(|job| job.result.is_some());
                self.validate_root(
                    work,
                    hellas_rpc::Retention::from(authorization.retention.should_retain()),
                    *retained_tree,
                    later,
                )?;
                if retained_tree.is_some() && authorization.worker == self.side {
                    return Err(ChannelStateError::Malformed);
                }
                let applied = self.apply_proposed(
                    authorization,
                    *client_signature,
                    prepared_input,
                    *selection,
                    verifier,
                    metadata_only,
                )?;
                Ok(if later {
                    applied
                } else {
                    self.record_root(work, *retained_tree, applied)
                })
            }
            ChannelRecord::JobAccepted {
                work_id,
                provider_signature,
                retained_tree,
            } => {
                let Some(job) = self.book.jobs.get(work_id) else {
                    return self.apply_accepted(*work_id, *provider_signature, verifier);
                };
                let later = job.result.is_some();
                self.validate_root(
                    *work_id,
                    hellas_rpc::Retention::from(job.authorization.retention.should_retain()),
                    *retained_tree,
                    later,
                )?;
                let applied = self.apply_accepted(*work_id, *provider_signature, verifier)?;
                Ok(if later {
                    applied
                } else {
                    self.record_root(*work_id, *retained_tree, applied)
                })
            }
            ChannelRecord::JobRunning { work_id } => self.apply_running(*work_id),
            ChannelRecord::JobResult {
                work_id,
                result,
                provider_signature,
                transcript,
                retained_tree,
            } => {
                let Some(job) = self.book.jobs.get(work_id) else {
                    return self.apply_result(
                        *work_id,
                        (result, *provider_signature),
                        transcript,
                        verifier,
                        metadata_only,
                        supplied,
                    );
                };
                self.validate_root(
                    *work_id,
                    hellas_rpc::Retention::from(job.authorization.retention.should_retain()),
                    *retained_tree,
                    job.result.is_none(),
                )?;
                let applied = self.apply_result(
                    *work_id,
                    (result, *provider_signature),
                    transcript,
                    verifier,
                    metadata_only,
                    supplied,
                )?;
                Ok(self.record_root(*work_id, *retained_tree, applied))
            }
            ChannelRecord::PlaintextReleased { work_id } => self.apply_plaintext(*work_id),
            ChannelRecord::ResultWitnessed { signed } => {
                self.apply_result_witness(*signed, verifier)
            }
            ChannelRecord::ResultVerified { work_id } => {
                self.apply_verified(*work_id, metadata_only, supplied)
            }
            ChannelRecord::JobTerminated { work_id, outcome }
            | ChannelRecord::ReceiptRetained { work_id, outcome } => {
                let defer = matches!(record, ChannelRecord::ReceiptRetained { .. });
                if defer
                    && !matches!(outcome, TerminalOutcome::Certified { certificate, .. } if certificate.payer != self.side)
                {
                    return Err(ChannelStateError::Malformed);
                }
                let applied = self.apply_terminated(*work_id, outcome, verifier)?;
                if applied == Applied::Changed
                    && !defer
                    && let TerminalOutcome::Certified { certificate, .. } = outcome
                {
                    self.confirm_payments(certificate.payer);
                }
                if let Some(terminal) = self.book.terminals.get(work_id) {
                    if terminal.phase == JobPhase::HalfSigned {
                        self.funding.retained_roots.remove(work_id);
                    }
                    if !self.can_witness_terminal(&terminal.proposal.authorization) {
                        self.funding.result_witnesses.remove(work_id);
                    }
                }
                Ok(applied)
            }
            ChannelRecord::CloseIntent { validity } => {
                if self.close_intent() == Some(*validity) {
                    return Ok(Applied::Redundant);
                }
                if !validity.contains(hellas_kernel::BlockHeight::new(self.cursor().0))
                    || (self.close_intent().is_some()
                        && (self.close_prepared().is_some() || self.agreed_consent().is_some()))
                    || self.edge_consumed().is_some()
                {
                    return Err(ChannelStateError::Closing {
                        step: "recording close intent",
                    });
                }
                self.funding.close_intent = Some(*validity);
                self.funding.close_prepared = None;
                self.funding.agreed_consent = None;
                Ok(Applied::Changed)
            }
            ChannelRecord::AgreedConsent { consent } => {
                if self.agreed_consent() == Some(consent.as_ref()) {
                    return Ok(Applied::Redundant);
                }
                if self.edge_consumed().is_some()
                    || self.agreed_consent().is_some()
                    || self.close_intent() != Some(consent.validity)
                    || consent.side != self.side
                    || consent.contest != crate::work_close::agreed_facts(self)
                    || !consent.check(self.channel(), verifier)
                {
                    return Err(ChannelStateError::Malformed);
                }
                self.check_agreed_lanes(consent.lanes)?;
                self.check_drained()?;
                self.funding.agreed_consent = Some(consent.clone());
                Ok(Applied::Changed)
            }
            ChannelRecord::ClosePrepared { start } => self.apply_close_prepared(start, verifier),
            ChannelRecord::CloseResponded { answer } => {
                self.apply_close_responded(answer, verifier)
            }
            ChannelRecord::SettlementVerified(evidence) => self.apply_settlement(evidence),
            ChannelRecord::SettlementUnverifiable => self.apply_unverifiable_settlement(),
            ChannelRecord::EdgeConsumed { height, payload } => {
                self.apply_edge_consumed(*height, *payload)
            }
        }
    }

    fn check_pending(&self, pending: &Contest) -> Result<(), ChannelStateError> {
        if pending.edge != self.channel().edge()
            || Side::ALL.into_iter().any(|side| {
                pending.lanes[side.index()] > self.channel().payment_terms().side[side.index()].cap
            })
        {
            return Err(ChannelStateError::Malformed);
        }
        Ok(())
    }

    fn apply_anchored(
        &mut self,
        height: u64,
        payload: &[u8; 32],
        pending: Option<Contest>,
        recent: bool,
    ) -> Result<Applied, ChannelStateError> {
        let applied = self.anchoring(height, payload)?;
        if let Some(record) = pending {
            self.check_pending(&record)?;
        }
        if let Some(previous) = self.funding.pending {
            match pending {
                Some(next)
                    if next.start_id == previous.start_id
                        && next.start_height == previous.start_height
                        && next.kind == previous.kind
                        && next.claim == previous.claim
                        && Side::ALL.into_iter().all(|s| {
                            let i = s.index();
                            next.lanes[i] >= previous.lanes[i]
                                && (!previous.spoke[i] || next.spoke[i])
                                && (!previous.exit[i] || next.exit[i])
                                && (!previous.slashed[i] || next.slashed[i])
                        }) => {}
                None if self.funding.edge_consumed.is_some() => {}
                _ => return Err(ChannelStateError::Malformed),
            }
        }
        let payer = self.side.other();
        let advanced = height > self.cursor().0;
        self.funding.cursor = (height, *payload);
        let changed = self.funding.pending != pending;
        self.funding.pending = pending;
        if advanced && recent {
            self.confirm_payments(payer);
        }
        if advanced || changed {
            self.prune_terminals(height)?;
        }
        if pending.is_none() && self.funding.edge_consumed.is_some() {
            self.funding.close_responded = None;
        }
        Ok(if changed { Applied::Changed } else { applied })
    }

    fn prune_terminals(&mut self, height: u64) -> Result<(), ChannelStateError> {
        let banked = Side::ALL.map(|payer| self.banked_cumulative(payer));
        let mut expired = Vec::new();
        for (&id, terminal) in &self.book.terminals {
            let deadlines = self.channel().deadlines(&terminal.proposal.authorization)?;
            let evidence_through = deadlines
                .terminal
                .get()
                .saturating_add(self.channel().payment_terms().timing.evidence);
            if height <= evidence_through {
                if !self.can_witness_terminal(&terminal.proposal.authorization) {
                    self.funding.result_witnesses.remove(&id);
                }
                continue;
            }
            self.funding.result_witnesses.remove(&id);
            self.funding.retained_roots.remove(&id);
            if height <= deadlines.payment.get() {
                continue;
            }
            match &terminal.outcome {
                // Higher receipts must remain available for Raise or Agreed until covered.
                TerminalOutcome::Certified { certificate, .. }
                    if certificate.cumulative >= banked[certificate.payer.index()] =>
                {
                    continue;
                }
                TerminalOutcome::ReleasedUnpaid { payer, price, .. } => {
                    let loss = &mut self.funding.pruned_losses[payer.index()];
                    *loss = loss.saturating_add(*price);
                }
                _ => {}
            }
            expired.push(id);
        }
        for id in expired {
            self.book.terminals.remove(&id);
        }
        Ok(())
    }

    /// Whether a certified read at `height` may move this journal's
    /// cursor.
    ///
    /// Forward only, and to any later height: a certified read is a fact
    /// about the chain's state, so nothing between the cursor and it has
    /// to be replayed. The block already held is
    /// [`Applied::Redundant`], so a read of the same state again is the
    /// retry it is.
    ///
    /// # Errors
    ///
    /// [`ChannelStateError::CursorBehind`] for a lower height and
    /// [`ChannelStateError::CursorNotContiguous`] for the same height
    /// with another payload.
    pub(crate) fn anchoring(
        &self,
        height: u64,
        payload: &[u8; 32],
    ) -> Result<Applied, ChannelStateError> {
        let (held_height, held_payload) = self.funding.cursor;
        if (height, *payload) == (held_height, held_payload) {
            return Ok(Applied::Redundant);
        }
        if height < held_height {
            return Err(ChannelStateError::CursorBehind {
                held: held_height,
                actual: height,
            });
        }
        if height == held_height {
            return Err(ChannelStateError::CursorNotContiguous { height });
        }
        Ok(Applied::Changed)
    }

    fn apply_close_prepared<V: SigVerifier>(
        &mut self,
        start: &Move,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        if self.close_prepared() == Some(start) {
            return Ok(Applied::Redundant);
        }
        self.check_close_start(start, verifier)?;
        let ChannelAction::Start {
            validity,
            opener,
            own,
            owed,
            ..
        } = &start.action
        else {
            return Err(ChannelStateError::Malformed);
        };
        let received = self.highest_certificate(opener.other());
        if self.close_intent() != Some(*validity)
            || self.pending().is_some()
            || self.edge_consumed().is_some()
            || self.close_prepared().is_some()
            || *own != self.highest_signed_cumulative(*opener)
            || owed.as_ref().map(|s| s.cert) != received.map(|(c, _)| c)
        {
            return Err(ChannelStateError::Malformed);
        }
        self.check_drained()?;
        self.funding.close_prepared = Some(Box::new(start.clone()));
        Ok(Applied::Changed)
    }

    fn check_answer<V: SigVerifier>(
        &self,
        answer: &Move,
        verifier: &V,
    ) -> Result<(), ChannelStateError> {
        use hellas_kernel::{concede_digest, raise_digest, verify_party};
        let channel = self.channel();
        let n = channel.network();
        let e = channel.edge();
        let t = channel.payment_terms_hash();
        let (id, side, auth, digest) = match &answer.action {
            ChannelAction::Raise {
                start_id,
                side,
                cert,
                auth,
            } if cert.cert.payer == side.other()
                && cert.cert.edge == e
                && cert.cert.terms_hash == t
                && verify_party(
                    verifier,
                    &cert.auth,
                    channel.payment_terms().parties.get(cert.cert.payer),
                    cert.cert.digest(n),
                ) =>
            {
                (
                    *start_id,
                    *side,
                    auth,
                    raise_digest(n, e, t, *start_id, *side, &cert.cert),
                )
            }
            ChannelAction::Concede {
                start_id,
                side,
                auth,
            } => (
                *start_id,
                *side,
                auth,
                concede_digest(n, e, t, *start_id, *side),
            ),
            _ => return Err(ChannelStateError::Malformed),
        };
        if answer.edge != e
            || answer.terms.hash() != t
            || side != self.side
            || self.pending().is_none_or(|r| r.start_id != id)
            || !verify_party(
                verifier,
                auth,
                channel.payment_terms().parties.get(side),
                digest,
            )
        {
            return Err(ChannelStateError::Malformed);
        }
        Ok(())
    }

    fn apply_close_responded<V: SigVerifier>(
        &mut self,
        answer: &Move,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        if self.close_responded() == Some(answer) {
            return Ok(Applied::Redundant);
        }
        self.check_answer(answer, verifier)?;
        let record = self.pending().ok_or(ChannelStateError::Malformed)?;
        let incoming = self.side.other();
        let floor = record.lanes[incoming.index()];
        let highest = self.highest_signed_cumulative(incoming);
        let now = hellas_kernel::BlockHeight::new(self.cursor().0);
        let response = self.channel().payment_terms().timing.response;
        if !record.can_raise(now, response)
            || !match &answer.action {
                ChannelAction::Raise { cert, .. } => {
                    cert.cert.cumulative == highest && highest > floor
                }
                ChannelAction::Concede { .. } => {
                    record.turn(self.side, now, response) == hellas_kernel::TurnStatus::Open
                        && highest <= floor
                }
                _ => false,
            }
        {
            return Err(ChannelStateError::Malformed);
        }
        self.funding.close_responded = Some(Box::new(answer.clone()));
        Ok(Applied::Changed)
    }

    pub(crate) fn check_settlement(
        &self,
        evidence: &SettlementEvidence,
    ) -> Result<(), ChannelStateError> {
        if let Some(previous) = self.funding.settlement.as_deref() {
            return if matches!(previous, Settlement::Verified(previous) if previous == evidence) {
                Ok(())
            } else {
                Err(ChannelStateError::Conflict {
                    what: "finalized settlement",
                })
            };
        }
        if evidence.edge != self.channel().edge()
            || self.edge_consumed().is_some_and(|read| {
                evidence.height <= read.live_height
                    || evidence.height > read.height
                    || (evidence.height == read.height && evidence.payload != read.payload)
            })
            || evidence.payouts.len() > hellas_kernel::MAX_EDGE_OUTPUTS
            || Side::ALL.into_iter().any(|side| {
                evidence.lanes[side.index()] > self.channel().payment_terms().side[side.index()].cap
            })
        {
            return Err(ChannelStateError::Malformed);
        }
        if self.edge_consumed().is_none() || evidence.height >= self.cursor().0 {
            self.anchoring(evidence.height, &evidence.payload)?;
        }
        Ok(())
    }

    fn apply_settlement(
        &mut self,
        evidence: &SettlementEvidence,
    ) -> Result<Applied, ChannelStateError> {
        self.check_settlement(evidence)?;
        if self.is_settled() {
            return Ok(Applied::Redundant);
        }
        self.refuse_open_job("reconciling finalized settlement")?;
        if self.edge_consumed().is_none() {
            self.apply_edge_consumed(evidence.height, evidence.payload)?;
        }
        for (work, outcome) in self.receipt_outcomes(evidence) {
            if let TerminalOutcome::Certified { settlement, .. } = &mut self
                .book
                .terminals
                .get_mut(&work)
                .ok_or(ChannelStateError::Malformed)?
                .outcome
            {
                *settlement = Some(outcome);
            }
        }
        for payer in Side::ALL {
            let covered = self
                .highest_signed_cumulative(payer)
                .min(evidence.lanes[payer.index()]);
            self.ledger[payer.index()] =
                CreditLedger::restore(covered, self.ledger(payer).released_unpaid());
        }
        if evidence.height > self.cursor().0 {
            self.funding.cursor = (evidence.height, evidence.payload);
        }
        self.funding.pending = None;
        self.funding.close_responded = None;
        self.funding.settlement = Some(Box::new(Settlement::Verified(evidence.clone())));
        Ok(Applied::Changed)
    }

    /// Ends a consumed channel whose Close no source retains. Its receipts
    /// are settled, by an amount that cannot be known here.
    fn apply_unverifiable_settlement(&mut self) -> Result<Applied, ChannelStateError> {
        match self.funding.settlement.as_deref() {
            Some(Settlement::Unverifiable) => return Ok(Applied::Redundant),
            Some(Settlement::Verified(_)) => {
                return Err(ChannelStateError::Conflict {
                    what: "finalized settlement",
                });
            }
            None if self.edge_consumed().is_none() => {
                return Err(ChannelStateError::MissingSettlement);
            }
            None => {}
        }
        self.refuse_open_job("ending an unverifiable settlement")?;
        for job in self.book.terminals.values_mut() {
            if let TerminalOutcome::Certified { settlement, .. } = &mut job.outcome {
                *settlement = Some(ReceiptSettlement::Unverifiable);
            }
        }
        self.funding.pending = None;
        self.funding.close_responded = None;
        self.funding.settlement = Some(Box::new(Settlement::Unverifiable));
        Ok(Applied::Changed)
    }

    fn receipt_outcomes(&self, evidence: &SettlementEvidence) -> Vec<(Digest, ReceiptSettlement)> {
        self.book
            .terminals
            .values()
            .filter_map(|job| {
                let TerminalOutcome::Certified { certificate, .. } = &job.outcome else {
                    return None;
                };
                let price = job.proposal.authorization.price;
                let paid = evidence.lanes[certificate.payer.index()]
                    .saturating_sub(certificate.cumulative - price)
                    .min(price);
                let outcome = if paid == price {
                    ReceiptSettlement::Paid { amount: price }
                } else {
                    ReceiptSettlement::SettledShort {
                        paid,
                        shortfall: price - paid,
                    }
                };
                Some((job.work_id, outcome))
            })
            .collect()
    }

    /// Applied before the read that proved absence moves the cursor, so the
    /// cursor and contest are still the journal's last live read.
    fn apply_edge_consumed(
        &mut self,
        height: u64,
        payload: [u8; 32],
    ) -> Result<Applied, ChannelStateError> {
        if let Some(consumed) = self.funding.edge_consumed {
            return if (consumed.height, consumed.payload) == (height, payload) {
                Ok(Applied::Redundant)
            } else {
                Err(ChannelStateError::Conflict {
                    what: "this edge's close",
                })
            };
        }
        self.refuse_open_job("closing the edge")?;
        self.funding.edge_consumed = Some(EdgeConsumed {
            height,
            payload,
            live_height: self.funding.cursor.0,
            live_lanes: self.funding.pending.map_or([0; 2], |contest| contest.lanes),
        });
        self.funding.result_witnesses.clear();
        self.funding.retained_roots.clear();
        Ok(Applied::Changed)
    }

    fn refuse_open_job(&self, step: &'static str) -> Result<(), ChannelStateError> {
        match self.book.jobs.values().next() {
            Some(job) => Err(ChannelStateError::WrongPhase {
                step,
                phase: job.phase.name(),
            }),
            None => Ok(()),
        }
    }

    /// Checks one authorization and its inputs against the channel this
    /// journal is.
    ///
    /// One spelling, asked when the proposal arrives and again when a
    /// checkpoint carrying the open job is opened. The rest of the
    /// authorization's rules — the policy digest, the deadlines, the
    /// price against the finalized height — are `check_authorization`'s,
    /// and a second spelling of them here would be a second chance to
    /// spell them differently.
    fn check_job_anchor(&self, anchor: hellas_kernel::WorkAnchor) -> Result<(), ChannelStateError> {
        let height = anchor.height.get();
        let (cursor, payload) = self.cursor();
        if height < self.funding.origin_height
            || height > cursor
            || (height == cursor && anchor.payload.as_bytes() != &payload)
        {
            return Err(ChannelStateError::WrongChannel {
                field: "proposal anchor",
            });
        }
        Ok(())
    }

    fn check_authorization(
        &self,
        authorization: &WorkAuthorization,
        prepared_input: &[u8],
        replaying: bool,
    ) -> Result<Option<FetchSelection>, ChannelStateError> {
        if authorization.channel_id != self.funding.channel.id() {
            return Err(ChannelStateError::WrongChannel {
                field: "channel_id",
            });
        }
        self.check_job_anchor(authorization.anchor)?;
        self.funding.channel.deadlines(authorization)?;
        if replaying {
            return if prepared_input.is_empty() {
                Ok(None)
            } else {
                Err(ChannelStateError::Malformed)
            };
        }
        let input = PreparedInvocation::from_canonical_bytes(
            prepared_input,
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(PaidWorkError::from)?;
        Ok(
            crate::job::job_facts(&self.funding.channel, authorization, &input)?
                .1
                .fetch(),
        )
    }

    fn check_close_start<V: SigVerifier>(
        &self,
        start: &Move,
        verifier: &V,
    ) -> Result<(), ChannelStateError> {
        let ChannelAction::Start {
            opener,
            own,
            owed,
            validity,
            auth,
        } = &start.action
        else {
            return Err(ChannelStateError::Malformed);
        };
        let channel = self.channel();
        let t = channel.payment_terms_hash();
        let e = channel.edge();
        let n = channel.network();
        let parties = channel.payment_terms().parties;
        if start.edge != e
            || start.terms.hash() != t
            || *opener != self.side
            || owed.as_ref().is_some_and(|s| {
                s.cert.edge != e
                    || s.cert.terms_hash != t
                    || s.cert.payer != opener.other()
                    || !hellas_kernel::verify_party(
                        verifier,
                        &s.auth,
                        parties.get(s.cert.payer),
                        s.cert.digest(n),
                    )
            })
        {
            return Err(ChannelStateError::Malformed);
        }
        let digest = hellas_kernel::start_digest(
            n,
            e,
            t,
            *opener,
            *own,
            owed.as_ref().map(|s| &s.cert),
            *validity,
        );
        if !hellas_kernel::verify_party(verifier, auth, parties.get(*opener), digest) {
            return Err(ChannelStateError::Malformed);
        }
        Ok(())
    }

    fn apply_proposed<V: SigVerifier>(
        &mut self,
        authorization: &WorkAuthorization,
        client_signature: Sig,
        prepared_input: &bytes::Bytes,
        selection: Option<FetchSelection>,
        verifier: &V,
        metadata_only: bool,
    ) -> Result<Applied, ChannelStateError> {
        let work_id = work_id(&self.funding.channel, authorization);
        if let Some(job) = self.book.jobs.get(&work_id) {
            if job.authorization == *authorization
                && job.client_signature == client_signature
                && (job.prepared_input == prepared_input || job.prepared_input.is_empty())
            {
                if job.prepared_input.is_empty() && !metadata_only {
                    self.check_authorization(authorization, prepared_input, false)?;
                }
                return Ok(Applied::Redundant);
            }
            return Err(ChannelStateError::WrongPhase {
                step: "proposing a job",
                phase: job.phase.name(),
            });
        }
        self.book.refuse_if_terminated(work_id, "proposing a job")?;
        // A closing channel takes no new work. The close is built from
        // what is held now, so a job admitted after it would be a job
        // whose payment no close could carry.
        self.refuse_if_closing("proposing a job")?;

        let checked = self.check_authorization(authorization, prepared_input, metadata_only)?;
        let selection = if metadata_only { selection } else { checked };
        check_selection(authorization, selection)?;
        if !verifier.verify_sig(
            client_signature,
            self.channel().signer(authorization.worker.other()),
            self.channel()
                .job_consent(work_id, authorization.worker.other()),
        ) {
            return Err(ChannelStateError::BadSignature {
                slot: "authorization",
                party: "the client",
            });
        }

        // Funded capacity binds both parties: a job beyond it is one no
        // payment can carry. Compute credit is the provider's exposure and
        // only the provider's: the client is the party that would default
        // on it. Every open job holds its price against both until its
        // terminal, so concurrent jobs cannot over-commit either.
        self.check_capacity(authorization.worker.other(), authorization.price)?;
        if self.side == authorization.worker {
            self.check_compute_limit(authorization.worker.other(), authorization.price)?;
        }

        self.book.propose(
            JobState {
                authorization: *authorization,
                work_id,
                selection,
                prepared_input: prepared_input.clone(),
                client_signature,
                provider_signature: None,
                phase: JobPhase::HalfSigned,
                result: None,
                transcript: bytes::Bytes::new(),
            },
            self.job_role(authorization.worker),
        )
    }

    fn apply_accepted<V: SigVerifier>(
        &mut self,
        work_id: Digest,
        provider_signature: Sig,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        let job = self.book.open_job(work_id, "co-signing a job")?;
        if job.provider_signature == Some(provider_signature) {
            return Ok(Applied::Redundant);
        }
        if job.phase != JobPhase::HalfSigned {
            return Err(ChannelStateError::WrongPhase {
                step: "co-signing a job",
                phase: job.phase.name(),
            });
        }
        let (height, _) = self.funding.cursor;
        let acceptance = self
            .funding
            .channel
            .deadlines(&job.authorization)?
            .acceptance
            .get();
        // The provider must journal its signature before the deadline. The
        // client may recover that already released signature after a lost
        // response; recording evidence does not authorize new provider work.
        if self.side == job.authorization.worker && height > acceptance {
            return Err(ChannelStateError::AcceptanceLate {
                now: FinalizedHeight(height).diagnostic(),
                deadline: FinalizedHeight(acceptance).diagnostic(),
            });
        }
        if !verifier.verify_sig(
            provider_signature,
            self.channel().signer(job.authorization.worker),
            self.channel()
                .job_consent(job.work_id, job.authorization.worker),
        ) {
            return Err(ChannelStateError::BadSignature {
                slot: "authorization",
                party: "the provider",
            });
        }
        self.book.accept(work_id, provider_signature)
    }

    fn apply_running(&mut self, work_id: Digest) -> Result<Applied, ChannelStateError> {
        self.require_role(work_id, "a running marker", Role::Provider)?;
        let job = self.book.open_job(work_id, "a running marker")?;
        let dispatch = self
            .funding
            .channel
            .deadlines(&job.authorization)?
            .dispatch
            .get();
        self.book.run(
            work_id,
            FinalizedHeight(self.funding.cursor.0),
            FinalizedHeight(dispatch),
        )
    }

    /// Records the provider's signed result and the transcript it
    /// summarises.
    ///
    /// The rule that makes this more than a signature check is the
    /// authenticated check below: [`crate::job::paid_terminal_result`] is handed the stored
    /// events and this job's own authorization, and what it builds must
    /// be the result byte for byte. That establishes, on commit and on
    /// every replay, that the events are one verified signed chain for
    /// the request both parties authorized, under the key this channel
    /// calls the provider, and that both digests in the result are that
    /// chain's own.
    ///
    /// It subsumes a separate `result.work_id == job.work_id` check,
    /// which is why there is not one: the work id is a field of what is
    /// rebuilt, so a result naming another job cannot equal it.
    fn apply_result<V: SigVerifier>(
        &mut self,
        work_id: Digest,
        signed: (&WorkResult, Sig),
        transcript: &bytes::Bytes,
        verifier: &V,
        metadata_only: bool,
        supplied: Option<&PreparedInvocation>,
    ) -> Result<Applied, ChannelStateError> {
        let (result, provider_signature) = signed;
        let job = self.book.open_job(work_id, "recording a result")?;
        if let Some((held, signature)) = &job.result {
            if held == result && *signature == provider_signature && job.transcript == transcript {
                return Ok(Applied::Redundant);
            }
            if self.side != job.authorization.worker
                && !metadata_only
                && held == result
                && *signature == provider_signature
                && job.transcript.is_empty()
            {
                self.check_result_payload(&job, result, transcript, false, supplied)?;
                self.book
                    .jobs
                    .get_mut(&work_id)
                    .ok_or(ChannelStateError::Malformed)?
                    .transcript = transcript.clone();
                return Ok(Applied::Changed);
            }
            return Err(ChannelStateError::Conflict {
                what: "this job's result",
            });
        }
        // A running marker proves only that the backend may have been
        // invoked. If this process did not make that invocation, no
        // result it could produce now is evidence about it.
        if self.book.indeterminate.contains(&work_id) {
            return Err(ChannelStateError::Indeterminate);
        }
        // The provider may only record a result for an invocation it
        // marked; the client never sees that marker, and records the
        // result it was sent against the job it accepted.
        let expected = match self.job_role(job.authorization.worker) {
            Role::Provider => JobPhase::Running,
            Role::Client => JobPhase::Accepted,
        };
        if job.phase != expected
            && !(self.side == job.authorization.worker && job.phase == JobPhase::Streaming)
        {
            return Err(ChannelStateError::WrongPhase {
                step: "recording a result",
                phase: job.phase.name(),
            });
        }

        // A result is owed by a height, and both roles are bounded by
        // it. The height is this journal's own cursor, so what it
        // measures is when this endpoint had *processed* a block, not
        // when a peer said one existed; how fresh that cursor is stays
        // the caller's, in the sense `ReadyChannel` already documents.
        //
        // The provider is bounded here for the reason the client is,
        // read from the other side: a result recorded past the terminal
        // deadline is one the client's own journal will refuse a
        // receipt for, so it can never be paid for — and recording it
        // anyway would make it a result the ending ledger charges this
        // client for. Late compute is the provider's own loss, and this
        // is where that is decided.
        let (height, _) = self.funding.cursor;
        let deadline = self
            .funding
            .channel
            .deadlines(&job.authorization)?
            .terminal
            .get();
        if height > deadline {
            return Err(ChannelStateError::ReceiptLate { height, deadline });
        }

        self.check_result_payload(&job, result, transcript, metadata_only, supplied)?;
        if !verifier.verify_sig(
            provider_signature,
            self.channel().signer(job.authorization.worker),
            signing_hash(result_digest(&self.funding.channel, result)),
        ) {
            return Err(ChannelStateError::BadSignature {
                slot: "result",
                party: "the provider",
            });
        }
        self.book
            .record_result(work_id, *result, provider_signature, transcript.clone())
    }
    /// Full verification precedes a new durable verification decision. Replay
    /// keeps the prior decision without requiring ephemeral bodies to survive.
    fn apply_verified(
        &mut self,
        work_id: Digest,
        replaying: bool,
        supplied: Option<&PreparedInvocation>,
    ) -> Result<Applied, ChannelStateError> {
        self.require_role(work_id, "recording a verified result", Role::Client)?;
        let job = self.book.open_job(work_id, "recording a verified result")?;
        let Some((result, _)) = &job.result else {
            return Err(ChannelStateError::WrongPhase {
                step: "recording a verified result",
                phase: job.phase.name(),
            });
        };
        if result.outcome != WorkResultOutcome::Finished {
            return Err(ChannelStateError::WrongChannel {
                field: "verified failed result",
            });
        }
        if job.phase == JobPhase::Verified {
            return Ok(Applied::Redundant);
        }
        if !replaying {
            self.check_result_payload(&job, result, &job.transcript, false, supplied)?;
        }
        self.book.mark_verified(work_id)
    }

    /// Returns evidence retained until the stake filing cutoff.
    #[must_use]
    pub fn violation(&self, against: Side) -> Option<&WorkViolation> {
        self.funding.violation[against.index()].as_deref()
    }

    fn valid_violation<V: SigVerifier>(&self, evidence: &WorkViolation, verifier: &V) -> bool {
        self.channel().payment_terms().side[evidence.authorization.worker.index()]
            .penalty
            .violation
            > 0
            && evidence
                .verify(
                    verifier,
                    self.network(),
                    self.channel().id(),
                    self.channel().payment_terms().parties,
                )
                .is_ok()
    }

    fn can_witness_terminal(&self, auth: &WorkAuthorization) -> bool {
        self.edge_consumed().is_none()
            && self.channel().deadlines(auth).is_ok_and(|d| {
                self.cursor().0
                    <= d.terminal
                        .get()
                        .saturating_add(self.channel().payment_terms().timing.evidence)
            })
            && self
                .pending()
                .is_none_or(|record| self.contest_job_eligible(auth, &record))
    }

    fn contest_job_eligible(&self, authorization: &WorkAuthorization, record: &Contest) -> bool {
        let worker = authorization.worker;
        worker != self.side
            && self.channel().payment_terms().side[worker.index()]
                .penalty
                .violation
                > 0
            && (self.funding.origin_height..record.start_height)
                .contains(&authorization.anchor.height.get())
    }
    fn signed_job(job: &JobState) -> Option<(WorkAuthorization, [Sig; 2])> {
        let worker = job.provider_signature?;
        let payer = job.client_signature;
        Some((
            job.authorization,
            match job.authorization.worker {
                Side::A => [worker, payer],
                Side::B => [payer, worker],
            },
        ))
    }
    fn check_result_witness<V: SigVerifier>(
        &self,
        signed: &SignedWorkResult,
        verifier: &V,
    ) -> Result<(WorkAuthorization, [Sig; 2]), ChannelStateError> {
        let work = signed.result.work_id;
        let job = self
            .book
            .jobs
            .get(&work)
            .and_then(Self::signed_job)
            .or_else(|| {
                let proposal = &self.book.terminals.get(&work)?.proposal;
                let auth = proposal.authorization;
                let worker = proposal.worker_signature?;
                Some((
                    auth,
                    match auth.worker {
                        Side::A => [worker, proposal.payer_signature],
                        Side::B => [proposal.payer_signature, worker],
                    },
                ))
            })
            .ok_or(ChannelStateError::Malformed)?;
        let worker = job.0.worker;
        if worker == self.side
            || self.channel().payment_terms().side[worker.index()]
                .penalty
                .violation
                == 0
        {
            return Err(ChannelStateError::WrongChannel {
                field: "result evidence",
            });
        }
        if !verifier.verify_sig(
            signed.signature,
            self.channel().signer(worker),
            signing_hash(result_digest(self.channel(), &signed.result)),
        ) {
            return Err(ChannelStateError::BadSignature {
                slot: "result evidence",
                party: "the provider",
            });
        }
        Ok(job)
    }

    fn apply_result_witness<V: SigVerifier>(
        &mut self,
        signed: SignedWorkResult,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        let (authorization, signatures) = self.check_result_witness(&signed, verifier)?;
        let work = signed.result.work_id;
        if self.book.terminals.contains_key(&work) && !self.can_witness_terminal(&authorization) {
            return Err(ChannelStateError::Malformed);
        }
        if self.violation(authorization.worker).is_some() {
            return Ok(Applied::Redundant);
        }
        let earlier = self.funding.result_witnesses.get(&work);
        let kind = if signed.result.violates(&authorization) {
            hellas_kernel::WorkViolationKind::TermsViolation
        } else if let Some(earlier) = earlier {
            if earlier.result == signed.result {
                return Ok(Applied::Redundant);
            }
            hellas_kernel::WorkViolationKind::Equivocation(*earlier)
        } else {
            self.funding.result_witnesses.insert(work, signed);
            return Ok(Applied::Changed);
        };
        let evidence = WorkViolation {
            authorization,
            signatures,
            first: signed,
            kind,
        };
        if !self.valid_violation(&evidence, verifier) {
            return Err(ChannelStateError::Malformed);
        }
        self.funding.violation[authorization.worker.index()] = Some(Box::new(evidence));
        Ok(Applied::Changed)
    }

    /// A worker can still receive a signed certificate for a released result
    /// while the edge is live, including after reopening a contested journal.
    pub(crate) fn awaiting_contest_receipt(&self, job: &JobState) -> bool {
        self.pending().is_some()
            && self.edge_consumed().is_none()
            && job.authorization().worker == self.side
            && job.phase() == JobPhase::Delivered
            && job.result().is_some()
    }

    /// The local unpaid-release terminal for a job whose payment deadline a timely
    /// observation at `height` passed, if it owes payment: its payable
    /// result was released, and no close superseded the deadline.
    pub(crate) fn released_unpaid_at(
        &self,
        job: &JobState,
        height: u64,
        payload: [u8; 32],
    ) -> Option<TerminalOutcome> {
        let (result, _) = job.result.as_ref()?;
        (self.side == job.authorization.worker
            && !self.is_closing()
            && job.phase == JobPhase::Delivered
            && result.outcome == WorkResultOutcome::Finished
            && !result.violates(&job.authorization))
        .then_some(TerminalOutcome::ReleasedUnpaid {
            payer: job.authorization.worker.other(),
            height,
            payload,
            price: job.authorization.price,
        })
    }

    fn apply_plaintext(&mut self, work_id: Digest) -> Result<Applied, ChannelStateError> {
        self.require_role(work_id, "releasing plaintext", Role::Provider)?;
        let job = self.book.open_job(work_id, "releasing plaintext")?;
        if job.phase.delivered() {
            return Ok(Applied::Redundant);
        }
        if !matches!(job.phase, JobPhase::Ready | JobPhase::Running) {
            return Err(ChannelStateError::WrongPhase {
                step: "releasing plaintext",
                phase: job.phase.name(),
            });
        }
        self.check_delivery_limit(job.authorization.worker.other(), job.authorization.price)?;
        self.book.release(work_id)
    }

    /// Records the permanent terminal for the named job.
    ///
    /// One function for all five outcomes, because they are one decision:
    /// each job ends once, and the record that ends it is the
    /// only thing that ever fills the terminal. [`TerminalOutcome::Certified`]
    /// is the join with consensus — the certificate is money, the binding
    /// is what the money bought — and the other four are the ways a job
    /// stops without one.
    fn apply_terminated<V: SigVerifier>(
        &mut self,
        work_id: Digest,
        outcome: &TerminalOutcome,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        // The terminal already written, offered again. This is the crash
        // between writing it and acting on it: the job is closed, and
        // re-committing the same outcome must be the retry it is rather
        // than a second job's terminal or a step a closed job cannot
        // take. Answered before the open-job rule below for that reason.
        if let Some(held) = self.book.terminals.get(&work_id) {
            if held.outcome == *outcome {
                return Ok(Applied::Redundant);
            }
            return Err(ChannelStateError::Terminated {
                step: "terminating the job",
                outcome: held.outcome.name(),
            });
        }
        if matches!(outcome, TerminalOutcome::Certified { .. })
            && !self.book.jobs.contains_key(&work_id)
        {
            return Err(ChannelStateError::WrongChannel {
                field: "binding work_id",
            });
        }
        if matches!(
            outcome,
            TerminalOutcome::Certified {
                settlement: Some(_),
                ..
            }
        ) {
            return Err(ChannelStateError::Malformed);
        }
        let job = self.book.open_job(work_id, "terminating the job")?;
        match outcome {
            TerminalOutcome::Certified {
                settlement: _,
                signed_result,
                certificate,
                binding,
                binding_signature,
                certificate_signature,
            } => self.terminate_certified(
                &job,
                signed_result,
                certificate,
                binding,
                *binding_signature,
                *certificate_signature,
                verifier,
            ),
            TerminalOutcome::Rejected {
                result_digest: named,
                ..
            } => {
                self.require_role(work_id, "refuting a result", Role::Client)?;
                if job.phase != JobPhase::Ready {
                    return Err(ChannelStateError::WrongPhase {
                        step: "refuting a result",
                        phase: job.phase.name(),
                    });
                }
                let Some((result, _)) = &job.result else {
                    return Err(ChannelStateError::WrongPhase {
                        step: "refuting a result",
                        phase: job.phase.name(),
                    });
                };
                // Rejection evidence identifies the provider-signed result
                // already authenticated by delivery.
                if named.as_bytes() != result_digest(&self.funding.channel, result).as_bytes() {
                    return Err(ChannelStateError::WrongChannel {
                        field: "rejected result_digest",
                    });
                }
                self.rest_unpaid(&job, outcome.clone())?;
                Ok(Applied::Changed)
            }
            TerminalOutcome::ReleasedUnpaid {
                payer: _,
                height,
                payload,
                price,
            } => {
                self.anchoring(*height, payload)?;
                let payment = self.channel().deadlines(&job.authorization)?.payment.get();
                if *height <= payment
                    || self.released_unpaid_at(&job, *height, *payload).as_ref() != Some(outcome)
                {
                    return Err(ChannelStateError::WrongChannel {
                        field: "released unpaid result",
                    });
                }
                self.ledger[job.authorization.worker.other().index()].charge_unpaid_release(*price);
                self.rest_unpaid(&job, outcome.clone())?;
                Ok(Applied::Changed)
            }
            TerminalOutcome::Expired { .. }
            | TerminalOutcome::Failed { .. }
            | TerminalOutcome::Indeterminate => {
                self.rest_unpaid(&job, outcome.clone())?;
                Ok(Applied::Changed)
            }
        }
    }

    /// Removes the open reservation at an unpaid terminal.
    fn rest_unpaid(
        &mut self,
        job: &JobState,
        outcome: TerminalOutcome,
    ) -> Result<(), ChannelStateError> {
        if job.authorization.worker.other() == self.side {
            let deadline = self.channel().deadlines(&job.authorization)?.payment.get();
            self.funding.unpaid_through = self.funding.unpaid_through.max(deadline);
        }
        self.book.rest_at(JobTerminal {
            proposal: job.into(),
            work_id: job.work_id,
            phase: job.phase,
            outcome,
        });
        Ok(())
    }

    /// Credits one client payment and rests the job at a certified
    /// terminal.
    #[expect(
        clippy::too_many_arguments,
        reason = "The receipt, payment binding and certificate are checked together."
    )]
    fn terminate_certified<V: SigVerifier>(
        &mut self,
        job: &JobState,
        signed_result: &(WorkResult, Sig),
        certificate: &LaneCert,
        binding: &PaymentBindingV1,
        binding_signature: Sig,
        certificate_signature: Sig,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        // A provider credits only output it released. A client must durably
        // verify the complete signed invocation result before issuing payment.
        if job.authorization.worker.other() == self.side && self.signatures_frozen() {
            return Err(ChannelStateError::Closing {
                step: "certifying a job",
            });
        }
        let payable = match self.job_role(job.authorization.worker) {
            Role::Provider => job.phase == JobPhase::Delivered,
            Role::Client => job.phase == JobPhase::Verified,
        };
        if !payable {
            return Err(ChannelStateError::WrongPhase {
                step: "crediting a payment",
                phase: job.phase.name(),
            });
        }
        let Some((result, result_signature)) = job.result else {
            // Unreachable: both phases above are phases a result was
            // recorded to reach. It is a refusal rather than an `expect`
            // because nothing here panics on stored state.
            return Err(ChannelStateError::WrongPhase {
                step: "crediting a payment",
                phase: job.phase.name(),
            });
        };

        if signed_result != &(result, result_signature) {
            return Err(ChannelStateError::WrongChannel {
                field: "certified receipt",
            });
        }
        // A client pays by the height it signed to pay by, and this is
        // the last step where refusing costs it nothing. Past that height
        // the provider may end the job as expired and bear its cost
        // itself; a certificate signed afterwards is money the provider
        // can still close on. The provider is not bounded here: what
        // stops it crediting a late payment is that the job's terminal
        // is the only step left, and whichever terminal reaches the disk
        // first is the one that happened.
        if self.side != job.authorization.worker {
            let (height, _) = self.funding.cursor;
            let deadline = self
                .funding
                .channel
                .deadlines(&job.authorization)?
                .payment
                .get();
            if height > deadline {
                return Err(ChannelStateError::PaymentLate { height, deadline });
            }
        }
        for (slot, signature, hash) in [
            (
                "binding",
                binding_signature,
                signing_hash(payment_binding_digest(&self.funding.channel, binding)),
            ),
            (
                "certificate",
                certificate_signature,
                certificate.digest(self.network()),
            ),
        ] {
            if !verifier.verify_sig(
                signature,
                self.channel().signer(job.authorization.worker.other()),
                hash,
            ) {
                return Err(ChannelStateError::BadSignature {
                    slot,
                    party: "the client",
                });
            }
        }

        // The rule that joins the private evidence to the one number
        // consensus sees. It runs here, on commit and on replay both,
        // over the job this journal itself recorded.
        let payer = job.authorization.worker.other();
        crate::model::work::validate_payment(
            &self.funding.channel,
            self.highest_signed_cumulative(payer),
            &job.authorization,
            &result,
            binding,
            certificate,
        )?;

        self.book.rest_at(JobTerminal {
            proposal: job.into(),
            work_id: job.work_id,
            phase: job.phase,
            outcome: TerminalOutcome::Certified {
                settlement: None,
                signed_result: Box::new(*signed_result),
                certificate: *certificate,
                binding: Box::new(*binding),
                binding_signature,
                certificate_signature,
            },
        });
        self.funding.highest_signed[payer.index()] = certificate.cumulative;
        Ok(Applied::Changed)
    }

    /// Reserves this job's price against the edge's funded
    /// capacity. A payment moves an open job's reservation into the
    /// credited total; an expiry releases it.
    pub(crate) fn check_capacity(&self, payer: Side, price: u64) -> Result<(), ChannelStateError> {
        reserve(
            "capacity",
            self.highest_signed_cumulative(payer),
            self.reserved(payer, |_| true),
            price,
            self.channel().payment_terms().side[payer.index()].cap,
        )
    }

    fn check_compute_limit(&self, payer: Side, price: u64) -> Result<(), ChannelStateError> {
        let limit = self
            .channel()
            .channel_policy()
            .for_payer(payer)
            .compute_credit_limit;
        reserve(
            "compute",
            self.ledger(payer).released_unpaid(),
            self.reserved(payer, |_| true),
            price,
            limit,
        )
    }

    fn check_delivery_limit(&self, payer: Side, price: u64) -> Result<(), ChannelStateError> {
        let limit = self
            .channel()
            .channel_policy()
            .for_payer(payer)
            .delivery_credit_limit;
        reserve(
            "delivery",
            self.ledger(payer).released_unpaid(),
            self.reserved(payer, |job| job.phase.delivered()),
            price,
            limit,
        )
    }

    fn reserved(&self, payer: Side, held: impl Fn(&JobState) -> bool) -> u64 {
        self.book
            .jobs
            .values()
            .filter(|job| job.authorization.worker.other() == payer && held(job))
            .map(|job| job.authorization.price)
            .sum()
    }
}

/// Refuses `price` when it would take `used` plus `reserved` past `limit`.
fn reserve(
    ledger: &'static str,
    used: u64,
    reserved: u64,
    price: u64,
    limit: u64,
) -> Result<(), ChannelStateError> {
    if price > limit.saturating_sub(used).saturating_sub(reserved) {
        return Err(ChannelStateError::OverCredit {
            ledger,
            used,
            reserved,
            price,
            limit,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::channel as fixture;
    use hellas_rpc::protocol::invocation::output::{FailureReason, InvocationOutput, Outcome};

    #[tokio::test]
    async fn signed_failed_receipts_remain_unpayable_after_metadata_rotation_and_replay() {
        let root = tempfile::tempdir().unwrap();
        let ready = fixture::ready();
        let mut store =
            fixture::store_at(root.path(), &ready, hellas_kernel::Side::A, fixture::CURSOR).await;
        let id = fixture::accept(&mut [&mut store]).await;
        let authorization = *store.state().job_by_id(id).unwrap().authorization();
        let input = fixture::bundle(1);
        let events = InvocationOutput {
            outcome: Outcome::Failed(FailureReason::Execution),
            artifacts: vec![],
            metadata: hellas_rpc::JsonBytes(vec![]),
        }
        .sign(&input.request, &fixture::provider_producer(), 1024)
        .unwrap();
        let result = crate::job::paid_terminal_result(
            ready.channel(),
            &authorization,
            ready.invocation_policy(),
            &input,
            &events,
        )
        .unwrap();
        store
            .commit(
                ChannelRecord::JobResult {
                    work_id: id,
                    result,
                    provider_signature: fixture::provider()
                        .sign(signing_hash(result_digest(ready.channel(), &result))),
                    transcript: crate::model::work::encode_transcript(&events)
                        .unwrap()
                        .into(),
                    retained_tree: None,
                },
                &hellas_kernel::Secp256k1Verifier::new(),
            )
            .await
            .unwrap();
        store.rotate().await.unwrap();
        store.content_store().close().await;
        drop(store);
        let mut store =
            fixture::store_at(root.path(), &ready, hellas_kernel::Side::A, fixture::CURSOR).await;
        assert_eq!(
            store
                .state()
                .job_by_id(id)
                .unwrap()
                .result()
                .unwrap()
                .0
                .outcome,
            WorkResultOutcome::Failed
        );
        let before = store.len();
        assert!(
            store
                .commit(
                    ChannelRecord::ResultVerified { work_id: id },
                    &hellas_kernel::Secp256k1Verifier::new()
                )
                .await
                .is_err()
        );
        assert_eq!(store.len(), before);
        let mut forged = store.state().clone();
        forged.book.jobs.get_mut(&id).unwrap().phase = JobPhase::Verified;
        assert!(
            Channel::from_checkpoint(
                &forged.checkpoint_for_storage(),
                ready.channel().clone(),
                hellas_kernel::Side::A,
                &hellas_kernel::Secp256k1Verifier::new()
            )
            .is_err()
        );
        let mut endpoint = fixture::endpoint(ready, store, fixture::client()).unwrap();
        let now = crate::test_support::current();
        assert!(endpoint.pay(id, now).await.is_err());
        assert_eq!(
            endpoint
                .state()
                .ledger(hellas_kernel::Side::A)
                .credited_cumulative(),
            0
        );
        assert!(endpoint.state().payment(id).is_none());
    }
    #[tokio::test]
    async fn checkpoint_rejects_a_witness_for_a_different_job() {
        let checked = fixture::checked_job().await;
        let mut state = checked.client.state().clone();
        let ready = checked.ready;
        let verifier = hellas_kernel::Secp256k1Verifier::new();
        let restore = |state: &Channel| {
            Channel::from_checkpoint(
                &state.checkpoint_for_storage(),
                ready.channel().clone(),
                hellas_kernel::Side::A,
                &verifier,
            )
        };
        assert!(restore(&state).is_ok());

        let signed = state.funding.result_witnesses.get_mut(&checked.id).unwrap();
        signed.result.work_id = Digest::from_bytes([0xd7; 32]);
        signed.signature =
            fixture::provider().sign(signing_hash(result_digest(ready.channel(), &signed.result)));

        assert!(matches!(restore(&state), Err(ChannelStateError::Malformed)));
    }

    #[tokio::test]
    async fn certified_checkpoint_rechecks_the_provider_signed_success_receipt() {
        let checked = fixture::checked_job().await;
        let mut endpoint = checked.client;
        let now = crate::test_support::current();
        endpoint.pay(checked.id, now).await.unwrap();
        let ready = checked.ready;
        let mut state = endpoint.state().clone();
        let input = fixture::bundle(1);
        let authorization = fixture::authorization();
        let events = InvocationOutput {
            outcome: Outcome::Failed(FailureReason::Execution),
            artifacts: vec![],
            metadata: hellas_rpc::JsonBytes(vec![]),
        }
        .sign(&input.request, &fixture::provider_producer(), 1024)
        .unwrap();
        let failed = crate::job::paid_terminal_result(
            ready.channel(),
            &authorization,
            ready.invocation_policy(),
            &input,
            &events,
        )
        .unwrap();
        let TerminalOutcome::Certified {
            signed_result,
            binding,
            binding_signature,
            ..
        } = &mut state.book.terminals.get_mut(&checked.id).unwrap().outcome
        else {
            panic!("certified terminal");
        };
        **signed_result = (
            failed,
            fixture::provider().sign(signing_hash(result_digest(ready.channel(), &failed))),
        );
        binding.result_digest = result_digest(ready.channel(), &failed);
        *binding_signature = fixture::client().sign(signing_hash(payment_binding_digest(
            ready.channel(),
            binding,
        )));
        assert!(
            Channel::from_checkpoint(
                &state.checkpoint_for_storage(),
                ready.channel().clone(),
                hellas_kernel::Side::A,
                &hellas_kernel::Secp256k1Verifier::new()
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod retained_tests {
    use super::*;
    use crate::test_support::channel as fixture;
    use hellas_rpc::protocol::invocation::output::{FailureReason, InvocationOutput, Outcome};

    fn setup(role: hellas_kernel::Side) -> (Channel, WorkAuthorization, Vec<u8>, ContentRef) {
        let ready = fixture::ready();
        let state = Channel::new(ready.channel().clone(), role, fixture::origin());
        let mut authorization = fixture::authorization();
        authorization.anchor = fixture::anchor_at(0);
        let bytes = fixture::bundle(fixture::NONCE).canonical_bytes().unwrap();
        let closure = crate::job::content_closure(
            &fixture::work_policy(),
            &fixture::manifest(),
            &fixture::environment().canonical_bytes().unwrap(),
            crate::model::work::rpc_content(authorization.input_content),
        )
        .unwrap();
        let tree = crate::content::job_tree(&closure, None).unwrap().root;
        (state, authorization, bytes, tree)
    }
    #[test]
    fn retained_root_survives_result_terminal_and_bodyless_checkpoint_then_finalized_close_releases_it()
     {
        for role in [hellas_kernel::Side::B, hellas_kernel::Side::A] {
            let (mut state, authorization, input, root) = setup(role);
            let verifier = hellas_kernel::Secp256k1Verifier::new();
            let id = work_id(state.channel(), &authorization);
            let proposed = ChannelRecord::JobProposed {
                selection: None,
                authorization,
                client_signature: fixture::client()
                    .sign(fixture::job_consent(id, hellas_kernel::Side::A)),
                prepared_input: input.into(),
                retained_tree: (role == hellas_kernel::Side::A).then_some(root),
            };
            let accepted = ChannelRecord::JobAccepted {
                work_id: id,
                provider_signature: fixture::provider()
                    .sign(fixture::job_consent(id, hellas_kernel::Side::B)),
                retained_tree: Some(root),
            };
            state.apply(&proposed, &verifier, false).unwrap();
            state.apply(&accepted, &verifier, false).unwrap();
            if role == hellas_kernel::Side::B {
                state
                    .apply(&ChannelRecord::JobRunning { work_id: id }, &verifier, false)
                    .unwrap();
            }
            let input = fixture::bundle(fixture::NONCE);
            let events = InvocationOutput {
                outcome: Outcome::Failed(FailureReason::Execution),
                artifacts: vec![],
                metadata: hellas_rpc::JsonBytes(vec![]),
            }
            .sign(&input.request, &fixture::provider_producer(), 1024)
            .unwrap();
            let result = crate::job::paid_terminal_result(
                state.channel(),
                &authorization,
                &fixture::work_policy(),
                &input,
                &events,
            )
            .unwrap();
            let transcript = crate::model::work::encode_transcript(&events).unwrap();
            let closure = crate::job::content_closure(
                &fixture::work_policy(),
                &fixture::manifest(),
                &fixture::environment().canonical_bytes().unwrap(),
                crate::model::work::rpc_content(authorization.input_content),
            )
            .unwrap();
            let finished =
                crate::content::job_tree(&closure, Some(ContentRef::for_bytes(&transcript)))
                    .unwrap()
                    .root;
            let record = ChannelRecord::JobResult {
                work_id: id,
                result,
                provider_signature: fixture::provider()
                    .sign(signing_hash(result_digest(state.channel(), &result))),
                transcript: transcript.into(),
                retained_tree: Some(finished),
            };
            let durable = ChannelRecord::decode(&record.encode_for_storage()).unwrap();
            assert!(
                matches!(durable, ChannelRecord::JobResult { retained_tree: Some(tree), ref transcript, .. } if tree == finished && transcript.is_empty())
            );
            state.apply(&record, &verifier, false).unwrap();
            assert_eq!(
                state.apply(&accepted, &verifier, false).unwrap(),
                Applied::Redundant
            );
            if role == hellas_kernel::Side::A {
                assert_eq!(
                    state.apply(&proposed, &verifier, false).unwrap(),
                    Applied::Redundant
                );
            }
            assert_eq!(state.retained_roots().get(&id), Some(&finished));
            let mut conflicting_result = record.clone();
            if let ChannelRecord::JobResult { retained_tree, .. } = &mut conflicting_result {
                *retained_tree = Some(root);
            }
            assert!(state.apply(&conflicting_result, &verifier, false).is_err());
            assert_eq!(state.retained_roots().get(&id), Some(&finished));
            state
                .apply(
                    &ChannelRecord::JobTerminated {
                        work_id: id,
                        outcome: TerminalOutcome::Failed { code: 0 },
                    },
                    &verifier,
                    false,
                )
                .unwrap();
            assert!(state.job_by_id(id).is_none());
            let ready = fixture::ready();
            let mut reopened = Channel::from_checkpoint(
                &state.checkpoint_for_storage(),
                ready.channel().clone(),
                role,
                &verifier,
            )
            .unwrap();
            assert_eq!(reopened.retained_roots().get(&id), Some(&finished));
            reopened
                .apply_edge_consumed(fixture::CURSOR, fixture::payload_at(fixture::CURSOR))
                .unwrap();
            assert!(reopened.retained_roots().is_empty());
        }
    }
    #[test]
    fn unaccepted_client_proposal_root_is_removed_on_refusal() {
        let (mut state, authorization, input, root) = setup(hellas_kernel::Side::A);
        let verifier = hellas_kernel::Secp256k1Verifier::new();
        let id = work_id(state.channel(), &authorization);
        state
            .apply(
                &ChannelRecord::JobProposed {
                    selection: None,
                    authorization,
                    client_signature: fixture::client()
                        .sign(fixture::job_consent(id, hellas_kernel::Side::A)),
                    prepared_input: input.into(),
                    retained_tree: Some(root),
                },
                &verifier,
                false,
            )
            .unwrap();
        assert_eq!(state.retained_roots().get(&id), Some(&root));
        state
            .apply(
                &ChannelRecord::JobTerminated {
                    work_id: id,
                    outcome: TerminalOutcome::Failed { code: 0 },
                },
                &verifier,
                false,
            )
            .unwrap();
        assert!(state.retained_roots().is_empty());
    }
}
