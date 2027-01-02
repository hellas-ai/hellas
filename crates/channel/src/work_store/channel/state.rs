use super::*;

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
        supplied: Option<&PreparedInvocation>,
    ) -> Result<(), ChannelStateError> {
        if result.work_id != job.work_id || result.violates(&job.authorization) {
            return Err(ChannelStateError::WrongChannel {
                field: "result work_id",
            });
        }
        if result.outcome == WorkResultOutcome::Cancelled && transcript.is_empty() {
            return Ok(());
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
        if crate::job::paid_admitted_result(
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
                close_intent: None,
                agreed_consent: None,
                close_responded: None,
                edge_consumed: None,
                settlement: None,
                retained_roots: BTreeMap::new(),
                result_witnesses: BTreeMap::new(),
                violation: [None, None],
            },
            side,
            ledger: Default::default(),
            book: JobBook {
                proposal_nonces: Side::ALL.map(|payer| (payer, 0)).into(),
                ..JobBook::default()
            },
        }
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

    /// Returns which half of the channel this endpoint is.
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

    /// Open jobs authorized by this payer, independent of which side this endpoint is.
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

    /// First block where this side saw the funded channel.
    pub const fn origin_height(&self) -> u64 {
        self.funding.origin_height
    }

    /// A new purchase needs both time to pay and unreserved funding.
    #[must_use]
    pub fn admits_job(&self, price: u64) -> bool {
        let terms = self.channel().payment_terms();
        let height = hellas_kernel::BlockHeight::new(self.cursor().0);
        !self.is_closing()
            && terms.timing.deadlines(height, terms.horizon).is_some()
            && self.check_capacity(self.side, price).is_ok()
    }

    /// Refuses while the provider can still claim a job this side bought.
    pub(crate) fn check_drained(&self) -> Result<(), ChannelStateError> {
        let open = self
            .jobs()
            .map(|job| (job.authorization(), job.phase().name()));
        let unpaid = self
            .terminals()
            .filter(|job| !matches!(job.outcome, TerminalOutcome::Certified { .. }))
            .map(|job| (&job.proposal.authorization, "unpaid"));
        for (authorization, phase) in open.chain(unpaid) {
            if authorization.worker != self.side
                && self.channel().deadlines(authorization)?.payment.get() >= self.cursor().0
            {
                return Err(ChannelStateError::WrongPhase {
                    step: "draining payer jobs",
                    phase,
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

    /// What the channel's close paid of the receipt for `work`. `None` while
    /// the channel has not ended.
    pub fn receipt_settlement(&self, work: Digest) -> Option<ReceiptSettlement> {
        let job = self.book.terminals.get(&work)?;
        let TerminalOutcome::Certified { certificate, .. } = &job.outcome else {
            return None;
        };
        let Settlement::Verified(evidence) = self.funding.settlement.as_deref()? else {
            return Some(ReceiptSettlement::Unverifiable);
        };
        let price = job.proposal.authorization.price;
        let paid = evidence.lanes[certificate.payer.index()]
            .saturating_sub(certificate.cumulative - price)
            .min(price);
        Some(if paid == price {
            ReceiptSettlement::Paid { amount: price }
        } else {
            ReceiptSettlement::SettledShort {
                paid,
                shortfall: price - paid,
            }
        })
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

    /// Applies one record, or says why it may not be applied. `supplied` is
    /// the job's input when the caller has it at hand and the job does not.
    pub(super) fn apply<V: SigVerifier>(
        &mut self,
        record: &ChannelRecord,
        supplied: Option<&PreparedInvocation>,
        verifier: &V,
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
                authorization,
                client_signature,
                prepared_input,
            } => self.apply_proposed(authorization, *client_signature, prepared_input, verifier),
            ChannelRecord::JobAccepted {
                work_id,
                provider_signature,
            } => self.apply_accepted(*work_id, *provider_signature, verifier),
            ChannelRecord::JobRunning { work_id } => self.apply_running(*work_id),
            ChannelRecord::JobResult {
                work_id,
                result,
                provider_signature,
                transcript,
            } => self.apply_result(
                *work_id,
                (result, *provider_signature),
                transcript,
                supplied,
                verifier,
            ),
            ChannelRecord::Cancelled {
                work_id,
                provider_signature,
            } => {
                let job = self.book.open_job(*work_id, "recording cancellation")?;
                let applied = self.apply_result(
                    *work_id,
                    (&job.cancelled_result(), *provider_signature),
                    &bytes::Bytes::new(),
                    None,
                    verifier,
                )?;
                if job.authorization.worker == self.side {
                    Ok(applied)
                } else {
                    self.book.mark_verified(*work_id)
                }
            }
            ChannelRecord::PlaintextReleased { work_id } => self.apply_plaintext(*work_id),
            ChannelRecord::ResultWitnessed { signed } => {
                self.apply_result_witness(*signed, verifier)
            }
            ChannelRecord::ResultVerified { work_id } => self.apply_verified(*work_id, supplied),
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
                    if certificate.cumulative >= banked[certificate.payer.index()] => {}
                _ => expired.push(id),
            }
        }
        for id in expired {
            self.book.terminals.remove(&id);
        }
        Ok(())
    }

    /// Whether a certified read at `height` may move the cursor.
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
        if self.edge_consumed().is_none() {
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
        for payer in Side::ALL {
            let covered = self
                .highest_signed_cumulative(payer)
                .min(evidence.lanes[payer.index()]);
            self.ledger[payer.index()] =
                CreditLedger::restore(covered, self.ledger(payer).released_unpaid());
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
        self.funding.pending = None;
        self.funding.close_responded = None;
        self.funding.settlement = Some(Box::new(Settlement::Unverifiable));
        Ok(Applied::Changed)
    }

    /// Keeps the last live read, and moves the cursor to the read that proved
    /// absence.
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
        self.apply_anchored(height, &payload, None, false)?;
        Ok(Applied::Changed)
    }

    fn refuse_open_job(&self, step: &'static str) -> Result<(), ChannelStateError> {
        match self.book.jobs.values().next() {
            Some(job) => Err(job.wrong_phase(step)),
            None => Ok(()),
        }
    }

    /// A job may only be anchored at a block this side has read its channel at.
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

    /// Checks one authorization and its inputs against this channel, and
    /// returns the Fetch route it selects.
    fn check_authorization(
        &self,
        authorization: &WorkAuthorization,
        prepared_input: &[u8],
    ) -> Result<Option<FetchSelection>, ChannelStateError> {
        if authorization.channel_id != self.funding.channel.id() {
            return Err(ChannelStateError::WrongChannel {
                field: "channel_id",
            });
        }
        self.check_job_anchor(authorization.anchor)?;
        self.funding.channel.deadlines(authorization)?;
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
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        let work_id = work_id(&self.funding.channel, authorization);
        if let Some(job) = self.book.jobs.get(&work_id) {
            if job.authorization == *authorization
                && job.client_signature == client_signature
                && (job.prepared_input == prepared_input || job.prepared_input.is_empty())
            {
                if job.prepared_input.is_empty() {
                    self.check_authorization(authorization, prepared_input)?;
                }
                return Ok(Applied::Redundant);
            }
            return Err(job.wrong_phase("proposing a job"));
        }
        self.book.refuse_if_terminated(work_id, "proposing a job")?;
        // A closing channel takes no new work. The close is built from
        // what is held now, so a job admitted after it would be a job
        // whose payment no close could carry.
        self.refuse_if_closing("proposing a job")?;

        let selection = self.check_authorization(authorization, prepared_input)?;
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
                prepared_input: prepared_input.clone(),
                ..JobState::proposed(*authorization, work_id, selection, client_signature)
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
        if job.provider_signature() == Some(provider_signature) {
            return Ok(Applied::Redundant);
        }
        if job.stage != JobStage::HalfSigned {
            return Err(job.wrong_phase("co-signing a job"));
        }
        let (height, _) = self.funding.cursor;
        let acceptance = self
            .funding
            .channel
            .deadlines(&job.authorization)?
            .acceptance
            .get();
        // The provider must save its signature before the deadline. The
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
    /// The rule that makes this more than a signature check is
    /// [`Self::check_result_payload`]: the result must be the one this job's
    /// own authorization and these events produce, byte for byte. So the
    /// events are one verified signed chain for the request both parties
    /// authorized, under the key this channel calls the provider, and both
    /// digests in the result are that chain's own.
    fn apply_result<V: SigVerifier>(
        &mut self,
        work_id: Digest,
        signed: (&WorkResult, Sig),
        transcript: &bytes::Bytes,
        supplied: Option<&PreparedInvocation>,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        let (result, provider_signature) = signed;
        let job = self.book.open_job(work_id, "recording a result")?;
        if let Some((held, signature)) = job.result() {
            if held == result && *signature == provider_signature && job.transcript == transcript {
                return Ok(Applied::Redundant);
            }
            if self.side != job.authorization.worker
                && held == result
                && *signature == provider_signature
                && job.transcript.is_empty()
            {
                self.check_result_payload(&job, result, transcript, supplied)?;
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
            Role::Provider => matches!(job.stage, JobStage::Running(_) | JobStage::Streaming(_)),
            Role::Client => matches!(job.stage, JobStage::Accepted(_)),
        };
        if !expected {
            return Err(job.wrong_phase("recording a result"));
        }

        // A result is owed by a height, and both roles are bounded by
        // it. The height is this endpoint's own cursor, so what it
        // measures is when this endpoint had *processed* a block, not
        // when a peer said one existed; how fresh that cursor is stays
        // the caller's, in the sense `ReadyChannel` already documents.
        //
        // The provider is bounded here for the reason the client is,
        // read from the other side: a result recorded past the terminal
        // deadline is one the client's own store will refuse a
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

        self.check_result_payload(&job, result, transcript, supplied)?;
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

    /// Full verification precedes a new durable verification decision.
    fn apply_verified(
        &mut self,
        work_id: Digest,
        supplied: Option<&PreparedInvocation>,
    ) -> Result<Applied, ChannelStateError> {
        self.require_role(work_id, "recording a verified result", Role::Client)?;
        let job = self.book.open_job(work_id, "recording a verified result")?;
        let Some((result, _)) = job.result() else {
            return Err(job.wrong_phase("recording a verified result"));
        };
        if result.outcome != WorkResultOutcome::Finished {
            return Err(ChannelStateError::WrongChannel {
                field: "verified failed result",
            });
        }
        if job.phase() == JobPhase::Verified {
            return Ok(Applied::Redundant);
        }
        self.check_result_payload(&job, result, &job.transcript, supplied)?;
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
        let worker = job.provider_signature()?;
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
    /// while the edge is live, including after reopening a contested channel.
    pub(crate) fn awaiting_contest_receipt(&self, job: &JobState) -> bool {
        self.pending().is_some()
            && self.edge_consumed().is_none()
            && job.authorization().worker == self.side
            && (job.phase() == JobPhase::Delivered
                || job
                    .result()
                    .is_some_and(|(r, _)| r.outcome == WorkResultOutcome::Cancelled))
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
        let JobStage::Delivered(answer) = &job.stage else {
            return None;
        };
        let (result, _) = &*answer.result;
        (self.side == job.authorization.worker
            && !self.is_closing()
            && result.outcome != WorkResultOutcome::Failed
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
        if job.phase().delivered() {
            return Ok(Applied::Redundant);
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
        let job = self.book.open_job(work_id, "terminating the job")?;
        match outcome {
            TerminalOutcome::Certified {
                signed_result,
                certificate,
                binding,
                binding_signature,
                certificate_signature,
            } => self.credit_payment(
                &job,
                signed_result,
                certificate,
                binding,
                *binding_signature,
                *certificate_signature,
                verifier,
            )?,
            TerminalOutcome::Rejected {
                result_digest: named,
                ..
            } => {
                self.require_role(work_id, "refuting a result", Role::Client)?;
                let JobStage::Ready(answer) = &job.stage else {
                    return Err(job.wrong_phase("refuting a result"));
                };
                let (result, _) = &*answer.result;
                // Rejection evidence identifies the provider-signed result
                // already authenticated by delivery.
                if named.as_bytes() != result_digest(&self.funding.channel, result).as_bytes() {
                    return Err(ChannelStateError::WrongChannel {
                        field: "rejected result_digest",
                    });
                }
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
            }
            TerminalOutcome::Expired { .. }
            | TerminalOutcome::Failed { .. }
            | TerminalOutcome::Indeterminate => {}
        }
        // Ending the job releases what it reserved.
        self.book.rest_at(JobTerminal {
            proposal: (&job).into(),
            work_id,
            phase: job.phase(),
            outcome: outcome.clone(),
        });
        Ok(Applied::Changed)
    }

    /// Credits one client payment.
    #[expect(
        clippy::too_many_arguments,
        reason = "The receipt, payment binding and certificate are checked together."
    )]
    fn credit_payment<V: SigVerifier>(
        &mut self,
        job: &JobState,
        signed_result: &(WorkResult, Sig),
        certificate: &LaneCert,
        binding: &PaymentBindingV1,
        binding_signature: Sig,
        certificate_signature: Sig,
        verifier: &V,
    ) -> Result<(), ChannelStateError> {
        // Cancellation releases no output. The payer still verifies the signed reply.
        if job.authorization.worker.other() == self.side && self.signatures_frozen() {
            return Err(ChannelStateError::Closing {
                step: "certifying a job",
            });
        }
        let answer = match (self.job_role(job.authorization.worker), &job.stage) {
            (Role::Provider, JobStage::Delivered(answer))
            | (Role::Client, JobStage::Verified(answer)) => answer,
            (Role::Provider, JobStage::Ready(answer))
                if answer.result.0.outcome == WorkResultOutcome::Cancelled =>
            {
                answer
            }
            _ => return Err(job.wrong_phase("crediting a payment")),
        };

        if *signed_result != *answer.result {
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
        // consensus sees, over the job this endpoint itself recorded.
        let payer = job.authorization.worker.other();
        crate::model::work::validate_payment(
            &self.funding.channel,
            self.highest_signed_cumulative(payer),
            &job.authorization,
            &signed_result.0,
            binding,
            certificate,
        )?;

        self.funding.highest_signed[payer.index()] = certificate.cumulative;
        Ok(())
    }

    /// Checks the payer's unreserved funding before a proposal.
    ///
    /// # Errors
    /// [`ChannelStateError::OverCredit`] when another job at this price would exceed the cap.
    pub fn check_capacity(&self, payer: Side, price: u64) -> Result<(), ChannelStateError> {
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
            self.reserved(payer, |job| job.phase().delivered()),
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
    async fn signed_failed_receipts_remain_unpayable_after_reopening() {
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
                },
                &hellas_kernel::Secp256k1Verifier::new(),
            )
            .await
            .unwrap();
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
        assert!(
            store
                .commit(
                    ChannelRecord::ResultVerified { work_id: id },
                    &hellas_kernel::Secp256k1Verifier::new()
                )
                .await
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
}
