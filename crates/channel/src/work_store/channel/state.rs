use super::*;
use hellas_kernel::PartyAuth;

impl Channel<PaymentFunding> {
    pub(super) fn restore_input(
        &mut self,
        work_id: Digest,
        input: bytes::Bytes,
    ) -> Result<(), ChannelStateError> {
        let job = self.book.open_job(work_id, "restoring caller input")?;
        self.check_authorization(&job.authorization, &input, false)?;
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
        let (policy, facts) =
            crate::job::job_facts(&self.funding.channel, &job.authorization, input)?;
        let events = decode_transcript(
            transcript,
            usize::try_from(facts.max_spool_bytes).unwrap_or(usize::MAX),
        )?;
        if crate::job::paid_terminal_result(
            &self.funding.channel,
            &job.authorization,
            &policy,
            input,
            &events,
        )? != *result
        {
            return Err(ChannelStateError::WrongChannel {
                field: "result against its transcript",
            });
        }
        Ok(())
    }

    pub(super) fn new(
        channel: PaidChannel,
        settlement: WorkPaymentSettlement,
        role: Role,
        origin: SetupOrigin,
    ) -> Self {
        Self {
            funding: PaymentState {
                channel,
                settlement,
                cursor: (origin.height, origin.payload),
                certified_at_ms: 0,
                pending: None,
                close_prepared: None,
                close_opened: None,
                close_responded: None,
                close_settled: None,
                retained_roots: BTreeMap::new(),
                result_witnesses: BTreeMap::new(),
                violation: None,
            },
            role,
            ledger: CreditLedger::new(),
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
        settlement: WorkPaymentSettlement,
        role: Role,
        verifier: &V,
    ) -> Result<Self, ChannelStateError> {
        let state = Self::decode_checkpoint(bytes, channel, settlement, role)?;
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
        self.book.revalidate_exchange(self.role)?;
        if let Some(pending) = self.funding.pending {
            self.check_pending(&pending)?;
        }
        // The one number consensus sees, against the one terminal that
        // could have moved it. A ledger the terminal does not produce is
        // a channel that would credit a second payment.
        if self.ledger.credited_cumulative() != self.max_executable_certificate() {
            return Err(ChannelStateError::WrongChannel {
                field: "credited cumulative against the terminal",
            });
        }
        for job in self.book.jobs.values() {
            if job.work_id != work_id(&self.funding.channel, &job.authorization) {
                return Err(ChannelStateError::WrongChannel { field: "work_id" });
            }
            self.check_authorization(&job.authorization, &job.prepared_input, metadata_only)?;
            if job.phase.only_role().is_some_and(|role| role != self.role)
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
                self.client_key(),
                signing_hash(job.work_id),
            ) {
                return Err(ChannelStateError::BadSignature {
                    slot: "authorization",
                    party: "the client",
                });
            }
            if let Some(provider_signature) = job.provider_signature
                && !verifier.verify_sig(
                    provider_signature,
                    self.provider_key(),
                    signing_hash(job.work_id),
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
                    self.provider_key(),
                    signing_hash(result_digest(&self.funding.channel, result)),
                ) {
                    return Err(ChannelStateError::BadSignature {
                        slot: "result",
                        party: "the provider",
                    });
                }
            }
        }
        let mut losses = 0_u64;
        for signed in self.funding.result_witnesses.values() {
            let job = self
                .book
                .open_job(signed.result.work_id, "restoring signed result evidence")?;
            if job.provider_signature.is_none() {
                return Err(ChannelStateError::WrongPhase {
                    step: "restoring signed result evidence",
                    phase: job.phase.name(),
                });
            }
            self.check_result_witness(signed, verifier)?;
        }
        if let Some(evidence) = &self.funding.violation
            && !self.valid_violation(evidence, verifier)
        {
            return Err(ChannelStateError::Malformed);
        }
        if (self.funding.close_settled.is_some() && !self.funding.retained_roots.is_empty())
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
            if let TerminalOutcome::ClientDefaulted { price, .. } = &terminal.outcome {
                if terminal.phase != JobPhase::Delivered {
                    return Err(ChannelStateError::Malformed);
                }
                losses = losses.saturating_add(*price);
            }
            if let TerminalOutcome::Certified {
                signed_result,
                certificate,
                binding,
                binding_signature,
                certificate_signature,
            } = &terminal.outcome
            {
                let (result, signature) = **signed_result;
                if result.outcome != WorkResultOutcome::Finished
                    || result.work_id != terminal.work_id
                    || binding.work_id != terminal.work_id
                    || binding.result_digest != result_digest(&self.funding.channel, &result)
                    || !verifier.verify_sig(
                        signature,
                        self.provider_key(),
                        signing_hash(result_digest(&self.funding.channel, &result)),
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
                    (
                        "certificate",
                        *certificate_signature,
                        certificate.digest(self.network()),
                    ),
                ] {
                    if !verifier.verify_sig(signature, self.client_key(), hash) {
                        return Err(ChannelStateError::BadSignature {
                            slot,
                            party: "the client",
                        });
                    }
                }
            }
        }
        if losses != self.ledger.defaulted() {
            return Err(ChannelStateError::Malformed);
        }

        if let Some(start) = &self.funding.close_prepared {
            self.check_close_start(start)?;
        }
        if let Some(answer) = self.funding.close_responded {
            let Some(contest) = self
                .funding
                .close_opened
                .filter(|contest| contest.start_id == answer.start_id)
            else {
                return Err(ChannelStateError::WrongChannel {
                    field: "close response start_id",
                });
            };
            let Some((certificate, _)) = self.executable_certificate() else {
                return Err(ChannelStateError::WrongPhase {
                    step: "replaying a fixed contest answer",
                    phase: "owed no answer",
                });
            };
            if answer.response_digest
                != crate::work_close::response_body_digest(
                    &self.funding.channel,
                    contest.start_id,
                    &certificate,
                )
            {
                return Err(ChannelStateError::WrongChannel {
                    field: "close response digest",
                });
            }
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
    pub const fn ledger(&self) -> &CreditLedger {
        &self.ledger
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
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Returns what the funded payment edge can settle.
    ///
    /// Fixed when the store was opened, from the finalized read that
    /// established the channel is live. An endpoint built over a
    /// readiness decision taken at other funding would bound its
    /// payments by a different number than this one.
    #[must_use]
    pub const fn settlement(&self) -> WorkPaymentSettlement {
        self.funding.settlement
    }

    /// Returns one active job by its stable identifier.
    #[must_use]
    pub fn job_by_id(&self, work_id: Digest) -> Option<&JobState> {
        self.book.jobs.get(&work_id)
    }

    /// Iterates all active jobs in deterministic work-id order.
    pub fn jobs(&self) -> impl ExactSizeIterator<Item = &JobState> {
        self.book.jobs.values()
    }

    /// Returns an archived terminal by work ID.
    #[must_use]
    pub fn terminal_by_id(&self, work_id: Digest) -> Option<&JobTerminal> {
        self.book.terminals.get(&work_id)
    }

    /// Iterates the append-only terminal archive in deterministic order.
    pub fn terminals(&self) -> impl ExactSizeIterator<Item = &JobTerminal> {
        self.book.terminals.values()
    }

    /// Returns the largest proposal nonce ever admitted.
    #[must_use]
    pub const fn proposal_nonce_high_water(&self) -> u64 {
        self.book.proposal_nonce_high_water
    }

    /// Returns the retained payment with the largest cumulative amount.
    ///
    /// What a recovered endpoint re-sends. The job it paid for is closed
    /// by its own terminal, so these bytes are the only remaining copy of
    /// what was agreed, and offering them again is idempotent rather than
    /// a second payment.
    #[must_use]
    pub fn last_payment(&self) -> Option<PaidCertificate> {
        self.book
            .terminals
            .values()
            .filter_map(Self::payment_from_terminal)
            .max_by_key(|payment| payment.certificate.earned_cumulative())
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

    /// Returns the largest cumulative the paid certificate names.
    ///
    /// The most this channel has been shown it earned. A certificate the
    /// client signed is one it cannot repudiate, so a close that named
    /// less than this would be a close below what was already earned.
    /// Nothing here builds a close, and nothing here enforces that; this
    /// is the value such a builder must start from.
    ///
    /// Selects the largest cumulative certificate across completed jobs.
    #[must_use]
    pub fn max_executable_certificate(&self) -> u64 {
        self.last_payment()
            .map_or(0, |payment| payment.certificate.earned_cumulative())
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

    /// Returns the timestamp of the cursor's block, in milliseconds:
    /// the clock close deadlines are measured on. Zero before the first
    /// read.
    #[must_use]
    pub const fn certified_at_ms(&self) -> u64 {
        self.funding.certified_at_ms
    }

    /// Returns the pending-close slot as the cursor's block held it.
    #[must_use]
    pub const fn pending(&self) -> Option<PendingPaymentClose> {
        self.funding.pending
    }

    /// Returns the close start this endpoint signed and retains.
    ///
    /// What a resubmission sends, and only while
    /// [`Self::includable_close_start`] still offers it: the record
    /// itself is never taken back — nothing on this journal is — but a
    /// signature whose window has passed is history rather than a
    /// pending close.
    #[must_use]
    pub const fn close_prepared(&self) -> Option<&PaymentCloseStart> {
        match &self.funding.close_prepared {
            Some(start) => Some(start),
            None => None,
        }
    }

    /// Returns the retained close start while `height` is still inside
    /// the window it could be included in.
    ///
    /// The one predicate that decides both halves of a resubmission: it
    /// is why an endpoint offers the retained bytes again instead of
    /// signing, and it is why the journal refuses to replace them. A
    /// second spelling of it would let the two disagree about which
    /// start this channel is closing with.
    #[must_use]
    pub fn includable_close_start(&self, height: u64) -> Option<&PaymentCloseStart> {
        self.funding
            .close_prepared
            .as_deref()
            .filter(|start| height <= start.valid_through_height())
    }

    /// Returns the finalized contest on this channel's payment edge,
    /// and the party that opened it.
    #[must_use]
    pub const fn close_opened(&self) -> Option<(StartId, Party)> {
        match self.funding.close_opened {
            Some(contest) => Some((contest.start_id, contest.opener)),
            None => None,
        }
    }

    /// The journaled contest on this edge.
    #[must_use]
    pub const fn open_contest(&self) -> Option<OpenContest> {
        self.funding.close_opened
    }

    /// Returns the answer this endpoint has already fixed for the
    /// contest on this edge, if it has fixed one.
    ///
    /// Present says the answer is chosen, not that anyone has it: the
    /// record is on the disk before the submission it authorises, so a
    /// crash in between leaves this present and consensus empty. What it
    /// is for is refusing a *different* answer to the same contest —
    /// [`Self::answerable_contest`] is what says whether one is still
    /// owed.
    #[must_use]
    pub const fn close_responded(&self) -> Option<RespondedContest> {
        self.funding.close_responded
    }

    /// Returns the contest this endpoint owes an answer to, with the
    /// certificate that answers it.
    ///
    /// Five conditions, and every one of them is frozen the moment the
    /// contest is journaled — which is why an endpoint that fails them
    /// gains nothing by waiting, and must not stop reading blocks over
    /// an answer it will never be able to give:
    ///
    /// - this journal is the provider's, because only a certificate's
    ///   beneficiary may spend it;
    /// - the edge has not already settled;
    /// - the opener is the client, since a contest this endpoint opened
    ///   is one it already put its own evidence into;
    /// - no answer has landed, and the cursor's block time is strictly
    ///   inside the response window, the kernel's own rule for a late
    ///   answer;
    /// - and the certificate on this disk strictly exceeds what the
    ///   contest claims, or the one answer the window admits would buy
    ///   nothing.
    ///
    /// The certificate rides along because the answer is not a choice:
    /// these two values determine it, so every caller that derives the
    /// answer derives the same one.
    #[must_use]
    pub fn answerable_contest(&self) -> Option<(OpenContest, (EarnedCertificate, Sig))> {
        if self.role != Role::Provider
            || self.funding.close_settled.is_some()
            || self
                .funding
                .pending
                .is_some_and(|pending| pending.responded())
        {
            return None;
        }
        let contest = self.funding.close_opened?;
        if contest.opener != Party::Maker
            || self.funding.certified_at_ms >= contest.response_deadline_ms
        {
            return None;
        }
        let certificate = self
            .executable_certificate()
            .filter(|(certificate, _)| certificate.earned_cumulative() > contest.claimed)?;
        Some((contest, certificate))
    }

    /// Returns the finalized close of this channel's payment edge.
    #[must_use]
    pub const fn close_settled(&self) -> Option<CloseSettlement> {
        self.funding.close_settled
    }

    /// Returns the largest certificate held, with the client signature
    /// that makes it spendable.
    ///
    /// The pair rather than the amount, because a close carries both:
    /// [`Self::max_executable_certificate`] answers "how much", and this
    /// answers "with what".
    #[must_use]
    pub fn executable_certificate(&self) -> Option<(EarnedCertificate, Sig)> {
        self.last_payment()
            .map(|payment| (payment.certificate, payment.certificate_signature))
    }

    /// Whether this channel is closing now.
    ///
    /// True while a close start of this endpoint's could still be
    /// included, and from the moment a contest is finalized on this
    /// edge or the edge is gone. It is the cutoff: while it holds, no
    /// job is admitted and no certificate is credited, because a close
    /// cannot carry what it did not know about.
    ///
    /// A start that can no longer be included is not a closing channel,
    /// and that is [`Self::includable_close_start`]'s judgement rather
    /// than a second one. The cursor is contiguous, so every block in
    /// that start's window was read: had it opened a contest,
    /// [`Self::close_opened`] would say so. It did not, it never will,
    /// and a channel shut for good by a signature that reached no block
    /// is a channel whose certificate can never be spent — the endpoint
    /// would have to close it to be paid, and closing is the thing it
    /// could no longer do.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        self.funding.close_opened.is_some()
            || self.funding.close_settled.is_some()
            || self.includable_close_start(self.funding.cursor.0).is_some()
    }

    fn refuse_if_closing(&self, step: &'static str) -> Result<(), ChannelStateError> {
        if self.is_closing() {
            return Err(ChannelStateError::Closing { step });
        }
        Ok(())
    }

    const fn client_key(&self) -> Key {
        self.funding.channel.client_key()
    }

    const fn provider_key(&self) -> Key {
        self.funding.channel.provider_key()
    }

    const fn network(&self) -> NetworkId {
        self.funding.channel.network()
    }

    fn require_role(&self, step: &'static str, role: Role) -> Result<(), ChannelStateError> {
        if self.role == role {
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
                self.role == Role::Provider
                    && self
                        .book
                        .jobs
                        .get(work_id)
                        .is_some_and(|job| job.phase.delivered())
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
                self.require_role("recording proposal exchange", Role::Client)?;
                self.book.proposal_exchange(*work_id, *pending)
            }
            ChannelRecord::Anchored {
                height,
                payload,
                certified_at_ms,
                pending,
            } => self.apply_anchored(*height, payload, *certified_at_ms, pending.as_ref()),
            ChannelRecord::JobProposed {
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
                if retained_tree.is_some() && self.role != Role::Client {
                    return Err(ChannelStateError::Malformed);
                }
                let applied = self.apply_proposed(
                    authorization,
                    *client_signature,
                    prepared_input,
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
            ChannelRecord::JobTerminated { work_id, outcome } => {
                let unaccepted = self
                    .book
                    .jobs
                    .get(work_id)
                    .is_some_and(|job| job.provider_signature.is_none());
                let applied = self.apply_terminated(*work_id, outcome, verifier)?;
                self.funding.result_witnesses.remove(work_id);
                if unaccepted {
                    self.funding.retained_roots.remove(work_id);
                }
                Ok(applied)
            }
            ChannelRecord::ClosePrepared { start } => self.apply_close_prepared(start),
            ChannelRecord::CloseOpened {
                start_id,
                opener,
                response_deadline_ms,
                claimed,
            } => self.apply_close_opened(OpenContest {
                start_id: *start_id,
                opener: *opener,
                response_deadline_ms: *response_deadline_ms,
                claimed: *claimed,
            }),
            ChannelRecord::CloseResponded {
                start_id,
                response_digest,
            } => self.apply_close_responded(RespondedContest {
                start_id: *start_id,
                response_digest: *response_digest,
            }),
            ChannelRecord::CloseSettled { height, payload } => {
                self.apply_close_settled(CloseSettlement {
                    height: *height,
                    payload: *payload,
                })
            }
        }
    }

    /// The pending slot a read reports must be the journaled contest's,
    /// as consensus advances it: same contest, same deadline and claim,
    /// within this edge's capacity.
    fn check_pending(&self, pending: &PendingPaymentClose) -> Result<(), ChannelStateError> {
        let contest = self
            .funding
            .close_opened
            .ok_or(ChannelStateError::Malformed)?;
        if pending.payment_edge() != self.channel().payment_edge()
            || pending.start_id() != contest.start_id
            || pending.opener_role() != contest.opener
            || pending.response_deadline_ms() != contest.response_deadline_ms
            || pending.start_cumulative() != contest.claimed
            || pending.final_cumulative() < contest.claimed
            || pending.final_cumulative() > self.settlement().capacity()
            || pending.penalty_amount() != self.channel().payment_terms().omission_bond
        {
            return Err(ChannelStateError::Malformed);
        }
        Ok(())
    }

    /// Moves the cursor forward to a certified read of this channel.
    ///
    /// The rule is [`Self::anchoring`]. The slot it carries must be the
    /// journaled contest, and it can only advance: an answer once seen
    /// stays answered, the settled amount never falls, and an owner
    /// action once taken is not undone. A slot that has gone while the
    /// edge stands is a contest consensus never closes that way.
    fn apply_anchored(
        &mut self,
        height: u64,
        payload: &[u8; 32],
        certified_at_ms: u64,
        pending: Option<&PendingPaymentClose>,
    ) -> Result<Applied, ChannelStateError> {
        let applied = self.anchoring(height, payload)?;
        match (pending, self.funding.pending) {
            (Some(next), previous) => {
                self.check_pending(next)?;
                if previous.is_some_and(|held| {
                    (held.responded() && !next.responded())
                        || next.final_cumulative() < held.final_cumulative()
                        || held
                            .owner_signed()
                            .iter()
                            .zip(next.owner_signed())
                            .any(|(before, after)| *before && !after)
                }) {
                    return Err(ChannelStateError::Malformed);
                }
            }
            (None, _) => {
                if self.funding.close_opened.is_some() && self.funding.close_settled.is_none() {
                    return Err(ChannelStateError::Malformed);
                }
            }
        }
        if applied == Applied::Redundant
            && (certified_at_ms != self.funding.certified_at_ms
                || pending.copied() != self.funding.pending)
        {
            return Err(ChannelStateError::Malformed);
        }
        if certified_at_ms < self.funding.certified_at_ms {
            return Err(ChannelStateError::Malformed);
        }
        self.funding.cursor = (height, *payload);
        self.funding.certified_at_ms = certified_at_ms;
        self.funding.pending = pending.copied();
        Ok(applied)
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
            // The origin block itself, before any read was recorded at it.
            return Ok(if self.funding.certified_at_ms == 0 {
                Applied::Changed
            } else {
                Applied::Redundant
            });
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

    /// Retains this endpoint's own signed close start, and shuts the
    /// channel.
    ///
    /// A start already held is returned as the retry it is. A
    /// *different* start replaces it only when the cursor has passed
    /// the last height the held one could have been included at — and
    /// that is not an approximation of the three facts §12 asks a
    /// snapshot for, it is those facts. The cursor is contiguous, so
    /// every block up to it was read: had any contest opened on this
    /// edge, [`ChannelRecord::CloseOpened`] would be on this disk, and
    /// had the edge been closed, [`ChannelRecord::CloseSettled`] would
    /// be. Both refuse below. What remains — the held signature can no
    /// longer be included anywhere — is exactly what the cursor says.
    fn apply_close_prepared(
        &mut self,
        start: &PaymentCloseStart,
    ) -> Result<Applied, ChannelStateError> {
        if self.funding.close_prepared.as_deref() == Some(start) {
            return Ok(Applied::Redundant);
        }
        if self.funding.close_opened.is_some() || self.funding.close_settled.is_some() {
            return Err(ChannelStateError::Closing {
                step: "signing a close start",
            });
        }
        if let Some(job) = self.book.jobs.values().next() {
            return Err(ChannelStateError::WrongPhase {
                step: "signing a close start",
                phase: job.phase.name(),
            });
        }
        // The start is about this channel, and it is this endpoint's to
        // sign. Only the beneficiary of a certificate can be the
        // provider, so a journal signing in the other role would be
        // building a close for the other party.
        self.check_close_start(start)?;
        let (cursor_height, _) = self.funding.cursor;
        if self.includable_close_start(cursor_height).is_some() {
            return Err(ChannelStateError::Conflict {
                what: "a close start that can still be included",
            });
        }
        self.funding.close_prepared = Some(Box::new(start.clone()));
        Ok(Applied::Changed)
    }

    /// Records the contest a finalized start opened, and who opened it.
    ///
    /// Refused once the edge is gone, and that is the rule that makes
    /// the watcher's ordering visible: a block carrying a start and the
    /// close that ends it is one history read in the validator's order
    /// and another read backwards, and only one of them is a history
    /// this journal takes.
    ///
    /// Refused too while a job is open, and that is the cutoff itself.
    /// Nothing after this record credits a certificate, so a job still
    /// in flight is a job that can no longer be paid for, and leaving
    /// it open would leave an endpoint holding a result it may still
    /// release for a payment that can never arrive. The watcher ends it
    /// first — see `work_close::observe` — and this refusal is what
    /// makes that the only order a journal can be written or replayed
    /// in.
    fn apply_close_opened(&mut self, contest: OpenContest) -> Result<Applied, ChannelStateError> {
        if self.funding.close_opened == Some(contest) {
            return Ok(Applied::Redundant);
        }
        if self.funding.close_settled.is_some() {
            return Err(ChannelStateError::Closing {
                step: "opening a close contest",
            });
        }
        if self.funding.close_opened.is_some() {
            return Err(ChannelStateError::Conflict {
                what: "this edge's close contest",
            });
        }
        self.refuse_open_job("opening a close contest")?;
        self.funding.close_opened = Some(contest);
        Ok(Applied::Changed)
    }

    /// Records the one answer this endpoint gives the open contest.
    ///
    /// The answer is checked, not taken on trust, and against the two
    /// things that fix it: [`Self::answerable_contest`] must still owe
    /// one — provider role, client opener, open window, a superior
    /// certificate — and the digest must be the one those two derive.
    /// An arbitrary digest accepted here would be worse than useless:
    /// it would say this contest is answered while the answer that
    /// actually spends the certificate is still unsent, and the journal
    /// would then refuse that answer as a disagreement.
    ///
    /// The same answer again is the retry it is: an endpoint that died
    /// between this write and the submission it authorises re-derives
    /// the answer from the contest and the certificate — both of which
    /// are frozen by [`Self::apply_close_opened`], which shuts the
    /// channel to new work — and offers exactly these bytes again. A
    /// *different* answer to the same contest is refused, because the
    /// window admits one and a second would be this endpoint disagreeing
    /// with itself about what it already sent.
    fn apply_close_responded(
        &mut self,
        answer: RespondedContest,
    ) -> Result<Applied, ChannelStateError> {
        if self.funding.close_responded == Some(answer) {
            return Ok(Applied::Redundant);
        }
        if self.funding.close_responded.is_some() {
            return Err(ChannelStateError::Conflict {
                what: "this contest's answer",
            });
        }
        self.require_role("answering a close contest", Role::Provider)?;
        if self.funding.close_settled.is_some() {
            return Err(ChannelStateError::Closing {
                step: "answering a close contest",
            });
        }
        let Some((contest, certificate)) = self.answerable_contest() else {
            return Err(ChannelStateError::WrongPhase {
                step: "answering a close contest",
                phase: "owed no answer",
            });
        };
        if contest.start_id != answer.start_id {
            return Err(ChannelStateError::WrongChannel {
                field: "close response start_id",
            });
        }
        if answer.response_digest
            != crate::work_close::response_body_digest(
                &self.funding.channel,
                answer.start_id,
                &certificate.0,
            )
        {
            return Err(ChannelStateError::WrongChannel {
                field: "close response digest",
            });
        }
        self.funding.close_responded = Some(answer);
        Ok(Applied::Changed)
    }

    /// Records the close that consumed this edge.
    ///
    /// It refuses an open job for the reason above, and it is a
    /// separate arrival rather than a consequence of one: a cooperative
    /// freeze consumes the edge with no contest in front of it, so this
    /// is reachable without [`Self::apply_close_opened`] ever running.
    fn apply_close_settled(
        &mut self,
        settlement: CloseSettlement,
    ) -> Result<Applied, ChannelStateError> {
        if self.funding.close_settled == Some(settlement) {
            return Ok(Applied::Redundant);
        }
        if self.funding.close_settled.is_some() {
            return Err(ChannelStateError::Conflict {
                what: "this edge's close",
            });
        }
        self.refuse_open_job("closing the payment edge")?;
        self.funding.close_settled = Some(settlement);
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
    fn check_authorization(
        &self,
        authorization: &WorkAuthorization,
        prepared_input: &[u8],
        replaying: bool,
    ) -> Result<(), ChannelStateError> {
        if authorization.channel_id != self.funding.channel.id() {
            return Err(ChannelStateError::WrongChannel {
                field: "channel_id",
            });
        }
        self.funding.channel.deadlines(authorization)?;
        if replaying {
            return if prepared_input.is_empty() {
                Ok(())
            } else {
                Err(ChannelStateError::Malformed)
            };
        }
        let input = PreparedInvocation::from_canonical_bytes(
            prepared_input,
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(PaidWorkError::from)?;
        crate::job::job_facts(&self.funding.channel, authorization, &input)?;
        Ok(())
    }

    /// Checks one retained close start against the channel and role it
    /// was signed for.
    ///
    /// One spelling, asked when the start is signed and again when a
    /// checkpoint carrying it is opened. It does not ask whether the
    /// start may still be *included* — that is the cursor's judgement
    /// and it moves — only whether it is this endpoint's start for this
    /// channel over the certificate this journal holds.
    fn check_close_start(&self, start: &PaymentCloseStart) -> Result<(), ChannelStateError> {
        let certificate = self
            .executable_certificate()
            .map(|(certificate, sig)| {
                let channel = &self.funding.channel;
                let authority = channel
                    .payment_terms()
                    .parties()
                    .maker()
                    .authority_of(channel.client_key())
                    .ok_or(ChannelStateError::WrongChannel {
                        field: "close start certificate signer",
                    })?;
                Ok::<_, ChannelStateError>((certificate, PartyAuth::new(authority, sig.into())))
            })
            .transpose()?;
        for (field, holds) in [
            (
                "close start payment_edge",
                start.payment_edge() == self.funding.channel.payment_edge(),
            ),
            (
                "close start payment_terms_hash",
                start.terms().hash() == self.funding.channel.payment_terms_hash(),
            ),
            (
                "close start opener_role",
                start.opener_role()
                    == match self.role {
                        Role::Client => Party::Maker,
                        Role::Provider => Party::Taker,
                    },
            ),
            (
                "close start certificate",
                start.certificate().cloned() == certificate,
            ),
        ] {
            if !holds {
                return Err(ChannelStateError::WrongChannel { field });
            }
        }
        Ok(())
    }

    fn apply_proposed<V: SigVerifier>(
        &mut self,
        authorization: &WorkAuthorization,
        client_signature: Sig,
        prepared_input: &bytes::Bytes,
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

        self.check_authorization(authorization, prepared_input, metadata_only)?;
        let (height, payload) = self.cursor();
        let anchor_height = authorization.anchor.height.get();
        if anchor_height > height
            || (anchor_height == height && authorization.anchor.payload.as_bytes() != &payload)
        {
            return Err(ChannelStateError::WrongChannel {
                field: "proposal anchor",
            });
        }
        if authorization.proposal_nonce <= self.book.proposal_nonce_high_water {
            return Err(ChannelStateError::WrongChannel {
                field: "proposal_nonce",
            });
        }
        if !verifier.verify_sig(client_signature, self.client_key(), signing_hash(work_id)) {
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
        self.check_capacity(authorization.price)?;
        if self.role == Role::Provider {
            self.check_compute_limit(authorization.price)?;
        }

        self.book.propose(
            JobState {
                authorization: *authorization,
                work_id,
                prepared_input: prepared_input.clone(),
                client_signature,
                provider_signature: None,
                phase: JobPhase::HalfSigned,
                result: None,
                transcript: bytes::Bytes::new(),
            },
            self.role,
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
        if self.role == Role::Provider && height > acceptance {
            return Err(ChannelStateError::AcceptanceLate {
                now: FinalizedHeight(height).diagnostic(),
                deadline: FinalizedHeight(acceptance).diagnostic(),
            });
        }
        if !verifier.verify_sig(
            provider_signature,
            self.provider_key(),
            signing_hash(job.work_id),
        ) {
            return Err(ChannelStateError::BadSignature {
                slot: "authorization",
                party: "the provider",
            });
        }
        self.book.accept(work_id, provider_signature)
    }

    fn apply_running(&mut self, work_id: Digest) -> Result<Applied, ChannelStateError> {
        self.require_role("a running marker", Role::Provider)?;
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
            if self.role == Role::Client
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
        let expected = match self.role {
            Role::Provider => JobPhase::Running,
            Role::Client => JobPhase::Accepted,
        };
        if job.phase != expected
            && !(self.role == Role::Provider && job.phase == JobPhase::Streaming)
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
            self.provider_key(),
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
        self.require_role("recording a verified result", Role::Client)?;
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
    pub fn violation(&self) -> Option<&WorkViolation> {
        self.funding.violation.as_deref()
    }

    fn valid_violation<V: SigVerifier>(&self, evidence: &WorkViolation, verifier: &V) -> bool {
        self.channel().payment_terms().bond().is_some()
            && evidence
                .verify(
                    verifier,
                    self.network(),
                    self.channel().id(),
                    self.channel().payment_terms().parties(),
                )
                .is_ok()
    }

    fn check_result_witness<V: SigVerifier>(
        &self,
        signed: &SignedWorkResult,
        verifier: &V,
    ) -> Result<(), ChannelStateError> {
        self.require_role("recording signed result evidence", Role::Client)?;
        if self.channel().payment_terms().bond().is_none() {
            return Err(ChannelStateError::WrongChannel {
                field: "stake evidence",
            });
        }
        if !verifier.verify_sig(
            signed.signature,
            self.provider_key(),
            signing_hash(result_digest(self.channel(), &signed.result)),
        ) {
            return Err(ChannelStateError::BadSignature {
                slot: "result evidence",
                party: "the provider",
            });
        }
        Ok(())
    }

    fn apply_result_witness<V: SigVerifier>(
        &mut self,
        signed: SignedWorkResult,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        self.check_result_witness(&signed, verifier)?;
        let job = self
            .book
            .open_job(signed.result.work_id, "recording signed result evidence")?;
        let provider_signature = job
            .provider_signature
            .ok_or(ChannelStateError::WrongPhase {
                step: "recording signed result evidence",
                phase: job.phase.name(),
            })?;
        if self.funding.violation.is_some() {
            return Ok(Applied::Redundant);
        }
        let earlier = self.funding.result_witnesses.get(&job.work_id);
        let kind = if signed.result.violates(&job.authorization) {
            hellas_kernel::WorkViolationKind::TermsViolation
        } else if let Some(earlier) = earlier {
            if earlier.result == signed.result {
                return Ok(Applied::Redundant);
            }
            hellas_kernel::WorkViolationKind::Equivocation(*earlier)
        } else {
            self.funding.result_witnesses.insert(job.work_id, signed);
            return Ok(Applied::Changed);
        };
        let evidence = WorkViolation {
            authorization: job.authorization,
            client_signature: job.client_signature,
            provider_signature,
            first: signed,
            kind,
        };
        if !self.valid_violation(&evidence, verifier) {
            return Err(ChannelStateError::Malformed);
        }
        self.funding.violation = Some(Box::new(evidence));
        Ok(Applied::Changed)
    }

    /// The default terminal for a job whose payment deadline a timely
    /// observation at `height` passed, if it owes payment: its payable
    /// result was released, and no close superseded the deadline.
    pub(crate) fn default_at(
        &self,
        job: &JobState,
        height: u64,
        payload: [u8; 32],
    ) -> Option<TerminalOutcome> {
        let (result, _) = job.result.as_ref()?;
        (self.role == Role::Provider
            && !self.is_closing()
            && job.phase == JobPhase::Delivered
            && result.outcome == WorkResultOutcome::Finished
            && !result.violates(&job.authorization))
        .then_some(TerminalOutcome::ClientDefaulted {
            height,
            payload,
            price: job.authorization.price,
        })
    }

    fn apply_plaintext(&mut self, work_id: Digest) -> Result<Applied, ChannelStateError> {
        self.require_role("releasing plaintext", Role::Provider)?;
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
        self.check_delivery_limit(job.authorization.price)?;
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
                self.require_role("refuting a result", Role::Client)?;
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
                self.rest_unpaid(&job, outcome.clone());
                Ok(Applied::Changed)
            }
            TerminalOutcome::ClientDefaulted {
                height,
                payload,
                price,
            } => {
                self.anchoring(*height, payload)?;
                let payment = self.channel().deadlines(&job.authorization)?.payment.get();
                if *height <= payment
                    || self.default_at(&job, *height, *payload).as_ref() != Some(outcome)
                {
                    return Err(ChannelStateError::WrongChannel {
                        field: "proved client default",
                    });
                }
                self.ledger.charge_default(*price);
                self.rest_unpaid(&job, outcome.clone());
                Ok(Applied::Changed)
            }
            TerminalOutcome::Expired { .. }
            | TerminalOutcome::Failed { .. }
            | TerminalOutcome::Indeterminate => {
                self.rest_unpaid(&job, outcome.clone());
                Ok(Applied::Changed)
            }
        }
    }

    /// Removes the open reservation at an unpaid terminal.
    fn rest_unpaid(&mut self, job: &JobState, outcome: TerminalOutcome) {
        self.book.rest_at(JobTerminal {
            work_id: job.work_id,
            phase: job.phase,
            outcome,
        });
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
        certificate: &EarnedCertificate,
        binding: &PaymentBindingV1,
        binding_signature: Sig,
        certificate_signature: Sig,
        verifier: &V,
    ) -> Result<Applied, ChannelStateError> {
        // A provider credits only output it released. A client must durably
        // verify the complete signed invocation result before issuing payment.
        let payable = match self.role {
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
        if self.role == Role::Client {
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
            if !verifier.verify_sig(signature, self.client_key(), hash) {
                return Err(ChannelStateError::BadSignature {
                    slot,
                    party: "the client",
                });
            }
        }

        // The rule that joins the private evidence to the one number
        // consensus sees. It runs here, on commit and on replay both,
        // over the job this journal itself recorded.
        self.ledger.credit_payment(
            &self.funding.channel,
            &job.authorization,
            &result,
            binding,
            certificate,
            self.funding.settlement,
        )?;

        self.book.rest_at(JobTerminal {
            work_id: job.work_id,
            phase: job.phase,
            outcome: TerminalOutcome::Certified {
                signed_result: Box::new(*signed_result),
                certificate: *certificate,
                binding: Box::new(*binding),
                binding_signature,
                certificate_signature,
            },
        });
        Ok(Applied::Changed)
    }

    /// Reserves this job's price against the payment edge's funded
    /// capacity. A payment moves an open job's reservation into the
    /// credited total; an expiry releases it.
    pub(crate) fn check_capacity(&self, price: u64) -> Result<(), ChannelStateError> {
        let reserved = self.reserved(|_| true);
        let used = self.ledger.credited_cumulative();
        reserve(
            "capacity",
            used,
            reserved,
            price,
            self.funding.settlement.capacity(),
        )
    }

    /// Reserves this job's price against the compute credit: what was lost
    /// to client defaults plus what the open jobs hold.
    fn check_compute_limit(&self, price: u64) -> Result<(), ChannelStateError> {
        let limit = self.funding.channel.channel_policy().compute_credit_limit;
        let lost = self.ledger.defaulted();
        reserve("compute", lost, self.reserved(|_| true), price, limit)
    }

    /// Reserves this job's price against the delivery credit: what was lost
    /// to client defaults plus what the open delivered jobs hold.
    fn check_delivery_limit(&self, price: u64) -> Result<(), ChannelStateError> {
        let limit = self.funding.channel.channel_policy().delivery_credit_limit;
        let reserved = self.reserved(|job| job.phase.delivered());
        reserve("delivery", self.ledger.defaulted(), reserved, price, limit)
    }

    /// The summed price of the open jobs `held` selects.
    fn reserved(&self, held: impl Fn(&JobState) -> bool) -> u64 {
        self.book
            .jobs
            .values()
            .filter(|job| held(job))
            .map(|job| job.authorization.price)
            .fold(0_u64, u64::saturating_add)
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
    if used.saturating_add(reserved).saturating_add(price) > limit {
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
        let mut store = fixture::store_at(root.path(), &ready, Role::Client, fixture::CURSOR).await;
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
        let mut store = fixture::store_at(root.path(), &ready, Role::Client, fixture::CURSOR).await;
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
                fixture::settlement(),
                Role::Client,
                &hellas_kernel::Secp256k1Verifier::new()
            )
            .is_err()
        );
        let mut endpoint =
            crate::work::ClientEndpoint::new(ready, store, fixture::client()).unwrap();
        assert!(endpoint.pay(id).await.is_err());
        assert_eq!(endpoint.state().ledger().credited_cumulative(), 0);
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
                fixture::settlement(),
                Role::Client,
                &verifier,
            )
        };
        assert!(restore(&state).is_ok());

        let signed = state.funding.result_witnesses.get_mut(&checked.id).unwrap();
        signed.result.work_id = Digest::from_bytes([0xd7; 32]);
        signed.signature =
            fixture::provider().sign(signing_hash(result_digest(ready.channel(), &signed.result)));

        assert!(matches!(
            restore(&state),
            Err(ChannelStateError::WrongPhase {
                step: "restoring signed result evidence",
                phase: "none",
            })
        ));
    }

    #[tokio::test]
    async fn certified_checkpoint_rechecks_the_provider_signed_success_receipt() {
        let checked = fixture::checked_job().await;
        let mut endpoint = checked.client;
        endpoint.pay(checked.id).await.unwrap();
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
                fixture::settlement(),
                Role::Client,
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

    fn setup(role: Role) -> (Channel, WorkAuthorization, Vec<u8>, ContentRef) {
        let ready = fixture::ready();
        let state = Channel::new(
            ready.channel().clone(),
            fixture::settlement(),
            role,
            fixture::origin(),
        );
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
        for role in [Role::Provider, Role::Client] {
            let (mut state, authorization, input, root) = setup(role);
            let verifier = hellas_kernel::Secp256k1Verifier::new();
            let id = work_id(state.channel(), &authorization);
            let proposed = ChannelRecord::JobProposed {
                authorization,
                client_signature: fixture::client().sign(signing_hash(id)),
                prepared_input: input.into(),
                retained_tree: (role == Role::Client).then_some(root),
            };
            let accepted = ChannelRecord::JobAccepted {
                work_id: id,
                provider_signature: fixture::provider().sign(signing_hash(id)),
                retained_tree: Some(root),
            };
            state.apply(&proposed, &verifier, false).unwrap();
            state.apply(&accepted, &verifier, false).unwrap();
            if role == Role::Provider {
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
            if role == Role::Client {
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
                fixture::settlement(),
                role,
                &verifier,
            )
            .unwrap();
            assert_eq!(reopened.retained_roots().get(&id), Some(&finished));
            reopened
                .apply_close_settled(CloseSettlement {
                    height: fixture::CURSOR,
                    payload: fixture::payload_at(fixture::CURSOR),
                })
                .unwrap();
            assert!(reopened.retained_roots().is_empty());
        }
    }
    #[test]
    fn unaccepted_client_proposal_root_is_removed_on_refusal() {
        let (mut state, authorization, input, root) = setup(Role::Client);
        let verifier = hellas_kernel::Secp256k1Verifier::new();
        let id = work_id(state.channel(), &authorization);
        state
            .apply(
                &ChannelRecord::JobProposed {
                    authorization,
                    client_signature: fixture::client().sign(signing_hash(id)),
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
