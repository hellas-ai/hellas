use super::*;

impl SetupState {
    pub(super) fn new(network: NetworkId, setup_id: SetupId, side: Side) -> Self {
        Self {
            offer: None,
            network,
            setup_id,
            side,
            bundle: None,
            bundle_bytes: Vec::new(),
            close_descriptor: None,
            unresolved_payment_open: false,
            observed_height: None,
            payment_finalized: false,
            origin: None,
            end: None,
        }
    }

    /// Reopens a checkpoint under its journal identity, checking the retained
    /// signed bundle and the cursor/outcome invariants.
    pub(super) fn from_checkpoint<V: SigVerifier>(
        bytes: &[u8],
        network: NetworkId,
        setup_id: SetupId,
        side: Side,
        verifier: &V,
    ) -> Result<Self, SetupStateError> {
        let state = Self::decode_checkpoint(bytes)?;
        if state.network != network {
            return Err(SetupStateError::WrongChannel { field: "network" });
        }
        if state.setup_id != setup_id {
            return Err(SetupStateError::WrongChannel { field: "setup id" });
        }
        if state.side != side {
            return Err(SetupStateError::WrongRole {
                step: "replaying a checkpoint",
            });
        }
        check_bundle_signatures(state.bundle_bytes(), verifier)?;
        state.revalidate()?;
        Ok(state)
    }

    /// Checks signed-handshake structure and the compact finalized outcomes.
    fn revalidate(&self) -> Result<(), SetupStateError> {
        if let Some((_, offer)) = &self.offer {
            offer.check().map_err(|_| SetupStateError::Malformed)?;
            if self.bundle.as_ref().is_none_or(|bundle| {
                !bundle.encode()[2..].starts_with(&offer.offer().proposal.encode()[2..])
            }) {
                return Err(SetupStateError::Malformed);
            }
        }
        if let Some(bundle) = &self.bundle {
            self.check_offered_bundle(bundle)?;
            if bundle.network() != self.network {
                return Err(SetupStateError::WrongChannel { field: "network" });
            }
            if bundle.setup_id() != self.setup_id {
                return Err(SetupStateError::WrongChannel { field: "setup id" });
            }
            let executable = matches!(
                (self.side, bundle.revision()),
                (Side::A, 2 | 3) | (Side::B, 3)
            );
            match (&self.close_descriptor, executable) {
                (Some(descriptor), true) => describes_bundle(bundle, descriptor)?,
                (None, false) => {}
                _ => return Err(SetupStateError::DescriptorMismatch),
            }
        } else if self.close_descriptor.is_some() {
            return Err(SetupStateError::DescriptorMismatch);
        }

        if (self.observed_height.is_none() && (self.payment_finalized))
            || (self.origin.is_some() != (self.end == Some(SetupEnd::Complete)))
            || (self.origin.is_some() && !self.payment_finalized)
            || (self.side == Side::A && self.unresolved_payment_open)
        {
            return Err(SetupStateError::Malformed);
        }
        if let Some(origin) = self.origin
            && (Some(origin.payment_edge) != self.payment_edge()
                || self
                    .observed_height
                    .is_none_or(|height| origin.height > height))
        {
            return Err(SetupStateError::Malformed);
        }
        Ok(())
    }

    fn check_offered_bundle(&self, bundle: &ChannelSetup) -> Result<(), SetupStateError> {
        if let Some((_, signed)) = &self.offer {
            bundle.check_extends(&signed.offer().proposal)?;
        }
        Ok(())
    }

    /// Returns the revision this endpoint has durably retained.
    #[must_use]
    pub fn revision(&self) -> Option<u8> {
        self.bundle.as_ref().map(ChannelSetup::revision)
    }

    /// Returns the retained revision itself.
    ///
    /// Beside [`Self::bundle_bytes`] rather than instead of it, and the
    /// two are for different things. An endpoint that is *re-exporting*
    /// what it already exported wants the bytes, verbatim. An endpoint
    /// that is about to add its own signature wants the value, because
    /// re-decoding bytes this journal has already decoded and checked
    /// would be a second parse whose failure would have no meaning.
    #[must_use]
    pub const fn bundle(&self) -> Option<&ChannelSetup> {
        self.bundle.as_ref()
    }

    pub fn offer(&self) -> Option<(&[u8; 32], &crate::model::offer::SignedPaidOffer)> {
        self.offer.as_ref().map(|(peer, offer)| (peer, offer))
    }

    /// Returns the exact bytes of the retained revision.
    ///
    /// The bytes that were handed in, kept verbatim rather than
    /// re-encoded from the decoded value: a recovered endpoint
    /// re-exports the artifact it exported before, and "the encoding of
    /// what those bytes decode to" would be that artifact only as long
    /// as the codec is a fixed point. This does not need it to be.
    #[must_use]
    pub fn bundle_bytes(&self) -> Option<&[u8]> {
        self.bundle.as_ref().map(|_| self.bundle_bytes.as_slice())
    }

    /// Returns the close-only descriptor retained beside this side's
    /// executable setup revision.
    #[must_use]
    pub const fn close_descriptor(&self) -> Option<&WorkChannelDescriptor> {
        self.close_descriptor.as_ref()
    }

    /// Returns the setup journal's route identity.
    #[must_use]
    pub const fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    pub fn payment_edge(&self) -> Option<EdgeId> {
        self.bundle.as_ref().map(ChannelSetup::edge)
    }

    /// Returns whether the payment Open has been journaled as
    /// submitted.
    #[must_use]
    pub const fn payment_submitted(&self) -> bool {
        self.unresolved_payment_open
    }

    /// Returns the highest certified height this journal has recorded a
    /// read at. A read below it is a read of a state already passed.
    #[must_use]
    pub const fn observed_height(&self) -> Option<u64> {
        self.observed_height
    }

    /// Returns whether any submitted Open remains unresolved.
    #[must_use]
    pub const fn submitted_open_unresolved(&self) -> bool {
        self.unresolved_payment_open
    }

    /// Returns where the channel was finalized, once setup completed.
    #[must_use]
    pub const fn origin(&self) -> Option<SetupOrigin> {
        self.origin
    }

    /// Returns how setup ended, if it has.
    #[must_use]
    pub const fn end(&self) -> Option<SetupEnd> {
        self.end
    }

    pub fn funding_coins(&self) -> BTreeSet<CoinId> {
        let Some(bundle) = &self.bundle else {
            return BTreeSet::new();
        };
        let f = bundle.funding();
        f.get(hellas_kernel::Side::A)
            .iter()
            .chain(f.get(hellas_kernel::Side::B).iter())
            .copied()
            .collect()
    }

    pub fn payment_open(&self) -> Option<Tx> {
        self.bundle.as_ref().and_then(ChannelSetup::open)
    }
    pub fn horizon(&self) -> Option<u64> {
        self.bundle.as_ref().map(|b| b.terms().horizon.get())
    }

    pub fn decide(&self, observed: &ObservedSetup<'_>) -> SetupDecision {
        if let Some(end) = self.end {
            return match end {
                SetupEnd::Complete => SetupDecision::Complete,
                SetupEnd::Aborted(abort) => SetupDecision::Abort(abort),
                SetupEnd::Faulted(fault) => SetupDecision::Fault(fault),
            };
        }
        let Some(bundle) = &self.bundle else {
            return SetupDecision::AwaitingCounterparty;
        };
        if let Some(edge) = observed.payment {
            if edge.terms() != bundle.terms().hash() || edge.parties() != bundle.parties() {
                return SetupDecision::Fault(SetupFault::UnexplainedState);
            }
            return SetupDecision::Complete;
        }
        let terms = bundle.terms();
        if terms
            .timing
            .deadlines(
                hellas_kernel::BlockHeight::new(observed.height),
                terms.horizon,
            )
            .is_none()
        {
            return if self.unresolved_payment_open {
                SetupDecision::AwaitingCounterparty
            } else {
                SetupDecision::Abort(SetupAbort::PaymentOpenExpired)
            };
        }
        if !self.funding_coins().is_subset(observed.live_funding) {
            return if self.unresolved_payment_open {
                SetupDecision::AwaitingCounterparty
            } else {
                SetupDecision::Abort(SetupAbort::PaymentFundingSpent)
            };
        }
        if self.side == Side::B && bundle.revision() == 3 {
            SetupDecision::SubmitPayment
        } else {
            SetupDecision::AwaitingCounterparty
        }
    }

    /// Applies one record, or says why it may not be applied.
    pub(super) fn apply(&mut self, record: &SetupRecord) -> Result<Applied, SetupStateError> {
        if let Some(end) = self.end {
            // Completion is idempotent, so a retried completion is not
            // an error — but only the *same* completion is a retry. One
            // naming another origin is this caller's finalized read
            // disagreeing with the journal's, and an `Ok` would say the
            // block it computed is durable when the journal holds a
            // different one. Every other retried record here is compared
            // against what it repeats; this one is too.
            if let (
                SetupEnd::Complete,
                SetupRecord::Complete {
                    payment_edge,
                    origin_height,
                    origin_payload,
                },
            ) = (end, record)
            {
                let same = self.origin.as_ref().is_some_and(|origin| {
                    origin.payment_edge == *payment_edge
                        && origin.height == *origin_height
                        && origin.payload == *origin_payload
                });
                return if same {
                    Ok(Applied::Redundant)
                } else {
                    Err(SetupStateError::Ended(end))
                };
            }
            if matches!(record, SetupRecord::Ended { outcome } if *outcome == end) {
                return Ok(Applied::Redundant);
            }
            return Err(SetupStateError::Ended(end));
        }
        match record {
            SetupRecord::Offer { peer, offer } => {
                offer.check().map_err(|_| SetupStateError::Malformed)?;
                if let Some(held) = &self.offer {
                    return if held == &(*peer, offer.as_ref().clone()) {
                        Ok(Applied::Redundant)
                    } else {
                        Err(SetupStateError::Malformed)
                    };
                }
                self.apply_bundle(&offer.offer().proposal.encode())?;
                self.offer = Some((*peer, offer.as_ref().clone()));
                Ok(Applied::Changed)
            }
            SetupRecord::Bundle { bundle } => self.apply_bundle(bundle),
            SetupRecord::ArmedBundle {
                bundle,
                close_descriptor,
            } => self.apply_armed_bundle(bundle, close_descriptor),
            SetupRecord::Observed(observed) => self.apply_observation(observed),
            SetupRecord::PaymentSubmitted => {
                self.require_provider("payment submission")?;
                self.require_executable("payment submission")?;
                if self.unresolved_payment_open {
                    return Ok(Applied::Redundant);
                }
                self.unresolved_payment_open = true;
                Ok(Applied::Changed)
            }
            SetupRecord::Complete {
                payment_edge,
                origin_height,
                origin_payload,
            } => {
                let retained = self.payment_edge();
                if retained != Some(*payment_edge) {
                    return Err(SetupStateError::WrongPaymentEdge {
                        named: *payment_edge,
                        retained,
                    });
                }
                let origin = SetupOrigin {
                    payment_edge: *payment_edge,
                    height: *origin_height,
                    payload: *origin_payload,
                };
                if self
                    .observed_height
                    .is_some_and(|height| origin.height < height)
                {
                    return Err(SetupStateError::Malformed);
                }
                self.observed_height = Some(origin.height);
                self.payment_finalized = true;
                self.unresolved_payment_open = false;
                self.origin = Some(origin);
                self.end = Some(SetupEnd::Complete);
                Ok(Applied::Changed)
            }
            SetupRecord::Ended { outcome } => {
                if *outcome == SetupEnd::Complete {
                    // Completion carries the channel's origin, and a
                    // bare end byte does not. Recording it this way
                    // would leave a watcher with no cursor.
                    return Err(SetupStateError::Malformed);
                }
                if self.submitted_open_unresolved() {
                    return Err(SetupStateError::SubmittedOpenUnresolved);
                }
                self.end = Some(*outcome);
                Ok(Applied::Changed)
            }
        }
    }

    fn apply_bundle(&mut self, bytes: &[u8]) -> Result<Applied, SetupStateError> {
        let bundle = ChannelSetup::decode(bytes)?;
        if self.bundle.as_ref() == Some(&bundle) {
            return Ok(Applied::Redundant);
        }
        if bundle.network() != self.network {
            return Err(SetupStateError::WrongChannel { field: "network" });
        }
        if bundle.setup_id() != self.setup_id {
            return Err(SetupStateError::WrongChannel { field: "setup id" });
        }
        if let Some(held) = &self.bundle {
            if bundle.revision() < held.revision() {
                held.check_extends(&bundle)?;
                return Ok(Applied::Redundant);
            }
            bundle.check_extends(held)?;
        }
        if matches!((self.side, bundle.revision()), (Side::A, 2) | (Side::B, 3)) {
            return Err(SetupStateError::WrongStage {
                step: "recording an executable revision without its close descriptor",
                revision: self.revision(),
            });
        }
        self.apply_decoded_bundle(bytes, bundle)
    }

    fn apply_armed_bundle(
        &mut self,
        bytes: &[u8],
        close_descriptor: &WorkChannelDescriptor,
    ) -> Result<Applied, SetupStateError> {
        let bundle = ChannelSetup::decode(bytes)?;
        let expected_revision = match self.side {
            Side::A => 2,
            Side::B => 3,
        };
        if bundle.revision() != expected_revision {
            return Err(SetupStateError::WrongStage {
                step: "arming an executable setup bundle",
                revision: self.revision(),
            });
        }
        if self.bundle.as_ref() == Some(&bundle) {
            if self.close_descriptor.as_ref() == Some(close_descriptor) {
                return Ok(Applied::Redundant);
            }
            return Err(SetupStateError::DescriptorMismatch);
        }
        describes_bundle(&bundle, close_descriptor)?;
        let applied = self.apply_decoded_bundle(bytes, bundle)?;
        debug_assert_eq!(applied, Applied::Changed);
        self.close_descriptor = Some(close_descriptor.clone());
        Ok(Applied::Changed)
    }

    fn apply_decoded_bundle(
        &mut self,
        bytes: &[u8],
        bundle: ChannelSetup,
    ) -> Result<Applied, SetupStateError> {
        self.check_offered_bundle(&bundle)?;
        if bundle.network() != self.network {
            return Err(SetupStateError::WrongChannel { field: "network" });
        }
        if bundle.setup_id() != self.setup_id {
            return Err(SetupStateError::WrongChannel { field: "setup id" });
        }
        match &self.bundle {
            None => {
                if bundle.revision() != 1 {
                    return Err(SetupStateError::WrongStage {
                        step: "importing a revision that skips the proposal",
                        revision: None,
                    });
                }
            }
            Some(held) if held == &bundle => return Ok(Applied::Redundant),
            Some(held) => bundle.check_extends(held)?,
        }
        self.bundle = Some(bundle);
        self.bundle_bytes = bytes.to_vec();
        Ok(Applied::Changed)
    }

    /// What a certified read teaches this journal, or `None` when it
    /// teaches nothing: an edge seen live for the first time, or a
    /// submitted Open past the horizon it could still land by.
    #[must_use]
    pub fn observe(&self, observed: &ObservedSetup<'_>) -> Option<SetupObservation> {
        let observation = SetupObservation {
            height: observed.height,
            payment_live: observed.payment.is_some(),
        };
        let mut next = self.clone();
        next.apply_observation(&observation).ok()?;
        (next.unresolved_payment_open != self.unresolved_payment_open
            || next.payment_finalized != self.payment_finalized)
            .then_some(observation)
    }

    fn apply_observation(
        &mut self,
        observed: &SetupObservation,
    ) -> Result<Applied, SetupStateError> {
        if self
            .observed_height
            .is_some_and(|height| observed.height < height)
        {
            return Err(SetupStateError::Malformed);
        }
        self.observed_height = Some(observed.height);
        self.payment_finalized |= observed.payment_live;
        if self.payment_finalized
            || self
                .horizon()
                .is_some_and(|height| observed.height >= height)
        {
            self.unresolved_payment_open = false;
        }
        self.revalidate()?;
        Ok(Applied::Changed)
    }

    fn require_provider(&self, step: &'static str) -> Result<(), SetupStateError> {
        if self.side == Side::B {
            Ok(())
        } else {
            Err(SetupStateError::WrongRole { step })
        }
    }

    fn require_executable(&self, step: &'static str) -> Result<(), SetupStateError> {
        if self.payment_open().is_some() {
            Ok(())
        } else {
            Err(SetupStateError::WrongStage {
                step,
                revision: self.revision(),
            })
        }
    }
}
