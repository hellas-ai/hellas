use super::*;

fn describes_bundle(
    bundle: &ChannelSetup,
    close_descriptor: &WorkChannelDescriptor,
) -> Result<(), SetupStateError> {
    if close_descriptor.channel().network() != bundle.network()
        || close_descriptor.channel().edge() != bundle.edge()
        || close_descriptor.channel().payment_terms() != bundle.terms()
    {
        return Err(SetupStateError::DescriptorMismatch);
    }
    Ok(())
}

impl SetupState {
    /// At most three extending revisions, a descriptor and an offer. The
    /// fixed-size outcome and origin fields cannot grow with chain history.
    pub(in crate::work_store) fn check_capacity(&self, new_work: bool) -> Result<(), usize> {
        if !new_work {
            return Ok(());
        }
        let offer = self
            .offer
            .as_ref()
            .map(|(_, o)| o.encode())
            .transpose()
            .map_err(|_| usize::MAX)?;
        let descriptor = self
            .close_descriptor
            .as_ref()
            .map(WorkChannelDescriptor::encode)
            .transpose()
            .map_err(|_| usize::MAX)?;
        let bytes = 3 * self.bundle_bytes.len()
            + offer.map_or(0, |b| b.len())
            + descriptor.map_or(0, |b| b.len());
        if bytes > 4 << 20 {
            return Err(bytes);
        }
        Ok(())
    }

    pub(in crate::work_store) fn new(network: NetworkId, setup_id: SetupId, side: Side) -> Self {
        Self {
            offer: None,
            network,
            setup_id,
            side,
            bundle: None,
            bundle_bytes: Vec::new(),
            close_descriptor: None,
            open_submission_pending: false,
            observed_height: None,
            open_finalized: false,
            origin: None,
            end: None,
        }
    }

    pub(super) fn verify<V: SigVerifier>(&self, verifier: &V) -> Result<(), SetupStateError> {
        if let Some(bundle) = self.bundle() {
            bundle.check(verifier)?;
        }
        self.revalidate()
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
            match (
                &self.close_descriptor,
                bundle.revision() >= self.armed_revision(),
            ) {
                (Some(descriptor), true) => describes_bundle(bundle, descriptor)?,
                (None, false) => {}
                _ => return Err(SetupStateError::DescriptorMismatch),
            }
        } else if self.close_descriptor.is_some() {
            return Err(SetupStateError::DescriptorMismatch);
        }

        if (self.observed_height.is_none() && (self.open_finalized))
            || (self.origin.is_some() != (self.end == Some(SetupEnd::Complete)))
            || (self.origin.is_some() && !self.open_finalized)
            || (self.open_submission_pending
                && (self.side != Side::B || self.revision() != Some(3) || self.end.is_some()))
        {
            return Err(SetupStateError::Malformed);
        }
        if let Some(origin) = self.origin
            && (Some(origin.edge) != self.edge()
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
    #[must_use]
    pub const fn bundle(&self) -> Option<&ChannelSetup> {
        self.bundle.as_ref()
    }

    pub fn offer(&self) -> Option<(&[u8; 32], &crate::model::offer::SignedPaidOffer)> {
        self.offer.as_ref().map(|(peer, offer)| (peer, offer))
    }

    /// Returns the exact bytes of the retained revision.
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

    /// Returns the setup route identity.
    #[must_use]
    pub const fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    pub fn edge(&self) -> Option<EdgeId> {
        self.bundle.as_ref().map(ChannelSetup::edge)
    }

    /// Whether this endpoint has recorded an Open submission that is still unresolved.
    #[must_use]
    pub const fn open_submission_pending(&self) -> bool {
        self.open_submission_pending
    }

    /// Returns the highest certified height this endpoint has recorded a
    /// read at. A read below it is a read of a state already passed.
    #[must_use]
    pub const fn observed_height(&self) -> Option<u64> {
        self.observed_height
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

    pub fn open_tx(&self) -> Option<Tx> {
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
            return if self.open_submission_pending {
                SetupDecision::AwaitingCounterparty
            } else {
                SetupDecision::Abort(SetupAbort::OpenExpired)
            };
        }
        if !self.funding_coins().is_subset(observed.live_funding) {
            return if self.open_submission_pending {
                SetupDecision::AwaitingCounterparty
            } else {
                SetupDecision::Abort(SetupAbort::FundingSpent)
            };
        }
        if self.side == Side::B && bundle.revision() == 3 {
            SetupDecision::SubmitOpen
        } else {
            SetupDecision::AwaitingCounterparty
        }
    }

    /// Applies one record, or says why it may not be applied.
    pub(in crate::work_store) fn apply(
        &mut self,
        record: &SetupRecord,
    ) -> Result<Applied, SetupStateError> {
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
                    edge,
                    origin_height,
                    origin_payload,
                },
            ) = (end, record)
            {
                let same = self.origin.as_ref().is_some_and(|origin| {
                    origin.edge == *edge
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
        if self.bundle.is_none() && !record.is_new_work() {
            return Err(SetupStateError::WrongStage {
                step: "recording an observation or outcome before the proposal",
                revision: None,
            });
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
                self.apply_bundle(&offer.offer().proposal.encode(), None)?;
                self.offer = Some((*peer, offer.as_ref().clone()));
                Ok(Applied::Changed)
            }
            SetupRecord::Bundle { bundle } => self.apply_bundle(bundle, None),
            SetupRecord::ArmedBundle {
                bundle,
                close_descriptor,
            } => self.apply_bundle(bundle, Some(close_descriptor)),
            SetupRecord::Observed(observed) => self.apply_observation(observed),
            SetupRecord::OpenSubmissionStarted => {
                self.require_provider("Open submission")?;
                self.require_executable("Open submission")?;
                if self.open_submission_pending {
                    return Ok(Applied::Redundant);
                }
                self.open_submission_pending = true;
                Ok(Applied::Changed)
            }
            SetupRecord::Complete {
                edge,
                origin_height,
                origin_payload,
            } => {
                let retained = self.edge();
                if retained != Some(*edge) {
                    return Err(SetupStateError::WrongEdge {
                        named: *edge,
                        retained,
                    });
                }
                let origin = SetupOrigin {
                    edge: *edge,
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
                self.open_finalized = true;
                self.open_submission_pending = false;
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
                if self.open_submission_pending() {
                    return Err(SetupStateError::SubmittedOpenUnresolved);
                }
                self.end = Some(*outcome);
                Ok(Applied::Changed)
            }
        }
    }

    const fn armed_revision(&self) -> u8 {
        match self.side {
            Side::A => 2,
            Side::B => 3,
        }
    }

    fn apply_bundle(
        &mut self,
        bytes: &[u8],
        descriptor: Option<&WorkChannelDescriptor>,
    ) -> Result<Applied, SetupStateError> {
        let bundle = ChannelSetup::decode(bytes)?;
        if descriptor.is_some() && bundle.revision() != self.armed_revision() {
            return Err(SetupStateError::WrongStage {
                step: "arming an executable setup bundle",
                revision: self.revision(),
            });
        }
        if self.bundle_bytes == bytes {
            if descriptor.is_some() && descriptor != self.close_descriptor() {
                return Err(SetupStateError::DescriptorMismatch);
            }
            return Ok(Applied::Redundant);
        }
        if bundle.network() != self.network {
            return Err(SetupStateError::WrongChannel { field: "network" });
        }
        if bundle.setup_id() != self.setup_id {
            return Err(SetupStateError::WrongChannel { field: "setup id" });
        }
        if let Some(held) = &self.bundle {
            if descriptor.is_none() && bundle.revision() < held.revision() {
                held.check_extends(&bundle)?;
                return Ok(Applied::Redundant);
            }
            if bundle.revision() == held.revision() {
                return Err(SetupBundleError::Conflict.into());
            }
            bundle.check_extends(held)?;
        } else if bundle.revision() != 1 {
            return Err(SetupStateError::WrongStage {
                step: "importing a revision that skips the proposal",
                revision: None,
            });
        }
        self.check_offered_bundle(&bundle)?;
        // A3 carries forward A2's already armed descriptor.
        if let Some(descriptor) = descriptor {
            describes_bundle(&bundle, descriptor)?;
            self.close_descriptor = Some(descriptor.clone());
        } else if self.close_descriptor.is_none() && bundle.revision() >= self.armed_revision() {
            return Err(SetupStateError::WrongStage {
                step: "recording an executable revision without its close descriptor",
                revision: self.revision(),
            });
        }
        self.bundle = Some(bundle);
        self.bundle_bytes = bytes.to_vec();
        Ok(Applied::Changed)
    }

    /// What a certified read teaches this endpoint, or `None` when it
    /// teaches nothing: an edge seen live for the first time, or a
    /// submitted Open past the horizon it could still land by.
    #[must_use]
    pub fn observe(&self, observed: &ObservedSetup<'_>) -> Option<SetupObservation> {
        let observation = SetupObservation {
            height: observed.height,
            edge_live: observed.payment.is_some(),
        };
        let mut next = self.clone();
        next.apply_observation(&observation).ok()?;
        (next.open_submission_pending != self.open_submission_pending
            || next.open_finalized != self.open_finalized)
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
        self.open_finalized |= observed.edge_live;
        if self.open_finalized
            || self
                .horizon()
                .is_some_and(|height| observed.height >= height)
        {
            self.open_submission_pending = false;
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
        if self.open_tx().is_some() {
            Ok(())
        } else {
            Err(SetupStateError::WrongStage {
                step,
                revision: self.revision(),
            })
        }
    }
}

#[test]
fn setup_capacity_preserves_discharge_after_admission_closes() {
    use crate::test_support::channel as fx;
    let mut state = SetupState::new(fx::network(), fx::setup_offer().edge().into(), Side::B);
    state.bundle_bytes.resize((4 << 20) / 3, 0);
    state.check_capacity(true).unwrap();
    state.bundle_bytes.push(0);
    assert_eq!(state.check_capacity(true), Err((4 << 20) + 2));
    state.check_capacity(false).unwrap();
}
