//! The rules of an opening. A step that is refused changes nothing.
use super::*;
use crate::work_open::{FinalizedSetup, SetupQuery};
use hellas_kernel::{BlockHeight, PartyAuth, Secp256k1Signer, Secp256k1Verifier};
use hellas_rpc::pb::work::ExchangeSetupRequest;
use hellas_wire::peers::PeerId;

/// Everything one endpoint keeps of an opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupState {
    side: Side,
    peer: PeerId,
    offer: SignedPaidOffer,
    bundle: ChannelSetup,
    /// What the offer's own policy makes of its terms.
    descriptor: WorkChannelDescriptor,
    stage: SetupStage,
}

impl SetupState {
    pub(super) fn new(
        side: Side,
        peer: PeerId,
        offer: SignedPaidOffer,
    ) -> Result<Self, SetupStateError> {
        let bundle = offer.offer().proposal.clone();
        Self::restore(side, peer, offer, bundle, SetupStage::Opening)
    }

    pub(super) fn restore(
        side: Side,
        peer: PeerId,
        offer: SignedPaidOffer,
        bundle: ChannelSetup,
        stage: SetupStage,
    ) -> Result<Self, SetupStateError> {
        let descriptor = offer.offer().policy.admit(bundle.edge(), *bundle.terms())?;
        Ok(Self {
            side,
            peer,
            offer,
            bundle,
            descriptor,
            stage,
        })
    }

    #[must_use]
    pub const fn side(&self) -> Side {
        self.side
    }

    /// The other side's transport key.
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    #[must_use]
    pub const fn offer(&self) -> &SignedPaidOffer {
        &self.offer
    }

    /// The latest revision both sides' signatures reached.
    #[must_use]
    pub const fn bundle(&self) -> &ChannelSetup {
        &self.bundle
    }

    #[must_use]
    pub const fn descriptor(&self) -> &WorkChannelDescriptor {
        &self.descriptor
    }

    #[must_use]
    pub fn setup_id(&self) -> SetupId {
        self.bundle.setup_id()
    }

    /// Whether this side signed, so the channel can open and owe a close.
    #[must_use]
    pub fn signed(&self) -> bool {
        self.bundle.signed_by(self.side)
    }

    #[must_use]
    pub const fn origin(&self) -> Option<SetupOrigin> {
        match self.stage {
            SetupStage::Complete(origin) => Some(origin),
            _ => None,
        }
    }

    /// Whether it ended without a channel.
    #[must_use]
    pub const fn expired(&self) -> bool {
        matches!(self.stage, SetupStage::Expired)
    }

    /// What the client sends until it has the provider's signature.
    #[must_use]
    pub fn request(&self) -> Option<ExchangeSetupRequest> {
        let waits = self.stage == SetupStage::Opening && !self.bundle.signed_by(Side::B);
        waits.then(|| ExchangeSetupRequest {
            setup_id: self.setup_id().as_bytes().to_vec(),
            bundle: self.bundle.encode(),
        })
    }

    /// What a read must answer to drive this opening.
    #[must_use]
    pub fn query(&self) -> SetupQuery {
        SetupQuery {
            edge: self.bundle.edge(),
            funding: self.bundle.funding().iter().collect(),
        }
    }

    /// Takes the peer's copy of the bundle. A copy that adds nothing to the
    /// one held is the peer repeating itself.
    pub(crate) fn extend(&mut self, bundle: ChannelSetup) -> Result<(), SetupStateError> {
        self.check_live()?;
        if bundle.revision() <= self.bundle.revision() {
            return Ok(self.bundle.check_extends(&bundle)?);
        }
        bundle.check_extends(&self.bundle)?;
        bundle.check(&Secp256k1Verifier::new())?;
        self.bundle = bundle;
        Ok(())
    }

    /// Adds this side's signature. The client signs the offer, and the provider
    /// what the client signed.
    pub(crate) fn sign(&mut self, signer: &Secp256k1Signer) -> Result<(), SetupStateError> {
        self.check_live()?;
        if self.signed() {
            return Ok(());
        }
        let authority = self
            .bundle
            .parties()
            .get(self.side)
            .authority_of(signer.party_key())
            .ok_or(SetupBundleError::BadAuthorization(self.side))?;
        let consent = signer.sign(self.bundle.consent(self.side, authority));
        let auth = PartyAuth::new(authority, consent.into());
        self.bundle = self.bundle.clone().sign(self.side, auth)?;
        Ok(())
    }

    fn check_live(&self) -> Result<(), SetupStateError> {
        if self.expired() {
            return Err(SetupStateError::Expired);
        }
        Ok(())
    }

    /// Decides from one certified read, and keeps what it decided.
    pub(crate) fn observe(
        &mut self,
        read: &FinalizedSetup,
    ) -> Result<SetupDecision, SetupStateError> {
        if read.query != self.query() {
            return Err(SetupStateError::OtherChannel);
        }
        match self.stage {
            SetupStage::Expired => return Ok(SetupDecision::Expired),
            // Absence below the origin is from before the channel opened.
            SetupStage::Complete(origin) if read.height < origin.height => {
                return Ok(SetupDecision::Wait);
            }
            SetupStage::Complete(origin) => return Ok(SetupDecision::Complete(origin)),
            SetupStage::Opening => {}
        }
        if read.payment.is_some() {
            let origin = SetupOrigin {
                edge: read.query.edge,
                height: read.height,
                payload: read.payload,
            };
            self.stage = SetupStage::Complete(origin);
            return Ok(SetupDecision::Complete(origin));
        }
        let terms = self.bundle.terms();
        let height = BlockHeight::new(read.height);
        let usable = terms.timing.deadlines(height, terms.horizon).is_some();
        // An Open this side signed can land until its horizon, whoever sends it.
        if !usable && !(self.signed() && height < terms.horizon) {
            self.stage = SetupStage::Expired;
            return Ok(SetupDecision::Expired);
        }
        // A read without the coins may be older than they are, so it only
        // holds the Open back.
        if self.side == Side::B
            && usable
            && read.funded
            && let Some(open) = self.bundle.open()
        {
            return Ok(SetupDecision::SubmitOpen(Box::new(open)));
        }
        Ok(SetupDecision::Wait)
    }
}

#[cfg(test)]
mod tests;
