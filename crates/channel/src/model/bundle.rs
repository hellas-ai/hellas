//! A bilateral paid channel is opened by a single transaction.
use hellas_auth::Digest;
use hellas_kernel::{
    Authority, ChannelTerms, CoinId, EdgeId, Funding, NetworkId, Parties, PartyAuth, PayloadHash,
    Side, SigVerifier, Terms, Tx, consent_digest, verify_party,
};

/// Stable route and journal identity assigned by the first setup revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetupId(Digest);

impl SetupId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Digest::from_bytes(bytes))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0.into_bytes()
    }
}

impl From<EdgeId> for SetupId {
    fn from(edge: EdgeId) -> Self {
        Self::from_bytes(edge.to_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupBundleError {
    #[error("malformed channel setup")]
    Malformed,
    #[error("duplicate funding coin {coin:?}")]
    DuplicateFunding { coin: CoinId },
    #[error("invalid channel open authorization for {0:?}")]
    BadAuthorization(Side),
    #[error("setup revision {actual} cannot take this step")]
    WrongStage { actual: u8 },
    #[error("funding, terms or an existing signature changed")]
    Conflict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSetup {
    network: NetworkId,
    funding: Funding,
    terms: ChannelTerms,
    stage: Stage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    Offered,
    Proposed(Box<PartyAuth>),
    Complete(Box<[PartyAuth; 2]>),
}

impl ChannelSetup {
    pub fn offer(
        network: NetworkId,
        funding: Funding,
        terms: ChannelTerms,
    ) -> Result<Self, SetupBundleError> {
        let mut coins = std::collections::BTreeSet::new();
        for coin in funding
            .get(hellas_kernel::Side::A)
            .iter()
            .chain(funding.get(hellas_kernel::Side::B).iter())
        {
            if !coins.insert(*coin) {
                return Err(SetupBundleError::DuplicateFunding { coin: *coin });
            }
        }
        Ok(Self {
            network,
            funding,
            terms,
            stage: Stage::Offered,
        })
    }

    pub const fn network(&self) -> NetworkId {
        self.network
    }
    pub const fn funding(&self) -> &Funding {
        &self.funding
    }
    pub const fn terms(&self) -> &ChannelTerms {
        &self.terms
    }
    pub const fn parties(&self) -> Parties {
        self.terms.parties
    }
    pub fn edge(&self) -> EdgeId {
        Tx::edge_id_of(&self.funding, &Terms::channel(self.terms))
    }
    pub fn setup_id(&self) -> SetupId {
        self.edge().into()
    }
    pub const fn revision(&self) -> u8 {
        match self.stage {
            Stage::Offered => 1,
            Stage::Proposed(_) => 2,
            Stage::Complete(_) => 3,
        }
    }

    pub fn consent(&self, side: Side, authority: Authority) -> PayloadHash {
        let body = Tx::open_hash(self.network, &self.funding, &Terms::channel(self.terms));
        consent_digest(self.network, body, side, authority)
    }

    pub fn sign(mut self, side: Side, auth: PartyAuth) -> Result<Self, SetupBundleError> {
        self.stage = match (&self.stage, side) {
            (Stage::Offered, Side::A) => Stage::Proposed(Box::new(auth)),
            (Stage::Proposed(first), Side::B) => {
                Stage::Complete(Box::new([first.as_ref().clone(), auth]))
            }
            _ => {
                return Err(SetupBundleError::WrongStage {
                    actual: self.revision(),
                });
            }
        };
        Ok(self)
    }

    fn auth(&self, side: Side) -> Option<&PartyAuth> {
        match (&self.stage, side) {
            (Stage::Proposed(auth), Side::A) => Some(auth),
            (Stage::Complete(auth), side) => Some(&auth[side.index()]),
            _ => None,
        }
    }

    pub fn check<V: SigVerifier>(&self, verifier: &V) -> Result<(), SetupBundleError> {
        for side in Side::ALL {
            if let Some(auth) = self.auth(side) {
                let digest = self.consent(side, auth.authority());
                if !verify_party(verifier, auth, self.terms.parties.get(side), digest) {
                    return Err(SetupBundleError::BadAuthorization(side));
                }
            }
        }
        Ok(())
    }

    pub fn check_extends(&self, previous: &Self) -> Result<(), SetupBundleError> {
        if self.revision() < previous.revision()
            || self.network != previous.network
            || self.terms != previous.terms
            || self.funding != previous.funding
            || Side::ALL
                .into_iter()
                .any(|side| previous.auth(side).is_some() && previous.auth(side) != self.auth(side))
        {
            return Err(SetupBundleError::Conflict);
        }
        Ok(())
    }

    pub fn open(&self) -> Option<Tx> {
        let Stage::Complete(auth) = &self.stage else {
            return None;
        };
        Some(Tx::open(
            self.funding.clone(),
            Terms::channel(self.terms),
            auth[0].clone(),
            auth[1].clone(),
        ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1, self.revision()];
        push(&mut bytes, &self.network);
        push(&mut bytes, &self.funding);
        push(&mut bytes, &self.terms);
        for side in Side::ALL {
            if let Some(auth) = self.auth(side) {
                push(&mut bytes, auth);
            }
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SetupBundleError> {
        let mut cursor = hellas_kernel::Cursor::new(bytes);
        if cursor.byte() != Some(1) {
            return Err(SetupBundleError::Malformed);
        }
        let revision = cursor
            .byte()
            .filter(|r| (1..=3).contains(r))
            .ok_or(SetupBundleError::Malformed)?;
        let network = cursor.network().ok_or(SetupBundleError::Malformed)?;
        let funding = cursor.field().ok_or(SetupBundleError::Malformed)?;
        let terms = cursor.field().ok_or(SetupBundleError::Malformed)?;
        let mut setup = Self::offer(network, funding, terms)?;
        for side in Side::ALL.into_iter().take(usize::from(revision - 1)) {
            setup = setup.sign(side, cursor.field().ok_or(SetupBundleError::Malformed)?)?;
        }
        if !cursor.is_empty() {
            return Err(SetupBundleError::Malformed);
        }
        Ok(setup)
    }

    pub fn digest(&self) -> Digest {
        crate::model::work::xfh(b"hellas.channel.setup.v1", &[&self.encode()])
    }
}

fn push<E: hellas_kernel::Encode>(out: &mut Vec<u8>, value: &E) {
    out.extend_from_slice(&crate::model::work::encode_kernel(value));
}
