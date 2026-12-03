//! A signed paid-channel offer with two independently funded sides.
use crate::model::acceptance::{ChainNotReady, TermsRefused};
use crate::model::grant::records::check_grant_provider;
use crate::model::{
    bundle::ChannelSetup,
    grant::records::{MAX_OFFER_BYTES, provider_bytes},
    work::xfh,
};
use hellas_auth::{Digest, PublicKey, Signature};
use hellas_kernel::{PayloadHash, Secp256k1Signer, Secp256k1Verifier};
use hellas_rpc::ProviderEnrollmentBundle;
use hellas_rpc::pb::work::{OfferRefusalCode, OfferRefused};
use hellas_rpc::protocol::value::{BoundedCborError, decode_canonical_bounded, encode_bounded};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Bind offer allocation to the client key and this exact transport connection.
pub fn request_digest(
    network: hellas_kernel::NetworkId,
    provider: hellas_rpc::ContentId,
    request: &hellas_rpc::pb::work::RequestOfferRequest,
    exporter: &[u8; 32],
) -> Digest {
    let coins: Vec<_> = request
        .funding_coins
        .iter()
        .flat_map(|coin| coin.iter().copied())
        .collect();
    hellas_auth::hash_tuple(
        "hellas.work.offer-request.v3",
        &[
            network.as_str().as_bytes(),
            provider.as_bytes(),
            &request.client_principal,
            &request.client_key,
            &request.client_delegation,
            &coins,
            &request.quoted_terms,
            exporter,
        ],
    )
}

/// Largest canonical [`TermsRefused`] an offer refusal carries.
pub const MAX_TERMS_REFUSED_BYTES: usize = 256;

impl ChainNotReady {
    const TRAILER: &str = "hellas-chain-not-ready-bin";

    /// A provider answers Unavailable while its chain is not ready, with the
    /// typed reason beside the sentence so the buyer reports the same cause.
    pub fn into_status(self) -> hellas_wire::WireStatus {
        let details = match encode_bounded(&self, MAX_TERMS_REFUSED_BYTES) {
            Ok(details) => details,
            Err(error) => return hellas_wire::WireStatus::internal(error.to_string()),
        };
        let mut status =
            hellas_wire::WireStatus::new(hellas_wire::WireCode::Unavailable, self.to_string());
        status.metadata.insert_bytes(Self::TRAILER, details);
        status
    }

    pub fn from_status(status: &hellas_wire::WireStatus) -> Option<Self> {
        let details = status.metadata().get(Self::TRAILER)?.as_bytes()?;
        decode_canonical_bounded(details, MAX_TERMS_REFUSED_BYTES).ok()
    }
}

/// Why a provider answered an offer request with neither a quote nor an
/// offer. Read by the client it refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OfferRefusal {
    #[error("the provider offers no paid channels now")]
    NoPolicy,
    #[error("the provider does not see the client funding of exactly {required} this offer needs")]
    NeedsFunding { required: u64 },
    #[error("the provider has no free coin of {required} to fund its side of the channel")]
    NoFundingAvailable { required: u64 },
    #[error("the provider already holds as many open offers as its policy allows")]
    OfferLimit,
    #[error("{}", .0.read_by(hellas_kernel::Side::A))]
    Terms(TermsRefused),
}

impl OfferRefusal {
    pub fn to_wire(self) -> Result<OfferRefused, BoundedCborError> {
        let (code, required, terms) = match self {
            Self::NoPolicy => (OfferRefusalCode::NoPolicy, 0, Vec::new()),
            Self::NeedsFunding { required } => {
                (OfferRefusalCode::NeedsFunding, required, Vec::new())
            }
            Self::NoFundingAvailable { required } => {
                (OfferRefusalCode::NoFundingAvailable, required, Vec::new())
            }
            Self::OfferLimit => (OfferRefusalCode::OfferLimit, 0, Vec::new()),
            Self::Terms(refused) => (
                OfferRefusalCode::TermsRefused,
                0,
                encode_bounded(&refused, MAX_TERMS_REFUSED_BYTES)?,
            ),
        };
        Ok(OfferRefused {
            code: code as i32,
            required,
            terms,
        })
    }

    /// `None` for an unassigned code, or terms that are absent, present
    /// on another code, or not one canonical [`TermsRefused`].
    pub fn from_wire(refused: &OfferRefused) -> Option<Self> {
        let code = OfferRefusalCode::try_from(refused.code).ok()?;
        if code != OfferRefusalCode::TermsRefused && !refused.terms.is_empty() {
            return None;
        }
        Some(match code {
            OfferRefusalCode::Unspecified => return None,
            OfferRefusalCode::NoPolicy => Self::NoPolicy,
            OfferRefusalCode::NeedsFunding => Self::NeedsFunding {
                required: refused.required,
            },
            OfferRefusalCode::NoFundingAvailable => Self::NoFundingAvailable {
                required: refused.required,
            },
            OfferRefusalCode::OfferLimit => Self::OfferLimit,
            OfferRefusalCode::TermsRefused => {
                Self::Terms(decode_canonical_bounded(&refused.terms, MAX_TERMS_REFUSED_BYTES).ok()?)
            }
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PaidOfferError {
    #[error("malformed paid offer")]
    Malformed,
    #[error("paid offer exceeds its size limit")]
    Size,
    #[error("paid offer enrollment differs from the payment provider")]
    Provider,
    #[error("paid offer signature is invalid")]
    Signature,
    #[error(transparent)]
    Setup(#[from] crate::model::bundle::SetupBundleError),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidOffer {
    #[serde(with = "provider_bytes")]
    pub provider: ProviderEnrollmentBundle,
    #[serde(with = "setup_bytes")]
    pub proposal: ChannelSetup,
    pub policy: crate::model::setup::ProviderChannelPolicy,
    pub addresses: Vec<String>,
}

impl PaidOffer {
    fn check(&self) -> Result<(), PaidOfferError> {
        self.proposal.check(&Secp256k1Verifier::new())?;
        let terms = self.proposal.terms();
        if self.policy.network != self.proposal.network() || self.policy.timing != terms.timing {
            return Err(PaidOfferError::Malformed);
        }
        self.policy
            .admit(self.proposal.edge(), *terms)
            .map_err(|_| PaidOfferError::Malformed)?;
        for worker in hellas_kernel::Side::ALL {
            let payer = worker.other();
            let cap = terms.side[payer.index()].cap;
            if cap == 0 {
                continue;
            }
            let price = self.policy.fixed_price;
            let limits = self.policy.channel_policy.for_payer(payer);
            if price > cap
                || price > terms.side[worker.index()].job_price_max
                || price > limits.compute_credit_limit
                || price > limits.delivery_credit_limit
            {
                return Err(PaidOfferError::Malformed);
            }
        }
        if self.proposal.revision() != 1
            || self.addresses.len() > 16
            || self
                .addresses
                .iter()
                .any(|a| a.len() > 512 || a.parse::<std::net::SocketAddr>().is_err())
        {
            return Err(PaidOfferError::Malformed);
        }
        check_grant_provider(&self.provider).map_err(|_| PaidOfferError::Provider)?;
        if self.provider.genesis.statement.producer_public_key
            != PublicKey::Secp256k1(
                self.proposal
                    .parties()
                    .get(hellas_kernel::Side::B)
                    .signer()
                    .to_bytes(),
            )
        {
            return Err(PaidOfferError::Provider);
        }
        Ok(())
    }

    fn digest(&self) -> Result<Digest, PaidOfferError> {
        let bytes = encode_bounded(self, MAX_OFFER_BYTES).map_err(|error| match error {
            BoundedCborError::OutputLimit => PaidOfferError::Size,
            _ => PaidOfferError::Malformed,
        })?;
        Ok(xfh(b"hellas.work.paid-offer.v3", &[&bytes]))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPaidOffer {
    offer: PaidOffer,
    signature: Signature,
}

impl SignedPaidOffer {
    pub fn sign(offer: PaidOffer, key: &Secp256k1Signer) -> Result<Self, PaidOfferError> {
        offer.check()?;
        if key.party_key()
            != offer
                .proposal
                .parties()
                .get(hellas_kernel::Side::B)
                .signer()
        {
            return Err(PaidOfferError::Provider);
        }
        let signature = Signature::Secp256k1(
            *key.sign(PayloadHash::from_bytes(*offer.digest()?.as_bytes()))
                .as_bytes(),
        );
        let signed = Self { offer, signature };
        signed.encode()?;
        Ok(signed)
    }

    pub fn offer(&self) -> &PaidOffer {
        &self.offer
    }

    /// Also used after JSON import; deserialization alone never confers trust.
    pub fn check(&self) -> Result<(), PaidOfferError> {
        self.offer.check()?;
        hellas_auth::signature::verify_digest_signature(
            &self.offer.provider.genesis.statement.producer_public_key,
            &self.signature,
            self.offer.digest()?,
        )
        .map_err(|_| PaidOfferError::Signature)
    }

    pub fn encode(&self) -> Result<Vec<u8>, PaidOfferError> {
        let bytes = encode_bounded(self, MAX_OFFER_BYTES).map_err(|error| match error {
            BoundedCborError::OutputLimit => PaidOfferError::Size,
            _ => PaidOfferError::Malformed,
        })?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PaidOfferError> {
        let signed: Self =
            decode_canonical_bounded(bytes, MAX_OFFER_BYTES).map_err(|error| match error {
                BoundedCborError::InputLimit => PaidOfferError::Size,
                _ => PaidOfferError::Malformed,
            })?;
        signed.check()?;
        Ok(signed)
    }
}

mod setup_bytes {
    use super::*;
    pub fn serialize<S: Serializer>(p: &ChannelSetup, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&p.encode())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ChannelSetup, D::Error> {
        ChannelSetup::decode(&serde_bytes::ByteBuf::deserialize(d)?).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_rpc::pb::work::RequestOfferRequest;
    #[test]
    fn offer_requests_bind_every_field_network_provider_and_live_exporter() {
        let key = Secp256k1Signer::from_secret_scalar([0x21; 32]).unwrap();
        let network = hellas_kernel::NetworkId::new("offer-request-test").unwrap();
        let provider = hellas_rpc::ContentId::from_bytes([9; 32]);
        let exporter = [8; 32];
        let mut original = RequestOfferRequest {
            quoted_terms: vec![],
            client_principal: hellas_auth::test_support::actors::FRIEND
                .principal()
                .as_bytes()
                .to_vec(),
            client_key: key.party_key().to_bytes().to_vec(),
            client_delegation: vec![3; 4],
            funding_coins: vec![vec![1; 32], vec![2; 32]],
            signature: vec![],
        };
        let digest = request_digest(network, provider, &original, &exporter);
        original.signature = key
            .sign(PayloadHash::from_bytes(*digest.as_bytes()))
            .as_bytes()
            .to_vec();
        let signature = Signature::Secp256k1(original.signature.as_slice().try_into().unwrap());
        let verify = |request: &RequestOfferRequest, network, provider, exporter| {
            hellas_auth::signature::verify_digest_signature(
                &hellas_auth::PublicKey::Secp256k1(key.party_key().to_bytes()),
                &signature,
                request_digest(network, provider, request, exporter),
            )
        };
        verify(&original, network, provider, &exporter).unwrap();
        for field in 0..5 {
            let mut changed = original.clone();
            match field {
                0 => {
                    changed.client_principal = hellas_auth::test_support::actors::ROOT
                        .principal()
                        .as_bytes()
                        .to_vec()
                }
                1 => {
                    changed.client_key = Secp256k1Signer::from_secret_scalar([0x22; 32])
                        .unwrap()
                        .party_key()
                        .to_bytes()
                        .to_vec()
                }
                2 => changed.client_delegation[0] ^= 1,
                3 => changed.funding_coins[0][0] ^= 1,
                _ => changed.funding_coins.swap(0, 1),
            }
            assert!(
                verify(&changed, network, provider, &exporter).is_err(),
                "signed field {field}"
            );
        }
        assert!(
            verify(
                &original,
                hellas_kernel::NetworkId::new("another-network").unwrap(),
                provider,
                &exporter
            )
            .is_err()
        );
        assert!(
            verify(
                &original,
                network,
                hellas_rpc::ContentId::from_bytes([7; 32]),
                &exporter
            )
            .is_err()
        );
        assert!(verify(&original, network, provider, &[6; 32]).is_err());
    }
}
