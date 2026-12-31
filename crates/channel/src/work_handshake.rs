//! Exchange the revisions for one bilateral channel open. The offer commits both funding
//! lists and all terms. Each side saves its signature before the other can see it, and a
//! repeated message is answered with the saved revision.

use hellas_kernel::Side;
use hellas_wire::WireStatus;

use crate::model::bundle::{ChannelSetup, SetupBundleError};
use crate::work::{Refusal, WorkRefusal};
use crate::work_store::{SetupDriver, SetupState, SetupStateError, WorkStoreError};
use hellas_rpc::pb::work::{
    ExchangeSetupRequest, ExchangeSetupResponse, SetupAdvanced, WorkRefused,
    exchange_setup_response::Outcome,
};

/// Why one endpoint could not take a step of the handshake.
#[derive(Debug, thiserror::Error)]
pub enum SetupExchangeError {
    #[error("the peer refused as {refusal}: {reason}")]
    Refused {
        refusal: WorkRefusal,
        /// The peer's own text, unchecked.
        reason: String,
    },
    /// The response was not one of the shapes the service defines.
    #[error("the peer's response has no readable {0}")]
    Malformed(&'static str),
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    #[error("the setup call failed: {0}")]
    Transport(#[from] WireStatus),
}

impl SetupDriver {
    /// Adds this side's signature.
    pub async fn sign(&self) -> Result<SetupState, WorkStoreError> {
        let signer = &self.resources().signer;
        let (state, ()) = self.step(|state| state.sign(signer)).await?;
        Ok(state)
    }

    /// Saves the provider's signature it answered with.
    pub async fn accept_exchange(
        &self,
        response: ExchangeSetupResponse,
    ) -> Result<SetupState, SetupExchangeError> {
        let bundle = match response.outcome {
            Some(Outcome::Advanced(advanced)) => advanced.bundle,
            Some(Outcome::Refused(refused)) => {
                return Err(SetupExchangeError::Refused {
                    refusal: WorkRefusal::from_code(refused.code)
                        .ok_or(SetupExchangeError::Malformed("refusal code"))?,
                    reason: refused.reason,
                });
            }
            None => return Err(SetupExchangeError::Malformed("outcome")),
        };
        let bundle = ChannelSetup::decode(&bundle)
            .ok()
            .filter(|bundle| bundle.signed_by(Side::B))
            .ok_or(SetupExchangeError::Malformed("countersigned setup"))?;
        let (state, ()) = self.step(|state| state.extend(bundle)).await?;
        Ok(state)
    }

    /// Answers a client that sent its signature with the revision that carries both.
    pub async fn exchange(&self, request: &ExchangeSetupRequest) -> ExchangeSetupResponse {
        let outcome = match self.countersign(request).await.map_err(Refusal::from) {
            Ok(bundle) => Outcome::Advanced(SetupAdvanced { bundle }),
            Err(refusal) => Outcome::Refused(WorkRefused {
                grant: None,
                code: refusal.code.code() as i32,
                reason: refusal.reason,
            }),
        };
        ExchangeSetupResponse {
            outcome: Some(outcome),
        }
    }

    /// Saves the client's signature with this side's own, and only then
    /// returns the revision that carries both.
    async fn countersign(&self, request: &ExchangeSetupRequest) -> Result<Vec<u8>, WorkStoreError> {
        let bundle = ChannelSetup::decode(&request.bundle).map_err(SetupStateError::from)?;
        if !bundle.signed_by(Side::A) {
            let unsigned = SetupBundleError::BadAuthorization(Side::A);
            return Err(SetupStateError::from(unsigned).into());
        }
        let signer = &self.resources().signer;
        let (state, ()) = self
            .step(|state| {
                state.extend(bundle)?;
                state.sign(signer)
            })
            .await?;
        Ok(state.bundle().encode())
    }
}
