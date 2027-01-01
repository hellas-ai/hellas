//! Routes authenticated Work requests to the configured funding authority.
use hellas_rpc::pb::work::Refusable;

use crate::paid_provider::{MountedWork, MountedWorkService};
use hellas_authority::grant_service::{GrantService, GrantWork};
use hellas_rpc::call::{WithTrailer, with_trailer as wt};
use hellas_rpc::pb::work::{
    AcceptWorkRequest, AcceptWorkResponse, AdmitCertificateRequest, AdmitCertificateResponse,
    CancelWorkRequest, CancelWorkResponse, ExchangeSetupRequest, ExchangeSetupResponse,
    FundingKind, GetStandingRequest, GetStandingResponse, StreamResultRequest, WorkRefusalCode,
    WorkRefused, WorkRoute,
};
use hellas_rpc::services::work::WorkHandler;
use hellas_rpc::services::work_setup::WorkSetupHandler;
use hellas_wire::{TransportContext, WireCode, WireStatus};
use std::sync::Arc;
use tokio::sync::Semaphore;
mod admission;
mod connection;
use connection::ConnectionWork;
pub use connection::WorkConnection;

/// Hosts select available fundings before serving. Each connection then proves
/// and retains exactly one funding mode before ordinary Work RPC is exposed.
#[derive(Clone)]
pub struct WorkRouter {
    grants: Option<GrantService>,
    payment: Option<MountedWork>,
    slots: Arc<Semaphore>,
    pending: Arc<Semaphore>,
    public: Arc<Semaphore>,
    unverified: admission::UnverifiedAdmission,
    /// Times each connection's handshake and its admission.
    context: Arc<commonware_runtime::tokio::Context>,
}
impl WorkRouter {
    pub fn grants(grants: GrantService, context: commonware_runtime::tokio::Context) -> Self {
        Self::new(Some(grants), None, context)
    }
    pub fn payment(payment: MountedWork, context: commonware_runtime::tokio::Context) -> Self {
        Self::new(None, Some(payment), context)
    }
    pub fn both(
        payment: MountedWork,
        grants: GrantService,
        context: commonware_runtime::tokio::Context,
    ) -> Self {
        Self::new(Some(grants), Some(payment), context)
    }
    fn new(
        grants: Option<GrantService>,
        payment: Option<MountedWork>,
        context: commonware_runtime::tokio::Context,
    ) -> Self {
        let public_slots = if grants.is_some() { 64 } else { 128 };
        Self {
            context: Arc::new(context),
            grants,
            payment,
            slots: Arc::new(Semaphore::new(128)),
            pending: Arc::new(Semaphore::new(16)),
            // Public payment-mode selection proves no application identity.
            // It cannot consume the capacity reserved for authenticated grants.
            public: Arc::new(Semaphore::new(public_slots)),
            unverified: Default::default(),
        }
    }
    pub fn grant_service(&self) -> Option<&GrantService> {
        self.grants.as_ref()
    }
}

enum Handler<'a> {
    Grants(&'a GrantWork),
    Payment(MountedWorkService),
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
pub struct UnmountedWork;

pub(crate) fn not_ready() -> WorkRefused {
    WorkRefused {
        grant: None,
        code: WorkRefusalCode::NotReady as i32,
        reason: "work state is not mounted".to_string(),
    }
}

fn not_mounted() -> WireStatus {
    WireStatus::new(WireCode::Unavailable, "work authority is not mounted")
}

impl WorkSetupHandler for UnmountedWork {
    async fn request_offer(
        &self,
        _request: hellas_rpc::pb::work::RequestOfferRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<hellas_rpc::pb::work::RequestOfferResponse>> + Send, WireStatus>
    {
        Ok(hellas_rpc::pb::work::RequestOfferResponse {
            outcome: Some(
                hellas_rpc::pb::work::request_offer_response::Outcome::Refused(
                    hellas_channel::model::offer::OfferRefusal::NoPolicy
                        .to_wire()
                        .map_err(|error| {
                            WireStatus::new(WireCode::Unavailable, error.to_string())
                        })?,
                ),
            ),
        })
    }

    async fn exchange_setup(
        &self,
        _request: ExchangeSetupRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<ExchangeSetupResponse>> + Send, WireStatus> {
        Ok(ExchangeSetupResponse::refused(not_ready()))
    }
}

impl WorkHandler for UnmountedWork {
    async fn agree_close(
        &self,
        request: hellas_rpc::pb::work::AgreeCloseRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::AgreeCloseResponse>> + Send,
        hellas_wire::WireStatus,
    > {
        let _ = (request, context);
        Err::<hellas_rpc::pb::work::AgreeCloseResponse, _>(hellas_wire::WireStatus::new(
            hellas_wire::WireCode::FailedPrecondition,
            "a paid channel is required",
        ))
    }

    async fn get_standing(
        &self,
        _request: GetStandingRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<GetStandingResponse>> + Send, WireStatus> {
        Ok(GetStandingResponse::refused(not_ready()))
    }

    async fn accept_work(
        &self,
        _request: AcceptWorkRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AcceptWorkResponse>> + Send, WireStatus> {
        // A refusal says that the proposal was not accepted. Without the
        // channel's state nobody can tell.
        Err::<AcceptWorkResponse, _>(not_mounted())
    }

    async fn stream_result(
        &self,
        _request: StreamResultRequest,
        _context: TransportContext,
    ) -> Result<hellas_channel::work::PaidResultStream, WireStatus> {
        Err(not_mounted())
    }

    async fn cancel_work(
        &self,
        _request: CancelWorkRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<CancelWorkResponse>> + Send, WireStatus> {
        Ok(CancelWorkResponse::refused(not_ready()))
    }

    async fn admit_certificate(
        &self,
        _request: AdmitCertificateRequest,
        _context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AdmitCertificateResponse>> + Send, WireStatus> {
        Ok(AdmitCertificateResponse::refused(not_ready()))
    }
}

impl WorkHandler for ConnectionWork {
    async fn agree_close(
        &self,
        request: hellas_rpc::pb::work::AgreeCloseRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::AgreeCloseResponse>> + Send,
        hellas_wire::WireStatus,
    > {
        match self.handler(&context, request.route.as_ref()).await? {
            Handler::Payment(service) => wt(service.agree_close(request, context)).await,
            _ => wt(UnmountedWork.agree_close(request, context)).await,
        }
    }

    async fn get_standing(
        &self,
        request: GetStandingRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<GetStandingResponse>> + Send, WireStatus> {
        match self.handler(&context, request.route.as_ref()).await? {
            Handler::Grants(service) => wt(service.get_standing(request, context)).await,
            Handler::Payment(service) => wt(service.get_standing(request, context)).await,
            Handler::Unavailable => wt(UnmountedWork.get_standing(request, context)).await,
        }
    }
    async fn accept_work(
        &self,
        request: AcceptWorkRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AcceptWorkResponse>> + Send, WireStatus> {
        match self.handler(&context, request.route.as_ref()).await? {
            Handler::Grants(service) => wt(service.accept_work(request, context)).await,
            Handler::Payment(service) => {
                let response = wt(service.accept_work(request, context)).await?;
                // Accepted paid work proves current channel authority. Merely
                // selecting payment mode or receiving a refusal does not.
                if matches!(
                    response.response.outcome.as_ref(),
                    Some(hellas_rpc::pb::work::accept_work_response::Outcome::Accepted(_))
                ) && let Ok(mut unverified) = self.unverified.lock()
                    && let Some(unverified) = unverified.take()
                {
                    unverified.authenticated();
                }
                Ok(response)
            }
            Handler::Unavailable => wt(UnmountedWork.accept_work(request, context)).await,
        }
    }

    async fn admit_certificate(
        &self,
        request: AdmitCertificateRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<AdmitCertificateResponse>> + Send, WireStatus> {
        match self.handler(&context, request.route.as_ref()).await? {
            Handler::Grants(service) => wt(service.admit_certificate(request, context)).await,
            Handler::Payment(service) => wt(service.admit_certificate(request, context)).await,
            Handler::Unavailable => wt(UnmountedWork.admit_certificate(request, context)).await,
        }
    }
    async fn cancel_work(
        &self,
        request: CancelWorkRequest,
        context: TransportContext,
    ) -> Result<impl Into<WithTrailer<CancelWorkResponse>> + Send, WireStatus> {
        match self.handler(&context, request.route.as_ref()).await? {
            Handler::Grants(service) => wt(service.cancel_work(request, context)).await,
            Handler::Payment(service) => wt(service.cancel_work(request, context)).await,
            Handler::Unavailable => wt(UnmountedWork.cancel_work(request, context)).await,
        }
    }
    async fn stream_result(
        &self,
        request: StreamResultRequest,
        context: TransportContext,
    ) -> Result<hellas_channel::work::PaidResultStream, WireStatus> {
        match self.handler(&context, request.route.as_ref()).await? {
            Handler::Grants(service) => service.stream_result(request, context).await,
            Handler::Payment(service) => service.stream_result(request, context).await,
            Handler::Unavailable => UnmountedWork.stream_result(request, context).await,
        }
    }
}
