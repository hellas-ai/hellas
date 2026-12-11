//! A light-client client that can only read: the type
//! [`super::Connection::read`] hands its operation. It lives in its own
//! module so that nothing else in `client`, the operations included, can
//! reach the full client it wraps.
use hellas_rpc::{
    call::StreamingCall,
    pb::{chain::*, services::light_client::LightClientClientImpl},
};
use hellas_wire::mux::MuxTransport;

/// A light-client client that can only read. [`super::Connection::read`] may run
/// its operation twice, so the operation gets one of these rather than a
/// full client: it cannot submit, and running it again changes nothing.
pub(crate) struct ReadClient(LightClientClientImpl<MuxTransport>);

impl ReadClient {
    /// Only [`super::Connection::read`] makes one. The full client stays in
    /// this module, so the operation it hands one to cannot reach it.
    pub(super) fn new(client: LightClientClientImpl<MuxTransport>) -> Self {
        Self(client)
    }
}

macro_rules! reads {
    ($($method:ident($request:ty) -> $response:ty;)*) => {
        impl ReadClient {$(
            pub(crate) async fn $method(
                &self,
                request: $request,
            ) -> Result<$response, hellas_wire::WireStatus> {
                self.0.$method(request).await
            }
        )*}
    };
}

reads! {
    get_object_proofs(GetObjectProofsRequest) -> GetObjectProofsResponse;
    get_objects(GetObjectProofsRequest) -> GetObjectsResponse;
    get_finalization(GetFinalizationRequest) -> GetFinalizationResponse;
    get_latest_block(GetLatestBlockRequest) -> GetLatestBlockResponse;
    get_finalized_block(GetFinalizedBlockRequest) -> GetFinalizedBlockResponse;
    get_applied_finalized_block(GetFinalizedBlockRequest) -> GetFinalizedBlockResponse;
    get_validators(GetValidatorsRequest) -> GetValidatorsResponse;
    get_consensus_info(GetConsensusInfoRequest) -> GetConsensusInfoResponse;
    get_relay_info(GetRelayInfoRequest) -> GetRelayInfoResponse;
    subscribe_finalized(GetLatestBlockRequest) -> StreamingCall<GetFinalizedBlockResponse>;
    subscribe_activity(SubscribeActivityRequest) -> StreamingCall<ActivityEvent>;
}
