//! Verified application evidence; binding a handle does not grant future access.
use super::*;
use hellas_auth::authority::{
    AuthenticatedCaller, AuthenticatedSession, AuthorityError, AuthorityId, GrantId, Permission,
    ResourceId,
};

pub const WORK_EXECUTE: &str = "work.execute";

/// The configured allowance is an exact Work resource, including its policies.
/// It is independent of the application credential and client transport.
pub fn allowance_resource(authority: AuthorityId, allowance: GrantId) -> ResourceId {
    ResourceId(hellas_auth::hash_tuple(
        "hellas.work.allowance.resource.v1",
        &[authority.0.as_bytes(), &allowance.0],
    ))
}

#[derive(Clone)]
pub(crate) struct Access {
    evidence: Arc<Evidence>,
    pub(super) disconnected: Option<hellas_channel::work::admission::Cancellation>,
    authorization: GrantId,
}
enum Evidence {
    Native(AuthenticatedCaller),
    Session(Arc<AuthenticatedSession>, Digest),
}

impl Access {
    pub(crate) fn for_caller(caller: AuthenticatedCaller, authorization: GrantId) -> Self {
        Self {
            disconnected: None,
            evidence: Arc::new(Evidence::Native(caller)),
            authorization,
        }
    }
    pub(crate) fn for_session(
        session: Arc<AuthenticatedSession>,
        binding: Digest,
        authorization: GrantId,
    ) -> Self {
        Self {
            disconnected: None,
            evidence: Arc::new(Evidence::Session(session, binding)),
            authorization,
        }
    }
    pub(crate) fn content_roots(
        &self,
        store: &NodeStore,
        now: UnixMillis,
    ) -> Result<Vec<hellas_rpc::ContentId>, NodeStoreError> {
        let authority = store.state().authority();
        let grant = authority
            .grant(self.authorization)
            .ok_or(AuthorityError::Denied)?;
        let caller = self.caller(store, now)?;
        Ok(grant
            .spec()
            .permissions
            .iter()
            .filter(|p| {
                p.operation.as_str() == crate::content::READ
                    && authority
                        .authorize_caller(caller, self.authorization, p, now)
                        .is_ok()
            })
            .map(|p| hellas_rpc::ContentId::from_bytes(*p.resource.0.as_bytes()))
            .collect())
    }
    pub(super) fn decision(&self, action: &'static str) -> crate::audit::Decision {
        let credential = match self.evidence.as_ref() {
            Evidence::Native(caller) => caller.credential(),
            Evidence::Session(session, _) => session.credential(),
        };
        crate::audit::Decision::new(action, Some(self.authorization), Some(credential))
    }
    pub(super) fn observe(
        &self,
        decision: &mut crate::audit::Decision,
        store: &NodeStore,
        now: UnixMillis,
    ) {
        decision.observe(store.state().authority(), self.caller(store, now).ok(), now);
    }
    pub(super) fn application<'a>(
        &'a self,
        store: &NodeStore,
        now: UnixMillis,
    ) -> Result<(&'a AuthenticatedCaller, GrantId), NodeStoreError> {
        Ok((self.caller(store, now)?, self.authorization))
    }
    /// Identify the proposal owner even after its execution rights expire.
    /// This evidence only permits discarding that actor's signed staged proposal.
    pub(super) fn proposal_owner(&self) -> Result<ChannelClient, NodeStoreError> {
        let caller = match self.evidence.as_ref() {
            Evidence::Native(caller) => caller,
            Evidence::Session(session, binding) => session.bound_caller(*binding)?,
        };
        Ok(ChannelClient::of(caller)?)
    }

    pub(crate) fn caller<'a>(
        &'a self,
        store: &NodeStore,
        now: UnixMillis,
    ) -> Result<&'a AuthenticatedCaller, NodeStoreError> {
        if self
            .disconnected
            .as_ref()
            .is_some_and(|closed| closed.is_cancelled())
        {
            return Err(AuthorityError::Denied.into());
        }
        Ok(match self.evidence.as_ref() {
            Evidence::Native(caller) => caller,
            Evidence::Session(session, binding) => {
                session.authenticate(store.state().authority(), *binding, now)?
            }
        })
    }
    pub(crate) fn authorize_channel(
        &self,
        store: &NodeStore,
        channel: ChannelId,
        now: UnixMillis,
    ) -> Result<UnixMillis, NodeStoreError> {
        let binding = store
            .state()
            .channel_binding(channel)
            .ok_or(AuthorityError::Denied)?;
        let expires = self.authorize(store, binding.grant, now)?;
        if Some(binding.client) != ChannelClient::of(self.caller(store, now)?).ok() {
            return Err(AuthorityError::Denied.into());
        }
        // A reset retires the old channel for execution and delivery. Its
        // admission and accounting facts remain available for settlement.
        if store.state().generation(binding.grant) != Some(binding.generation) {
            return Err(GrantError::Generation.into());
        }
        Ok(expires)
    }
    pub(crate) fn authorize(
        &self,
        store: &NodeStore,
        allowance: GrantId,
        now: UnixMillis,
    ) -> Result<UnixMillis, NodeStoreError> {
        self.authorize_permission(
            store,
            WORK_EXECUTE,
            crate::operations::Operation::named(WORK_EXECUTE)?
                .permission(store.state().authority().authority(), Some(allowance))?,
            now,
        )
    }
    pub(crate) fn authorize_permission(
        &self,
        store: &NodeStore,
        operation: &'static str,
        permission: Permission,
        now: UnixMillis,
    ) -> Result<UnixMillis, NodeStoreError> {
        let mut decision = self.decision(operation);
        let result = (|| {
            store.check_authority()?;
            let now = store.time(now)?;
            self.observe(&mut decision, store, now);
            let authority = store.state().authority();
            let caller = self.caller(store, now)?;
            let lineage =
                authority.authorize_caller(caller, self.authorization, &permission, now)?;
            let mut expires = caller.expires();
            if let Evidence::Session(session, _) = self.evidence.as_ref() {
                expires = expires.min(session.expires());
            }
            for (id, _) in lineage {
                let grant = authority.grant(id).ok_or(AuthorityError::Denied)?;
                expires = expires.min(grant.spec().expires);
            }
            Ok(expires)
        })();
        decision.finish(result)
    }
}

/// A caller-bound native/RPC handle. Every operation checks current authority
/// under the node writer; retaining this handle never retains revoked rights.
#[derive(Clone)]
pub struct GrantWork {
    pub(crate) service: GrantService,
    pub(crate) access: Access,
}
impl GrantService {
    pub fn for_caller(&self, caller: AuthenticatedCaller, authorization: GrantId) -> GrantWork {
        self.with_evidence(Evidence::Native(caller), authorization)
    }

    /// Hosts supply their connection-owned session and independently derived binding.
    pub fn for_session(
        &self,
        session: AuthenticatedSession,
        binding: Digest,
        authorization: GrantId,
    ) -> GrantWork {
        self.with_evidence(Evidence::Session(Arc::new(session), binding), authorization)
    }

    fn with_evidence(&self, evidence: Evidence, authorization: GrantId) -> GrantWork {
        GrantWork {
            service: self.clone(),
            access: Access {
                disconnected: None,
                evidence: Arc::new(evidence),
                authorization,
            },
        }
    }
}
impl GrantWork {
    /// Bind jobs at acceptance, including the gap before result delivery starts.
    pub fn on_connection(
        mut self,
        disconnected: hellas_channel::work::admission::Cancellation,
    ) -> Self {
        self.access.disconnected = Some(disconnected);
        self
    }
    /// Hosts recheck their session before decoding another RPC. Exact execution
    /// permission is still checked under the writer at each protected effect.
    pub async fn authenticate(&self) -> Result<(), NodeStoreError> {
        let mut decision = self.access.decision("work.authenticate");
        let result = async {
            let (store, now) = self.service.node.lock().await?;
            self.access.observe(&mut decision, &store, now);
            store
                .state()
                .authority()
                .record_caller(self.access.caller(&store, now)?, now)?;
            Ok(())
        }
        .await;
        decision.finish(result)
    }
    pub async fn standing(&self, request: &GetStandingRequest) -> GetStandingResponse {
        self.service.standing(&self.access, request).await
    }
    pub async fn accept(&self, request: &AcceptWorkRequest) -> AcceptWorkResponse {
        self.service.accept(&self.access, request).await
    }
    pub fn stream(&self, request: StreamResultRequest) -> PaidResultStream {
        self.service.stream(self.access.clone(), request)
    }
    pub async fn cancel(
        &self,
        request: &hellas_rpc::pb::work::CancelWorkRequest,
    ) -> hellas_rpc::pb::work::CancelWorkResponse {
        self.service.cancel(&self.access, request).await
    }
}
