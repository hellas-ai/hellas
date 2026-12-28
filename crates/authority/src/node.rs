//! Checked authority service sharing the node's existing durable writer.
use crate::authenticator::Authenticator;
use crate::operations::validate_scope;
use crate::work_store::grant::{NodeStore, NodeStoreError};
use commonware_runtime::Clock as _;
use hellas_admission::Revision;
use hellas_auth::authority::*;
use hellas_auth::{Digest, ProducerSigningKey};
use hellas_channel::endpoint_lock::{EndpointGuard, EndpointLock};
use std::sync::Arc;
mod host;
pub use host::{
    GATEWAY_INVOKE, HOST_CANCEL_JOB, HOST_CONFIGURE, HOST_PROVIDER_BIND, HOST_STATUS,
    MachineCapacity, NodeStatus, host_resource, machine_resource,
};

/// The key a client proves an authority session with.
#[derive(Clone, Copy)]
pub enum SessionKey<'a> {
    /// The credential subject's passkey: a passkey session, as step-up needs.
    Passkey(&'a dyn Authenticator),
    /// The node key the credential is bound to: a daily session.
    Node(&'a ProducerSigningKey),
}

impl SessionKey<'_> {
    /// Answer `challenge` for `credential`, after checking it names the
    /// expected authority and this connection's binding.
    pub async fn prove(
        self,
        challenge: &SessionChallenge,
        authority: AuthorityId,
        binding: Digest,
        credential: CredentialId,
    ) -> Result<SessionProof, AuthorityError> {
        match self {
            Self::Node(key) => challenge.sign_daily(authority, binding, credential, key),
            Self::Passkey(passkey) => {
                let digest = challenge.proof_digest(authority, binding, credential)?;
                passkey.assert(digest).await.map(SessionProof::Passkey)
            }
        }
    }
}

/// Cloneable service handle, not caller authority. No method exposes a mutable
/// store or accepts a caller identity/record in place of verified evidence.
#[derive(Clone)]
pub struct NodeCoordinator {
    pub(crate) store: Arc<EndpointLock<NodeStore>>,
    configuration_gate: Arc<tokio::sync::RwLock<()>>,
    pub(crate) administration_failure: Arc<std::sync::OnceLock<Arc<NodeStoreError>>>,
    pub(crate) context: Arc<commonware_runtime::tokio::Context>,
}

impl NodeCoordinator {
    /// Assemble after explicit bootstrap/open, before starting listeners.
    pub fn new(store: NodeStore, context: commonware_runtime::tokio::Context) -> Self {
        Self {
            store: Arc::new(EndpointLock::new(store)),
            configuration_gate: Arc::new(tokio::sync::RwLock::new(())),
            administration_failure: Arc::default(),
            context: Arc::new(context),
        }
    }

    /// Keep a resource policy and its selected runtime in the same published configuration.
    pub async fn configuration_admission(&self) -> impl Send + use<> {
        self.configuration_gate.clone().read_owned().await
    }

    /// Hold across configuration commit, activation and publication; prepare first.
    /// Acquire before the authority writer, as admission does.
    pub async fn configuration_publication(&self) -> impl Send + use<> {
        self.configuration_gate.clone().write_owned().await
    }

    /// Close a standalone writer after its services have drained.
    pub async fn close(&self) {
        let _changed = self.store.announce();
        self.store.lock_for_shutdown().await.close().await;
    }

    /// Composition identity: two services must retain the same writer, not
    /// independently open the same authority store.
    pub fn shares_writer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.store, &other.store)
    }

    /// The current owner's principal, read from this node's live authority.
    /// Trusted local services use this handle rather than retaining bootstrap identity.
    pub async fn owner(&self) -> Result<PrincipalId, NodeStoreError> {
        let (store, _) = self.lock().await?;
        let authority = store.state().authority();
        authority
            .grant(authority.root_grant())
            .map(|grant| grant.spec().subject)
            .ok_or(NodeStoreError::Malformed)
    }

    /// The bound provider enrollment, if any; it changes only through binding.
    pub async fn provider(
        &self,
    ) -> Result<Option<hellas_rpc::ProviderEnrollmentBundle>, NodeStoreError> {
        let (store, _) = self.lock().await?;
        Ok(store.state().provider().ok().cloned())
    }

    /// Current owner-approved paid terms; callers retain a snapshot per offer.
    pub async fn paid_policy(
        &self,
    ) -> Result<Option<hellas_channel::model::paid_policy::StoredPaidPolicy>, NodeStoreError> {
        let (store, _) = self.lock().await?;
        Ok(store.state().paid_policy().cloned())
    }

    /// Validate a host's configured enrollment before attaching a service.
    pub async fn check_provider(
        &self,
        enrollment: &hellas_rpc::ProviderEnrollmentBundle,
    ) -> Result<(), NodeStoreError> {
        let (store, _) = self.lock().await?;
        if store.state().provider()? != enrollment {
            return Err(crate::model::grant::records::GrantError::Audience.into());
        }
        Ok(())
    }

    pub(crate) async fn writer(&self) -> Result<EndpointGuard<'_, NodeStore>, NodeStoreError> {
        self.store
            .lock()
            .await
            .map_err(|_| NodeStoreError::WriterPoisoned)
    }

    pub(crate) async fn lock(
        &self,
    ) -> Result<(EndpointGuard<'_, NodeStore>, UnixMillis), NodeStoreError> {
        let store = self.writer().await?;
        store.check_authority()?;
        let now = store.time(self.now())?;
        Ok((store, now))
    }

    /// The node's runtime context. Services that serve this node's sessions
    /// time them on it rather than holding a clock of their own.
    pub fn context(&self) -> Arc<commonware_runtime::tokio::Context> {
        self.context.clone()
    }

    /// Wall time from the runtime clock.
    pub(crate) fn now(&self) -> UnixMillis {
        UnixMillis::from(self.context.current())
    }

    /// Observe fresh time after a wait, including settlement of already-dispatched work.
    pub(crate) fn observed_time(&self, store: &NodeStore) -> UnixMillis {
        self.now().max(store.state().now())
    }

    async fn checked<T>(
        &self,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        action: &'static str,
        operation: impl AsyncFnOnce(&mut NodeStore, UnixMillis) -> Result<T, NodeStoreError>,
    ) -> Result<T, NodeStoreError> {
        let mut decision =
            crate::audit::Decision::new(action, Some(authorization), Some(caller.credential()));
        let result = async {
            let (mut store, now) = self.lock().await?;
            decision.observe(store.state().authority(), Some(caller), now);
            operation(&mut store, now).await.map_err(|error| {
                // Record the cause under the writer, before a grant task can
                // observe just the poisoned connection during completion.
                if error.storage_outcome()
                    == Some(hellas_channel::work_store::StorageOutcome::Uncertain)
                {
                    let cause = self.administration_failure.get_or_init(|| Arc::new(error));
                    NodeStoreError::Completion(cause.clone())
                } else {
                    error
                }
            })
        }
        .await;
        decision.finish(result)
    }

    /// Secret-only authentication; only `gateway.invoke` bearer credentials qualify.
    pub async fn authenticate(
        &self,
        secret: &CredentialSecret,
    ) -> Result<AuthenticatedCaller, NodeStoreError> {
        let mut decision =
            crate::audit::Decision::new("credential.authenticate", None, Some(secret.id()));
        let result = async {
            let (store, now) = self.lock().await?;
            let authority = store.state().authority();
            decision.observe(authority, None, now);
            let caller = authority.authenticate(secret, now)?;
            decision.observe(authority, Some(&caller), now);
            Ok(caller)
        }
        .await;
        decision.finish(result)
    }

    /// In-process authentication with exactly the proof a remote session needs.
    pub async fn authenticate_session(
        &self,
        secret: &CredentialSecret,
        key: SessionKey<'_>,
    ) -> Result<AuthenticatedCaller, NodeStoreError> {
        self.authenticate_local(secret, key, false).await
    }
    pub async fn authenticate_work(
        &self,
        secret: &CredentialSecret,
        key: &ProducerSigningKey,
    ) -> Result<AuthenticatedCaller, NodeStoreError> {
        self.authenticate_local(secret, SessionKey::Node(key), true)
            .await
    }
    async fn authenticate_local(
        &self,
        secret: &CredentialSecret,
        key: SessionKey<'_>,
        work: bool,
    ) -> Result<AuthenticatedCaller, NodeStoreError> {
        // No transport exists to bind; the challenge nonce keeps each proof fresh.
        let binding = Digest::hash(b"hellas.auth.in-process.v1");
        let pending = self.begin_authentication(binding).await?;
        let pending = if work { pending.for_work() } else { pending };
        let authority = pending.challenge().authority;
        let proof = key
            .prove(pending.challenge(), authority, binding, secret.id())
            .await?;
        Ok(self
            .complete_authentication(pending, binding, secret, &proof)
            .await?
            .into_caller())
    }

    /// Hosts must admit the connection and reserve its one pending slot first.
    pub async fn begin_authentication(
        &self,
        binding: Digest,
    ) -> Result<PendingAuthentication, NodeStoreError> {
        let (store, now) = self.lock().await?;
        Ok(store
            .state()
            .authority()
            .begin_authentication(binding, now)?)
    }

    pub async fn complete_authentication(
        &self,
        pending: PendingAuthentication,
        binding: Digest,
        secret: &CredentialSecret,
        proof: &SessionProof,
    ) -> Result<AuthenticatedSession, NodeStoreError> {
        let mut decision =
            crate::audit::Decision::new("session.authenticate", None, Some(secret.id()));
        let result = async {
            let (store, now) = self.lock().await?;
            let authority = store.state().authority();
            decision.observe(authority, None, now);
            let session = pending.complete(authority, binding, secret, proof, now)?;
            decision.observe(
                authority,
                session.authenticate(authority, binding, now).ok(),
                now,
            );
            Ok(session)
        }
        .await;
        decision.finish(result)
    }

    pub async fn session_caller<'a>(
        &self,
        session: &'a AuthenticatedSession,
        binding: Digest,
    ) -> Result<&'a AuthenticatedCaller, NodeStoreError> {
        let mut decision =
            crate::audit::Decision::new("session.validate", None, Some(session.credential()));
        let result = async {
            let (store, now) = self.lock().await?;
            let authority = store.state().authority();
            decision.observe(authority, None, now);
            let caller = session.authenticate(authority, binding, now)?;
            decision.observe(authority, Some(caller), now);
            Ok(caller)
        }
        .await;
        decision.finish(result)
    }

    /// Bounded, current administration metadata; never secret or verifier material.
    pub async fn inspect(
        &self,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        query: InspectionQuery,
    ) -> Result<AuthorityInspection, NodeStoreError> {
        self.checked(
            caller,
            authorization,
            "authority.inspect",
            async |store, now| {
                Ok(store
                    .state()
                    .authority()
                    .inspect(caller, authorization, &query, now)?)
            },
        )
        .await
    }

    pub async fn grant(
        &self,
        caller: &AuthenticatedCaller,
        command: GrantCommand,
    ) -> Result<AdministrationRecord, NodeStoreError> {
        let _changed = self.store.announce();
        let (authorization, action) = match &command {
            GrantCommand::Issue { authorization, .. } => (*authorization, GRANT_ISSUE),
            GrantCommand::Delegate { parent, .. } => (*parent, "grant.delegate"),
            GrantCommand::Revise { authorization, .. } => (*authorization, "grant.revise"),
            GrantCommand::Revoke { authorization, .. } => (*authorization, GRANT_REVOKE),
        };
        self.checked(caller, authorization, action, async |store, now| {
            match &command {
                GrantCommand::Issue { spec, .. }
                | GrantCommand::Revise { spec, .. }
                | GrantCommand::Delegate { spec, .. } => validate_scope(store.state(), spec)?,
                GrantCommand::Revoke { .. } => {}
            }
            store
                .administer_authority(caller, AdministrationCommand::Grant(command), now)
                .await
        })
        .await
    }

    /// Commit a client-prepared verifier; the issuing client retains the secret.
    pub async fn issue_credential(
        &self,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        credential: Credential,
    ) -> Result<AdministrationRecord, NodeStoreError> {
        let _changed = self.store.announce();
        self.checked(
            caller,
            authorization,
            CREDENTIAL_ISSUE,
            async |store, now| {
                validate_scope(store.state(), credential.scope())?;
                store
                    .administer_authority(
                        caller,
                        AdministrationCommand::Credential(CredentialCommand::Issue {
                            authorization,
                            credential: Box::new(credential),
                        }),
                        now,
                    )
                    .await
            },
        )
        .await
    }

    pub async fn revoke_credential(
        &self,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        id: CredentialId,
        expected: Revision,
    ) -> Result<AdministrationRecord, NodeStoreError> {
        let _changed = self.store.announce();
        self.checked(
            caller,
            authorization,
            CREDENTIAL_REVOKE,
            async |store, now| {
                store
                    .administer_authority(
                        caller,
                        AdministrationCommand::Credential(CredentialCommand::Revoke {
                            authorization,
                            id,
                            expected,
                        }),
                        now,
                    )
                    .await
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests;
