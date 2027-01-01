//! Setting up, recovering and inspecting a home's provider, without a listener.
use super::super::clock::ClockBound;
use super::*;
use crate::model::grant::records::check_grant_provider;
use hellas_auth::authority::{
    AuthorityInspection, AuthorityState, Credential, CredentialHolder, CredentialSecret, GrantId,
    GrantSpec, InspectionQuery, NodeKey, PasskeyAssertion, RecoveryCommand,
};
use hellas_private::FileLock;
use hellas_storage::home::HomeDatabase;
use serde::{Deserialize, Serialize};

/// The right to change a home's provider. There is one at a time, whichever
/// process asks for it, and the store that was opened with it keeps it.
pub struct ProviderLease {
    database: HomeDatabase,
    _lock: FileLock,
}

impl ProviderLease {
    pub fn acquire(database: &HomeDatabase) -> Result<Self, NodeStoreError> {
        Ok(Self {
            _lock: database.lease("provider")?,
            database: database.clone(),
        })
    }
    /// Whether this home has a provider to open, or has yet to set one up.
    pub async fn is_set_up(&self) -> Result<bool, NodeStoreError> {
        Ok(self.load().await?.is_some())
    }
    /// What this home holds. A write transaction waits for a commit still in
    /// flight, whoever began it. A snapshot could miss it.
    pub(super) async fn load(&self) -> Result<Option<State>, NodeStoreError> {
        let mut tx = self.database.write().await?;
        let state = State::load(tx.connection()).await?;
        tx.rollback().await?;
        Ok(state)
    }
    pub(super) fn database(&self) -> &HomeDatabase {
        &self.database
    }
}

/// The administration an offline bootstrap or recovery installs, approved by
/// the administrator's passkey: `assertion` signs `ownership_digest` over the
/// administrator grant, the initial credential's scope and the node key that
/// will hold the credential.
pub struct OwnerApproval {
    pub administrator: GrantSpec,
    pub credential: GrantSpec,
    pub holder: NodeKey,
    pub assertion: PasskeyAssertion,
}

/// Client-prepared verifier and the owner's approval of its scope. The client
/// retains the secret before submitting this request, including after a lost reply.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedBootstrap {
    pub target: Option<[u8; 32]>,
    pub administrator: GrantSpec,
    pub credential: Credential,
    pub assertion: PasskeyAssertion,
}

impl OwnerApproval {
    /// Prepare the verifier once, before the owner saves the secret and submits
    /// the approval. Remote approvals bind the authenticated machine pin.
    pub fn prepare(
        self,
        target: Option<[u8; 32]>,
    ) -> Result<(PreparedBootstrap, CredentialSecret), hellas_auth::authority::AuthorityError> {
        let (credential, secret) =
            Credential::prepare(self.credential, CredentialHolder::Node(self.holder), 1)?;
        Ok((
            PreparedBootstrap {
                target,
                administrator: self.administrator,
                credential,
                assertion: self.assertion,
            },
            secret,
        ))
    }
}

impl NodeStore {
    /// Replace lost administration with the daemon stopped. This never
    /// creates state or ends the work that a stopped daemon left unfinished.
    /// Only execution-only authority grants survive; mixed, administrative and
    /// unknown service rights require explicit regrant by the recovered owner.
    /// The replacement credential's verifier is part of the same commit. Its
    /// secret is returned only after sync; lost output requires another recovery.
    /// Returns the authority's new revision with it.
    pub async fn recover_offline(
        lease: &ProviderLease,
        network: NetworkId,
        expected: Revision,
        approval: OwnerApproval,
        now: UnixMillis,
    ) -> Result<(Revision, CredentialSecret), NodeStoreError> {
        let mut tx = lease.database.write().await?;
        let mut state = State::load_provider(tx.connection())
            .await?
            .ok_or(NodeStoreError::Uninitialized)?;
        if state.network != network {
            return Err(NodeStoreError::Network);
        }
        let now = now.max(state.now());
        ClockBound::new()?.check(now)?;
        let generation = state
            .authority
            .generation()
            .checked_add(1)
            .ok_or(hellas_auth::authority::AuthorityError::Capacity)?;
        let (credential, secret) = Credential::prepare(
            approval.credential,
            CredentialHolder::Node(approval.holder),
            generation,
        )?;
        let revoke = state
            .authority
            .grants()
            .filter(|grant| {
                grant.spec().permissions.iter().any(|permission| {
                    permission.operation.as_str() != crate::grant_service::WORK_EXECUTE
                })
            })
            .map(|grant| grant.id())
            .collect();
        let command = RecoveryCommand {
            expected,
            administrator: approval.administrator,
            credential,
            revoke,
            owner: approval.assertion,
        };
        state.ledger.advance(now.0);
        state.authority.recover(&command, now)?;
        state.save_provider_and_clock(tx.connection()).await?;
        tx.commit().await?;
        Ok((state.authority.revision(), secret))
    }

    /// Explicit offline creation only. No listener may serve this node until
    /// this returns. The requested credential scope must fit the
    /// administrator's grant. Only its verifier is saved; ordinary open can
    /// never reproduce the secret.
    pub async fn bootstrap(
        lease: ProviderLease,
        network: NetworkId,
        root_grant: GrantId,
        approval: OwnerApproval,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<(Self, CredentialSecret), NodeStoreError> {
        let (approval, secret) = approval.prepare(None)?;
        let store =
            Self::bootstrap_prepared(lease, network, root_grant, approval, provider, now).await?;
        Ok((store, secret))
    }

    pub async fn bootstrap_prepared(
        lease: ProviderLease,
        network: NetworkId,
        root_grant: GrantId,
        approval: PreparedBootstrap,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let clock = ClockBound::new()?;
        clock.check(now)?;
        if let Some(provider) = &provider {
            check_grant_provider(provider)?;
        }
        let authority = AuthorityState::bootstrap(
            root_grant,
            approval.target,
            approval.administrator,
            approval.credential,
            &approval.assertion,
            now,
        )?;
        let state = State::new(network, authority, provider);
        let mut tx = lease.database().write().await?;
        if State::load_provider(tx.connection()).await?.is_some() {
            return Err(NodeStoreError::AlreadyInitialized);
        }
        state.save_provider_and_clock(tx.connection()).await?;
        tx.commit().await?;
        Ok(Self::with(lease, clock, state))
    }

    /// Read metadata, also while the daemon runs. This changes nothing.
    pub async fn inspect_offline(
        database: &HomeDatabase,
        network: NetworkId,
        query: &InspectionQuery,
    ) -> Result<AuthorityInspection, NodeStoreError> {
        let mut db = database
            .read()
            .await?
            .ok_or(NodeStoreError::Uninitialized)?;
        let provider = State::load_provider(&mut db)
            .await?
            .ok_or(NodeStoreError::Uninitialized)?;
        if provider.network != network {
            return Err(NodeStoreError::Network);
        }
        Ok(provider.authority.inspect_offline(query)?)
    }

    pub(super) fn with(lease: ProviderLease, clock: ClockBound, state: State) -> Self {
        Self {
            clock,
            lease: Some(lease),
            state,
            unsettled: false,
            abandoned: Default::default(),
            executions: Default::default(),
            deliveries: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests;
