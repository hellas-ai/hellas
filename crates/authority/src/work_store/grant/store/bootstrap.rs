//! Native initialization marker and exclusive ownership across journal rotation.
use super::super::state::JOURNAL_NAMESPACE;
use super::*;
use hellas_auth::authority::{
    AuthorityId, AuthorityState, Credential, CredentialHolder, CredentialSecret, GrantId,
    GrantSpec, NodeKey, PasskeyAssertion, RecoveryCommand, RecoveryRecord,
};
use hellas_private::StoreLocation;
use serde::Deserialize;
use std::fs::{File, TryLockError};
use std::io::Write as _;

const MARKER: &str = "authority";
const MAX_MARKER_BYTES: u64 = 4096;

pub(super) struct IdentityLock(File);

impl Drop for IdentityLock {
    fn drop(&mut self) {
        // A fork can retain the open file description after this writer closes.
        let _ = self.0.unlock();
    }
}

/// Stable ownership of startup metadata beside the atomically published authority.
/// Hold this before writing TLS, pending owner approval or application credentials,
/// and retain it while the process owns the node. Uses the authority's file-lock
/// discipline; the inode is never replaced during initialization or rotation.
pub struct StartupLock {
    _lock: IdentityLock,
}

impl StartupLock {
    pub fn acquire(directory: &StoreLocation) -> Result<Self, NodeStoreError> {
        let parent = directory.parent().ok_or(NodeStoreError::Malformed)?;
        hellas_private::create_dir_all_durable(parent)?;
        let mut name = std::ffi::OsString::from(".");
        name.push(directory.file_name().ok_or(NodeStoreError::Malformed)?);
        name.push(".startup.lock");
        let path = parent.join(name);
        if !path.try_exists()? {
            let temporary = hellas_private::private_tempfile(parent, ".startup-lock-", ".writing")?;
            match temporary.persist_noclobber(&path) {
                Ok(file) => {
                    file.sync_all()?;
                    hellas_private::sync_directory(parent)?;
                }
                Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.error.into()),
            }
        }
        let file = hellas_private::open_regular_file_nofollow_rw(&path)?;
        Ok(Self {
            _lock: lock(file, &path)?,
        })
    }
}

/// Namespace of the bootstrap ownership marker.
const IDENTITY_NAMESPACE: &str = "hellas.node.identity.v2";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    namespace: String,
    #[serde(with = "crate::model::grant::records::network")]
    network: NetworkId,
    authority: AuthorityId,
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
    /// Replace lost administration with the daemon stopped. Opening the private
    /// identity marker acquires the same exclusive lock held by the running host.
    /// This never creates state or finalizes/replays outstanding Work effects.
    /// Only execution-only authority grants survive; mixed, administrative and
    /// unknown service rights require explicit regrant by the recovered owner.
    /// The replacement credential's verifier is part of the same commit. Its
    /// secret is returned only after sync; lost output requires another recovery.
    pub async fn recover_offline(
        directory: &StoreLocation,
        network: NetworkId,
        expected: Revision,
        approval: OwnerApproval,
        now: UnixMillis,
    ) -> Result<(RecoveryRecord, CredentialSecret), NodeStoreError> {
        let mut store = Self::open_initialized(directory, network).await?;
        let result = async {
            let generation = store
                .state
                .authority
                .generation()
                .checked_add(1)
                .ok_or(hellas_auth::authority::AuthorityError::Capacity)?;
            let (credential, secret) = Credential::prepare(
                approval.credential,
                CredentialHolder::Node(approval.holder),
                generation,
            )?;
            let revoke = store
                .state
                .authority
                .grants()
                .filter(|grant| {
                    grant.spec().permissions.iter().any(|permission| {
                        permission.operation.as_str() != crate::grant_service::WORK_EXECUTE
                    })
                })
                .map(|grant| grant.id())
                .collect();
            store
                .commit(
                    now,
                    Change::Recover(RecoveryCommand {
                        expected,
                        administrator: approval.administrator,
                        credential,
                        revoke,
                        owner: approval.assertion,
                    }),
                    true,
                )
                .await?;
            let receipt = store
                .state
                .authority
                .last_recovery()
                .cloned()
                .ok_or(NodeStoreError::Malformed)?;
            Ok((receipt, secret))
        }
        .await;
        store.close().await;
        result
    }

    /// Explicit offline creation only. No listener may serve this node until
    /// this returns; an interrupted initialization never becomes an empty store.
    /// The requested credential scope must fit the administrator's grant. Only
    /// its verifier is journaled; ordinary open can never reproduce the secret.
    pub async fn bootstrap(
        directory: &StoreLocation,
        network: NetworkId,
        root_grant: GrantId,
        approval: OwnerApproval,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<(Self, CredentialSecret), NodeStoreError> {
        let (approval, secret) = approval.prepare(None)?;
        let store =
            Self::bootstrap_prepared(directory, network, root_grant, approval, provider, now)
                .await?;
        Ok((store, secret))
    }

    /// Publish the marker and initial journal together. Until the directory
    /// rename commits, opening the destination cannot observe partial authority.
    pub async fn bootstrap_prepared(
        directory: &StoreLocation,
        network: NetworkId,
        root_grant: GrantId,
        approval: PreparedBootstrap,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let clock = super::super::clock::ClockBound::new()?;
        clock.check(now)?;
        let authority = AuthorityState::bootstrap(
            root_grant,
            approval.target,
            approval.administrator,
            approval.credential,
            &approval.assertion,
            now,
        )?;
        let state = State::initialized(network, authority, provider.clone())?;
        let marker = Marker {
            namespace: IDENTITY_NAMESPACE.into(),
            network,
            authority: state.authority.authority(),
        };
        let frame = Frame {
            namespace: JOURNAL_NAMESPACE.into(),
            now,
            changes: vec![Change::Initialize {
                authority: state.authority.snapshot(),
                provider,
            }],
        };
        let bytes = encode(&frame)?;
        match std::fs::symlink_metadata(directory) {
            Ok(metadata) => {
                if !metadata.is_dir() || std::fs::read_dir(directory)?.next().is_some() {
                    return Err(NodeStoreError::AlreadyInitialized);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let parent = directory.parent().ok_or(NodeStoreError::Malformed)?;
        hellas_private::create_dir_all_durable(parent)?;
        remove_abandoned_bootstrap_stages(parent)?;
        let staging = tempfile::Builder::new()
            .prefix(".bootstrap-")
            .tempdir_in(parent)?;
        hellas_private::restrict_directory(staging.path())?;
        let marker_path = staging.path().join(MARKER);
        let (file, temporary) =
            hellas_private::private_tempfile(staging.path(), ".authority-", ".initializing")?
                .into_parts();
        let mut identity_lock = lock(file, &marker_path)?;
        // Publish the locked marker before sensitive writes. A cleanup can
        // distinguish abandoned stages without racing a live initialization.
        temporary
            .persist_noclobber(&marker_path)
            .map_err(|error| NodeStoreError::Io(error.error))?;
        identity_lock.0.write_all(&encode(&marker)?)?;
        identity_lock.0.sync_all()?;
        let (mut journal, _) = Journal::open_latest(
            &directory.child(staging.path()),
            "grants",
            marker.journal_id(),
        )
        .await?;
        let appended = journal.append(&bytes).await;
        // Close SQLite before moving its directory: subsequent connections and
        // WAL recovery must use the published path, never the temporary name.
        journal.close().await;
        appended?;
        drop(journal);
        hellas_private::sync_directory(staging.path())?;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_support::bootstrap_crash_point("staged");
        // Windows cannot rename over even an empty directory. Removing only an
        // empty destination is safe: no authority exists there, and a concurrent
        // committed initialization makes remove_dir fail rather than replacing it.
        match std::fs::remove_dir(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(NodeStoreError::AlreadyInitialized),
        }
        // The marker's exclusive lock stays held across publication.
        std::fs::rename(staging.path(), directory).map_err(|error| {
            if directory.join(MARKER).exists() {
                NodeStoreError::AlreadyInitialized
            } else {
                NodeStoreError::Io(error)
            }
        })?;
        hellas_private::sync_directory(parent)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_support::bootstrap_crash_point("published");
        let (journal, _) = Journal::open_existing(directory, "grants", marker.journal_id()).await?;
        Ok(Self {
            clock,
            _identity_lock: Some(identity_lock),
            journal,
            state,
            checkpoint_bound: CheckpointBound::UNMEASURED,
            executions: Default::default(),
            deliveries: Default::default(),
        })
    }

    /// Read metadata with the daemon stopped, without recovery, clock ticks,
    /// schema migration or journal writes. Uses the same identity lock as writers.
    pub async fn inspect_offline(
        directory: &StoreLocation,
        network: NetworkId,
        query: &hellas_auth::authority::InspectionQuery,
    ) -> Result<hellas_auth::authority::AuthorityInspection, NodeStoreError> {
        let (_identity_lock, marker) = read_marker(directory, network)?;
        let snapshot = inspection_snapshot(directory)?;
        let (id, replay) = Journal::inspect(&directory.child(snapshot.path()), "grants").await?;
        if id != marker.journal_id() {
            return Err(NodeStoreError::Malformed);
        }
        let state = restore_replay(replay, network, marker.authority)?;
        Ok(state.authority.inspect_offline(query)?)
    }

    pub(super) async fn open_initialized(
        directory: &StoreLocation,
        network: NetworkId,
    ) -> Result<Self, NodeStoreError> {
        let clock = super::super::clock::ClockBound::new()?;
        let (identity_lock, marker) = read_marker(directory, network)?;
        let (mut journal, replay) =
            Journal::open_existing(directory, "grants", marker.journal_id()).await?;
        let state = match restore_replay(replay, network, marker.authority) {
            Ok(state) => state,
            Err(error) => {
                journal.close().await;
                return Err(error);
            }
        };
        Ok(Self {
            clock,
            _identity_lock: Some(identity_lock),
            journal,
            state,
            checkpoint_bound: CheckpointBound::UNMEASURED,
            executions: Default::default(),
            deliveries: Default::default(),
        })
    }
}

/// Only a stage with an existing, exclusively lockable marker is abandoned.
/// Missing-marker debris is inert and left alone: it could be a live creator
/// between mkdir and marker publication, and contains no authority journal.
fn remove_abandoned_bootstrap_stages(parent: &Path) -> Result<(), NodeStoreError> {
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".bootstrap-")
        {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        }
        let Ok(file) = hellas_private::open_regular_file_nofollow_rw(&entry.path().join(MARKER))
        else {
            continue;
        };
        remove_unlocked_bootstrap_stage(&entry.path(), file)?;
    }
    Ok(())
}

fn remove_unlocked_bootstrap_stage(path: &Path, marker: File) -> std::io::Result<()> {
    if marker.try_lock().is_ok() {
        let _lock = IdentityLock(marker);
        // A writer can publish the stage and release the marker after we open it.
        match std::fs::remove_dir_all(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            result => result?,
        }
    }
    Ok(())
}

/// Called while the store's identity lock excludes every writer.
fn inspection_snapshot(directory: &StoreLocation) -> Result<tempfile::TempDir, NodeStoreError> {
    // The identity lock excludes live inspections. Only our scratch directories
    // can be stale; DirEntry::file_type and remove_dir_all do not follow symlinks.
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".inspection-")
            && entry.file_type()?.is_dir()
        {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    // A read-only SQLite connection may create shared-memory sidecars for a
    // crash-left WAL. Replay a private copy under the identity lock so even
    // that recovery leaves every source file unchanged.
    let snapshot = tempfile::Builder::new()
        .prefix(".inspection-")
        .tempdir_in(directory)?;
    hellas_private::restrict_directory(snapshot.path())?;
    let source = Journal::path(directory, "grants");
    let target = Journal::path(&directory.child(snapshot.path()), "grants");
    let parent = target.parent().ok_or(NodeStoreError::Malformed)?;
    hellas_private::create_dir_all_durable(parent)?;
    hellas_private::restrict_directory(parent)?;
    for (source, target) in [
        (source.clone(), target.clone()),
        (
            source.with_extension("sqlite-wal"),
            target.with_extension("sqlite-wal"),
        ),
    ] {
        if source
            .extension()
            .is_some_and(|extension| extension == "sqlite-wal")
            && !source.try_exists()?
        {
            continue;
        }
        let mut input = hellas_private::open_regular_file_nofollow(&source)?;
        let mut output = hellas_private::private_tempfile(parent, ".copy-", ".sqlite")?;
        std::io::copy(&mut input, &mut output)?;
        output
            .persist_noclobber(target)
            .map_err(|error| error.error)?;
    }
    Ok(snapshot)
}

fn read_marker(
    directory: &StoreLocation,
    network: NetworkId,
) -> Result<(IdentityLock, Marker), NodeStoreError> {
    let path = directory.join(MARKER);
    let identity_lock = match hellas_private::open_regular_file_nofollow_rw(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(NodeStoreError::Uninitialized);
        }
        Err(error) => return Err(error.into()),
    };
    if identity_lock.metadata()?.len() > MAX_MARKER_BYTES {
        return Err(NodeStoreError::Malformed);
    }
    let identity_lock = lock(identity_lock, &path)?;
    let bytes = hellas_private::read_bounded(&identity_lock.0, MAX_MARKER_BYTES as usize).map_err(
        |error| {
            if error
                .get_ref()
                .is_some_and(|error| error.is::<hellas_private::ReadLimit>())
            {
                NodeStoreError::Malformed
            } else {
                error.into()
            }
        },
    )?;
    let marker: Marker = decode(&bytes)?;
    if marker.namespace != IDENTITY_NAMESPACE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "incompatible node home format at {}: found {}, this version reads \
                 {IDENTITY_NAMESPACE}. Settle or close its paid channels and grants with \
                 the earlier release, then remove the store directory {} and start again",
                path.display(),
                marker.namespace,
                directory.display(),
            ),
        )
        .into());
    }
    if marker.network != network {
        return Err(NodeStoreError::Malformed);
    }
    Ok((identity_lock, marker))
}

fn restore_replay(
    replay: hellas_channel::work_store::journal::Replay,
    network: NetworkId,
    authority_id: AuthorityId,
) -> Result<State, NodeStoreError> {
    let mut records = replay.records.into_iter();
    let mut state = match replay.checkpoint {
        Some(bytes) => State::restore(decode::<Snapshot>(&bytes)?)?,
        None => {
            let bytes = records.next().ok_or(NodeStoreError::Uninitialized)?;
            let mut frame: Frame = decode(&bytes)?;
            if frame.namespace != JOURNAL_NAMESPACE || frame.changes.len() != 1 {
                return Err(NodeStoreError::Malformed);
            }
            let Some(Change::Initialize {
                authority,
                provider,
            }) = frame.changes.pop()
            else {
                return Err(NodeStoreError::Malformed);
            };
            let authority = AuthorityState::restore(authority)?;
            if authority.now() != frame.now
                || authority.revision() != Revision(1)
                || authority.generation() != 1
                || authority.grants().count() != 1
                || authority.credentials().count() != 1
            {
                return Err(NodeStoreError::Malformed);
            }
            State::initialized(network, authority, provider)?
        }
    };
    if state.network() != network || state.authority.authority() != authority_id {
        return Err(NodeStoreError::Malformed);
    }
    for bytes in records {
        state.apply(&decode::<Frame>(&bytes)?, true)?;
    }
    Ok(state)
}

impl Marker {
    fn journal_id(&self) -> JournalId {
        let key = hellas_auth::hash_tuple(
            "hellas.node.journal-key.v1",
            &[self.network.as_bytes(), self.authority.0.as_bytes()],
        );
        JournalId {
            kind: JournalKind::Grant,
            side: hellas_kernel::Side::B,
            key: *key.as_bytes(),
        }
    }
}

fn lock(file: File, path: &Path) -> Result<IdentityLock, NodeStoreError> {
    match file.try_lock() {
        Ok(()) => Ok(IdentityLock(file)),
        Err(TryLockError::WouldBlock) => Err(
            hellas_channel::work_store::journal::JournalError::Locked { path: path.into() }.into(),
        ),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests;
