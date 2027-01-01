//! Sets up this home's provider, for its local owner or for one that pairs.
use anyhow::{Context, Result, ensure};
use commonware_runtime::Clock as _;
use hellas_admission::Revision;
use hellas_auth::authority::{
    CredentialSecret, InspectionQuery, NodeKey, Ownership, PrincipalId, UnixMillis,
};
use hellas_authority::{
    authenticator::Authenticator,
    model::grant::grant_network,
    work_store::grant::{NodeStore, ProviderLease},
};
use hellas_private::StoreLocation;
use hellas_sdk::node_control::{RemoteControlAdmission, bootstrap, profile};
use hellas_storage::home::HomeDatabase;

const CREDENTIAL: &str = "provider/startup-profile/credential";
pub(super) const STARTUP_PROFILE: &str = "provider/startup-profile/profile.json";

/// Waits for the owner to pair, which can take longer than any one reading
/// of the clock stays current; `context` supplies the time throughout.
pub async fn prepare(
    home: &StoreLocation,
    transport_key: &iroh::SecretKey,
    enrollment: &hellas_rpc::ProviderEnrollmentBundle,
    port: Option<u16>,
    lease: ProviderLease,
    context: &commonware_runtime::tokio::Context,
) -> Result<(Option<iroh::Endpoint>, NodeStore)> {
    let now = UnixMillis::from(context.current());
    if lease.is_set_up().await? {
        let provider = Some(enrollment.clone());
        let store = NodeStore::open(lease, grant_network(), provider, now).await?;
        return Ok((None, store));
    }
    prepare_tls(home)?;
    let endpoint = bootstrap::bind_transport(
        transport_key.clone(),
        port,
        RemoteControlAdmission::credential_gated(),
    )
    .await?;
    let invitation = bootstrap::Invitation::create(&endpoint, now)?;
    crate::stdio::note(
        "Waiting for the owner. Copy this invite from the authenticated console and run `hellas pair INVITE`:".into()
    );
    tokio::select! {
        biased;
        () = context.sleep_until(invitation.expires.into()) => anyhow::bail!("pairing invitation expired"),
        result = crate::stdio::show(crate::stdio::line(invitation.encode()?)) => result?,
    }
    let store = hellas_wire::iroh::close_on_error(
        &endpoint,
        bootstrap::accept(
            &endpoint,
            &invitation,
            lease,
            grant_network(),
            Some(enrollment.clone()),
            context,
        ),
    )
    .await
    .context(
        "owner bootstrap refused or expired; restart explicitly to create a new pairing invitation",
    )?;
    Ok((Some(endpoint), store))
}

fn prepare_tls(home: &StoreLocation) -> Result<()> {
    let root = home.child("provider");
    hellas_private::create_dir_all_durable(&root)?;
    let tls = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    hellas_private::write_atomically(&root.child("control.cert.der"), ".writing", tls.cert.der())?;
    hellas_private::write_secret_file(
        &root.child("control.key.der"),
        ".writing",
        &tls.signing_key.serialize_der(),
    )?;
    Ok(())
}

/// The owner's one credential file, which the admin profile names.
fn save_credential(home: &StoreLocation, secret: &CredentialSecret) -> std::io::Result<()> {
    hellas_private::create_dir_all_durable(&home.join("provider/startup-profile"))?;
    profile::replace_credential(&home.join(CREDENTIAL), secret)
}

/// The credential is saved before the provider that accepts it, so a start
/// that was cut off in between sets up again.
async fn set_up(
    home: &StoreLocation,
    identity: &hellas_sdk::identity::LocalIdentity,
    owner: &dyn Authenticator,
    lease: ProviderLease,
    now: UnixMillis,
) -> Result<NodeStore> {
    let administrator = super::owner::administrator(owner.public_key()?, now)?;
    let root = super::owner::ROOT_GRANT;
    let holder = NodeKey::from_public_key(identity.node_key.public_key())?;
    let (approval, secret) = super::owner::approve(
        owner,
        Ownership::Bootstrap { root, target: None },
        &administrator,
        &administrator,
        holder,
    )
    .await?
    .prepare(None)?;
    prepare_tls(home)?;
    save_credential(home, &secret)?;
    let provider = Some(identity.enrollment.clone());
    Ok(
        NodeStore::bootstrap_prepared(lease, grant_network(), root, approval, provider, now)
            .await?,
    )
}

pub(super) async fn prepare_local(
    home: &StoreLocation,
    identity: &hellas_sdk::identity::LocalIdentity,
    owner: &dyn Authenticator,
    lease: ProviderLease,
    now: UnixMillis,
) -> Result<(NodeStore, CredentialSecret)> {
    let store = if lease.is_set_up().await? {
        let provider = Some(identity.enrollment.clone());
        NodeStore::open(lease, grant_network(), provider, now).await?
    } else {
        set_up(home, identity, owner, lease, now).await?
    };
    let state = store.state().authority();
    let principal = PrincipalId::from_public_key(hellas_auth::PublicKey::P256(
        owner.public_key()?.to_compressed(),
    ))?;
    ensure!(
        state
            .grant(state.root_grant())
            .context("missing owner")?
            .spec()
            .subject
            == principal,
        "startup passkey differs from the authority owner"
    );
    let credential = home.join(CREDENTIAL);
    let secret = profile::read_credential(&credential).context(
        "the owner's credential is not on this machine; `hellas admin rebind-local` issues a new one",
    )?;
    profile::write_local(
        &home.join(STARTUP_PROFILE),
        state.authority(),
        state.root_grant(),
        &credential,
        &home.join("provider/control.cert.der"),
    )?;
    Ok((store, secret))
}

/// Explicit operator recovery, including expired-root renewal. Accounting and
/// payment duties remain; old administration is revoked by the normal authority
/// recovery API. Lost credential publication requires another recovery at its
/// newly inspected revision, never an automatic replay or reset.
pub(super) async fn rebind_local(
    home: &StoreLocation,
    identity: &hellas_sdk::identity::LocalIdentity,
    owner: &dyn Authenticator,
    expected: Revision,
    now: UnixMillis,
) -> Result<()> {
    let database = HomeDatabase::at(home);
    let lease = ProviderLease::acquire(&database)?;
    let any = InspectionQuery::Credentials { after: None };
    let authority = NodeStore::inspect_offline(&database, grant_network(), &any)
        .await?
        .authority;
    let scope = super::owner::administrator_for(owner.public_key()?, authority, now)?;
    let holder = NodeKey::from_public_key(identity.node_key.public_key())?;
    let approval = super::owner::approve(
        owner,
        Ownership::Recover { expected },
        &scope,
        &scope,
        holder,
    )
    .await?;
    let (Revision(revision), secret) =
        NodeStore::recover_offline(&lease, grant_network(), expected, approval, now).await?;
    save_credential(home, &secret)
        .with_context(|| format!("recovery committed at revision {revision}; credential replacement failed; inspect and explicitly recover again"))?;
    let reply = serde_json::json!({"revision": revision, "authority": authority, "credential_id": secret.id()});
    crate::stdio::show(crate::stdio::line(reply.to_string())).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_auth::authority::CredentialId;

    const NOW: UnixMillis = UnixMillis(1_700_000_000_000);

    async fn inspected(database: &HomeDatabase) -> Revision {
        let any = InspectionQuery::Credentials { after: None };
        NodeStore::inspect_offline(database, grant_network(), &any)
            .await
            .unwrap()
            .revision
    }

    #[tokio::test]
    async fn a_cut_off_setup_starts_over_and_a_finished_one_is_kept() {
        let directory = tempfile::tempdir().unwrap();
        let home = StoreLocation::from_home(directory.path(), hellas_private::Durability::Crash);
        let identity = hellas_sdk::identity::load_or_create(&home.join("identity")).unwrap();
        let owner = hellas_kernel::SoftPasskey::from_secret_scalar([17; 32]).unwrap();
        let database = HomeDatabase::at(&home);
        let lease = || ProviderLease::acquire(&database);
        // Cut off after the credential was saved, before the provider was.
        let orphan = CredentialSecret::from_parts(CredentialId([9; 16]), [9; 32]);
        save_credential(&home, &orphan).unwrap();
        let (store, secret) = prepare_local(&home, &identity, &owner, lease().unwrap(), NOW)
            .await
            .unwrap();
        assert_ne!(secret.id(), orphan.id());
        let certificate = std::fs::read(home.join("provider/control.cert.der")).unwrap();
        assert!(lease().is_err(), "the store keeps its home");
        drop(store);
        let (_store, kept) = prepare_local(&home, &identity, &owner, lease().unwrap(), NOW)
            .await
            .unwrap();
        assert_eq!(kept.id(), secret.id());
        let profile = profile::ClientProfile::load(&home.join(STARTUP_PROFILE)).unwrap();
        assert_eq!(profile.credential.id(), secret.id());
        assert_eq!(
            certificate,
            std::fs::read(home.join("provider/control.cert.der")).unwrap()
        );
    }

    #[tokio::test]
    async fn explicit_rebind_renews_expired_root_and_one_canonical_credential() {
        let directory = tempfile::tempdir().unwrap();
        let home = StoreLocation::from_home(directory.path(), hellas_private::Durability::Crash);
        let identity = hellas_sdk::identity::load_or_create(&home.join("identity")).unwrap();
        let owner = hellas_kernel::SoftPasskey::from_secret_scalar([17; 32]).unwrap();
        let database = HomeDatabase::at(&home);
        let lease = ProviderLease::acquire(&database).unwrap();
        let context = hellas_channel::test_support::context();
        // The renewed root is checked against the authority's real clock.
        let now = hellas_channel::test_support::now();
        let mut scope =
            super::super::owner::administrator(owner.public_key().unwrap(), now).unwrap();
        scope.not_before = UnixMillis(now.0 - 3 * 86400000);
        scope.expires = UnixMillis(now.0 - 86400000);
        let authorization = super::super::owner::ROOT_GRANT;
        let holder = NodeKey::from_public_key(identity.node_key.public_key()).unwrap();
        let (approval, secret) = super::super::owner::approve(
            &owner,
            Ownership::Bootstrap {
                root: authorization,
                target: None,
            },
            &scope,
            &scope,
            holder,
        )
        .await
        .unwrap()
        .prepare(None)
        .unwrap();
        save_credential(&home, &secret).unwrap();
        prepare_tls(&home).unwrap();
        let store = NodeStore::bootstrap_prepared(
            lease,
            grant_network(),
            authorization,
            approval,
            Some(identity.enrollment.clone()),
            UnixMillis(now.0 - 2 * 86400000),
        )
        .await
        .unwrap();
        let expected = store.state().authority().revision();
        drop(store);
        // Connection options must not silently redirect an offline mutation to
        // this home. Exercise Clap's global options against a recoverable store.
        use clap::Parser;
        let credential = std::fs::read(home.join(CREDENTIAL)).unwrap();
        let revision = expected.0.to_string();
        for target in [
            vec!["--profile", "other-node/profile.json"],
            vec!["--control-socket", "other-node/control.sock"],
            vec!["--node", "other-node"],
            vec!["--node", "other-node", "--address", "127.0.0.1:31145"],
        ] {
            let cli =
                crate::Cli::try_parse_from(["hellas", "admin"].into_iter().chain(target).chain([
                    "rebind-local",
                    "--expected-revision",
                    &revision,
                ]))
                .unwrap();
            let crate::Commands::Admin(args) = cli.command else {
                unreachable!()
            };
            let error = super::super::admin::run(args, &identity, Some(&owner), &home, &context)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("offline mutations reject"),
                "{error:#}"
            );
        }
        assert_eq!(inspected(&database).await, expected);
        assert_eq!(std::fs::read(home.join(CREDENTIAL)).unwrap(), credential);
        rebind_local(&home, &identity, &owner, expected, now)
            .await
            .unwrap();
        let replacement = std::fs::read(home.join("provider/startup-profile/credential")).unwrap();
        assert!(
            rebind_local(&home, &identity, &owner, expected, now)
                .await
                .is_err()
        );
        assert_eq!(
            replacement,
            std::fs::read(home.join("provider/startup-profile/credential")).unwrap()
        );
        // Fail canonical publication after the recovery commit, then explicitly
        // inspect/recover again. The old credential must never be replayed.
        let credential_path = home.join("provider/startup-profile/credential");
        std::fs::remove_file(&credential_path).unwrap();
        std::fs::create_dir(&credential_path).unwrap();
        let committed = expected.next().unwrap();
        let failure = rebind_local(&home, &identity, &owner, committed, now)
            .await
            .unwrap_err();
        assert!(failure.to_string().contains("recovery committed"));
        std::fs::remove_dir(&credential_path).unwrap();
        let inspected = inspected(&database).await;
        assert_eq!(inspected, committed.next().unwrap());
        rebind_local(&home, &identity, &owner, inspected, now)
            .await
            .unwrap();
        let lease = ProviderLease::acquire(&database).unwrap();
        let (store, credential) = prepare_local(&home, &identity, &owner, lease, now)
            .await
            .unwrap();
        assert_ne!(credential.id(), secret.id());
        assert_eq!(store.state().authority().authority(), scope.authority);
        let node = hellas_authority::node::NodeCoordinator::new(store, context);
        let retained_profile =
            profile::ClientProfile::load(&home.join("provider/startup-profile/profile.json"))
                .unwrap();
        assert_eq!(retained_profile.authorization, authorization);
        assert_eq!(retained_profile.credential.id(), credential.id());
        node.authenticate_session(
            &credential,
            hellas_authority::node::SessionKey::Passkey(&owner),
        )
        .await
        .unwrap();
        node.close().await;
    }
}
