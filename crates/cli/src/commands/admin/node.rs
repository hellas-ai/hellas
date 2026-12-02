use super::{AdminArgs, AdminCommand, OfflineArgs};
use crate::commands::contributions::offer_fingerprints;
use anyhow::{Context, Result, ensure};
use commonware_runtime::{Clock as _, Supervisor as _};
use hellas_auth::authority::{
    AdministrationCommand, AdministrationRecord, Credential, CredentialCommand, CredentialHolder,
    CredentialId, GrantCommand, GrantId, GrantSpec, NodeKey, Ownership, Revision, UnixMillis,
};
use hellas_authority::model::grant::admin::{
    MAX_ADMIN_BYTES, WorkControlCommand, WorkControlReply,
};
use hellas_authority::model::grant::records::{decode_enrollment, grant_transport};
use hellas_private::StoreLocation;
use hellas_rpc::{
    pb::host::{
        BindProviderRequest, GetHostStatusRequest, GrantControlRequest, InspectAuthorityRequest,
        IssueCredentialRequest, RevokeCredentialRequest, WorkControlRequest,
    },
    protocol::value::{canonical_dag_cbor, decode_dag_cbor},
    services::host_control::HostControlClientImpl,
};
use hellas_sdk::identity::LocalIdentity;
use hellas_sdk::node_control::{self, profile};
mod share;
use hellas_wire::{ServiceMarker, StreamTransport};
use share::ShareRequest;
use std::{path::Path, time::Duration};

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(
        &hellas_private::read_bounded_regular_file(path, 64 * 1024)?,
    )?)
}

/// Offline inspection neither loads nor creates a machine identity or passkey.
pub async fn inspect_offline(args: AdminArgs, home: &StoreLocation) -> Result<()> {
    if let AdminCommand::InspectOffline { journal, command } = &args.command {
        ensure!(
            args.profile.is_none()
                && args.control_socket.is_none()
                && args.node_enrollment.is_none()
                && args.addresses.is_empty(),
            "offline inspection does not connect to a daemon"
        );
        let query: hellas_auth::authority::InspectionQuery = read(command)?;
        let inspection = NodeStore::inspect_offline(
            &home.child(journal),
            hellas_authority::model::grant::grant_network(),
            &query,
        )
        .await?;
        println!("{}", serde_json::to_string(&inspection)?);
        return Ok(());
    }
    anyhow::bail!("offline inspection command required")
}

/// With the principal's `passkey` the session is a passkey session, which
/// step-up operations require; without it this node's key proves a daily
/// session. Offline initialization and recovery require the passkey.
pub async fn run(
    args: AdminArgs,
    identity: &LocalIdentity,
    passkey: Option<&dyn Authenticator>,
    home: &StoreLocation,
    context: &commonware_runtime::tokio::Context,
) -> Result<()> {
    let now = UnixMillis::from(context.current());
    match &args.command {
        AdminCommand::Bootstrap { .. }
        | AdminCommand::Recover { .. }
        | AdminCommand::RebindLocal { .. } => {
            ensure!(
                args.profile.is_none()
                    && args.control_socket.is_none()
                    && args.node_enrollment.is_none()
                    && args.addresses.is_empty(),
                "offline mutations reject --profile, --control-socket, --node and --address"
            );
            let passkey = passkey.context("offline mutations require --passkey")?;
            return match args.command {
                AdminCommand::RebindLocal { expected_revision } => {
                    super::super::bootstrap::rebind_local(
                        home,
                        identity,
                        passkey,
                        Revision(expected_revision),
                        now,
                    )
                    .await
                }
                command => offline(command, identity, passkey, home, now, context).await,
            };
        }
        _ => {}
    }
    connected(
        Connection {
            profile: args.profile,
            control_socket: args.control_socket,
            node_enrollment: args.node_enrollment,
            addresses: args.addresses,
        },
        Operation::Admin(args.command),
        identity,
        passkey,
        home,
        context,
    )
    .await
}

/// Share with the contact on the paired node: one access file, bound to the
/// contact's device, valid from the time read from `context`.
pub async fn share(
    args: super::ShareArgs,
    identity: &LocalIdentity,
    passkey: Option<&dyn Authenticator>,
    home: &StoreLocation,
    context: &commonware_runtime::tokio::Context,
) -> Result<()> {
    let now = UnixMillis::from(context.current());
    let contact = hellas_sdk::contact::Contact::decode(&args.to)?;
    let request = ShareRequest {
        knowingly_unsafe: args.knowingly_unsafe,
        contact: contact.card,
        holder: contact.holder,
        resource: args.resource,
        limits: args.limits,
        max_job: args.max_job,
        expires: args.expires,
        label: args.label,
        out: args.out,
    };
    connected(
        Connection {
            profile: args.profile,
            control_socket: args.control_socket,
            node_enrollment: None,
            addresses: vec![],
        },
        Operation::Share(request, now),
        identity,
        passkey,
        home,
        context,
    )
    .await
}

pub async fn daemon(
    args: super::super::daemon::ControlArgs,
    edit: Option<super::super::daemon::Edit>,
    identity: &LocalIdentity,
    passkey: Option<&dyn Authenticator>,
    home: &StoreLocation,
    context: &commonware_runtime::tokio::Context,
) -> Result<()> {
    let models = super::super::daemon::ModelContext::new(home, identity, passkey)?;
    connected(
        Connection {
            profile: args.profile,
            control_socket: args.control_socket,
            node_enrollment: None,
            addresses: vec![],
        },
        Operation::Daemon(edit, models),
        identity,
        passkey,
        home,
        context,
    )
    .await
}

struct Connection {
    profile: Option<std::path::PathBuf>,
    control_socket: Option<std::path::PathBuf>,
    node_enrollment: Option<String>,
    addresses: Vec<std::net::SocketAddr>,
}

enum Operation {
    Daemon(
        Option<super::super::daemon::Edit>,
        super::super::daemon::ModelContext,
    ),
    Admin(AdminCommand),
    Share(ShareRequest, UnixMillis),
}

async fn connected(
    args: Connection,
    operation: Operation,
    identity: &LocalIdentity,
    passkey: Option<&dyn Authenticator>,
    home: &StoreLocation,
    context: &commonware_runtime::tokio::Context,
) -> Result<()> {
    let key = passkey.map_or(SessionKey::Node(&identity.node_key), SessionKey::Passkey);
    let profile_path = match args.profile {
        Some(path) => path,
        None => super::paired_profile(home)?,
    };
    let (pinned_node, mut addresses) = profile::ClientProfile::remote_node(&profile_path)?
        .map_or((None, vec![]), |(node, addresses)| (Some(node), addresses));
    addresses.extend(args.addresses);
    let profile = profile::ClientProfile::load(&profile_path)?;
    let remote = args
        .node_enrollment
        .map(|target| -> Result<iroh::EndpointId> {
            if let Ok(pin) = target.parse() {
                return Ok(pin);
            }
            let provider = decode_enrollment(&hellas_private::read_bounded_regular_file(
                Path::new(&target),
                hellas_authority::model::grant::records::MAX_ENROLLMENT_BYTES,
            )?)?;
            Ok(iroh::EndpointId::from_bytes(&grant_transport(&provider)?)?)
        })
        .transpose()?;
    ensure!(
        remote
            .zip(pinned_node)
            .is_none_or(|(requested, pinned)| requested == pinned),
        "--node differs from the profile's paired node"
    );
    let remote = remote.or(pinned_node);
    ensure!(
        remote.is_none() || args.control_socket.is_none(),
        "a remote profile cannot use --control-socket"
    );
    if let Some(node) = remote {
        let (endpoint, client, challenge) =
            connect_remote(identity, node, addresses, &profile, key, context).await?;
        let result = command(
            operation,
            client,
            profile.authorization,
            challenge.generation,
        )
        .await;
        endpoint.close().await;
        result
    } else {
        let authorization = profile.authorization;
        let (client, challenge) =
            connect_local(profile, args.control_socket, home, key, context).await?;
        command(operation, client, authorization, challenge.generation).await
    }
}

pub(in crate::commands) async fn connect_remote(
    identity: &LocalIdentity,
    node: iroh::EndpointId,
    addresses: Vec<std::net::SocketAddr>,
    profile: &profile::ClientProfile,
    key: SessionKey<'_>,
    context: &commonware_runtime::tokio::Context,
) -> Result<(
    iroh::Endpoint,
    HostControlClientImpl<hellas_wire::iroh::IrohTransport>,
    hellas_auth::authority::SessionChallenge,
)> {
    let endpoint = control_endpoint(identity, node).await?;
    let deadline = context.current() + super::CONTROL_CONNECT_TIMEOUT;
    let (client, challenge) = hellas_wire::iroh::close_on_error(&endpoint, async {
        let address = iroh::EndpointAddr::from_parts(
            node,
            addresses.into_iter().map(iroh::TransportAddr::Ip),
        );
        let connect = endpoint.connect(
            address,
            hellas_rpc::services::host_control::HostControl::ALPN.as_bytes(),
        );
        let connection = tokio::select! {
            connection = connect => connection?,
            () = context.sleep_until(deadline) => anyhow::bail!(
                "the node did not answer within {:?}",
                super::CONTROL_CONNECT_TIMEOUT
            ),
        };
        Ok::<_, anyhow::Error>(
            node_control::connect_iroh(
                context,
                connection,
                profile.authority,
                &profile.credential,
                key,
            )
            .await?,
        )
    })
    .await?;
    Ok((endpoint, client, challenge))
}

async fn control_endpoint(
    identity: &LocalIdentity,
    node: iroh::EndpointId,
) -> Result<iroh::Endpoint> {
    let mut builder = iroh::Endpoint::builder(iroh::endpoint::presets::N0);
    // A local owner shares the daemon's home, but iroh cannot connect an
    // endpoint to itself. Holder authentication uses the independent node key.
    if identity.transport_key.public() != node {
        builder = builder.secret_key(identity.transport_key.clone());
    }
    Ok(builder.bind().await?)
}
pub(in crate::commands) async fn connect_local(
    profile: profile::ClientProfile,
    socket: Option<std::path::PathBuf>,
    home: &StoreLocation,
    key: SessionKey<'_>,
    context: &commonware_runtime::tokio::Context,
) -> Result<(
    HostControlClientImpl<hellas_wire::mux::MuxTransport>,
    hellas_auth::authority::SessionChallenge,
)> {
    let (tls, server) = profile
        .local
        .context("profile requires local daemon trust")?;
    let socket = match socket {
        Some(socket) => socket,
        None => home.child("provider").join("control.sock"),
    };
    Ok(node_control::connect_local(
        context,
        socket,
        tls,
        server,
        profile.authority,
        &profile.credential,
        key,
    )
    .await?)
}

async fn command<T>(
    operation: Operation,
    client: HostControlClientImpl<T>,
    authorization: GrantId,
    generation: u64,
) -> Result<()>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let command = match operation {
        Operation::Daemon(edit, context) => {
            return super::super::daemon::control(&client, authorization, edit, context).await;
        }
        Operation::Share(request, now) => {
            return share::share(&client, authorization, generation, request, now).await;
        }
        Operation::Admin(command) => command,
    };
    match command {
        AdminCommand::Status => {
            let status = client
                .get_host_status(GetHostStatusRequest {
                    authorization: authorization.0.to_vec(),
                })
                .await?;
            print_status(status)?;
        }
        AdminCommand::Inspect { command } => {
            let query: hellas_auth::authority::InspectionQuery = read(&command)?;
            let response = client
                .inspect_authority(InspectAuthorityRequest {
                    authorization: authorization.0.to_vec(),
                    query: canonical_dag_cbor(&query)?,
                })
                .await?;
            ensure!(
                response.reply.len() <= MAX_ADMIN_BYTES,
                "authority reply exceeds limit"
            );
            let inspection: hellas_auth::authority::AuthorityInspection =
                decode_dag_cbor(&response.reply)?;
            println!("{}", serde_json::to_string(&inspection)?);
        }
        AdminCommand::BindProvider { enrollment } => {
            let response = client
                .bind_provider(BindProviderRequest {
                    authorization: authorization.0.to_vec(),
                    enrollment: hellas_private::read_bounded_regular_file(
                        &enrollment,
                        hellas_authority::model::grant::records::MAX_ENROLLMENT_BYTES,
                    )?,
                })
                .await?;
            println!(
                "{}",
                serde_json::json!({"provider_genesis": hex::encode(response.provider_genesis)})
            );
        }
        AdminCommand::Grant { command } => {
            let value: GrantCommand = read(&command)?;
            let response = client
                .grant_control(GrantControlRequest {
                    command: canonical_dag_cbor(&value)?,
                })
                .await?;
            let record: AdministrationRecord = decode_dag_cbor(&response.reply)?;
            println!("{}", serde_json::to_string(&record)?);
        }
        AdminCommand::IssueCredential {
            scope,
            holder,
            credential_out,
        } => {
            let scope: GrantSpec = read(&scope)?;
            let holder: CredentialHolder = read(&holder)?;
            let (credential, secret) = Credential::prepare(scope.clone(), holder, generation)?;
            let output = credential_output(&credential_out)?;
            let id = secret.id();
            profile::save_credential(output, &credential_out, &secret)?;
            issue(&client, authorization, &credential).await.with_context(|| format!(
                "credential {id} is retained at {} pending confirmation; inspect Credential {{ id }} before using it or retrying issuance",
                credential_out.display(),
            ))?;
            println!(
                "{}",
                serde_json::json!({
                    "credential_id": id.to_string(), "revision": 1,
                    "credential_file": credential_out,
                    "subject": hex::encode(scope.subject.as_bytes()),
                    "subject_fingerprint": scope.subject.fingerprint(),
                    "authority": hex::encode(scope.authority.0.as_bytes()),
                })
            );
        }
        AdminCommand::RevokeCredential {
            credential_id,
            expected_revision,
        } => {
            let id: CredentialId = credential_id
                .parse()
                .context("credential ID must be 16 bytes of hex")?;
            let response = client
                .revoke_credential(RevokeCredentialRequest {
                    authorization: authorization.0.to_vec(),
                    credential_id: id.0.to_vec(),
                    expected_revision,
                })
                .await?;
            ensure!(
                response.record.len() <= MAX_ADMIN_BYTES,
                "credential reply exceeds limit"
            );
            let record: AdministrationRecord = decode_dag_cbor(&response.record)?;
            println!("{}", serde_json::to_string(&record)?);
        }
        AdminCommand::Work {
            command,
            offer_out,
            action,
        } => {
            let value: WorkControlCommand = match (action, command) {
                (Some(super::WorkAction::CloseChannel { channel }), _) => {
                    WorkControlCommand::CloseChannel { channel }
                }
                (None, Some(command)) => read(&command)?,
                (None, None) => anyhow::bail!("a Work command file or subcommand is required"),
            };
            ensure!(
                offer_out.is_none() || matches!(value, WorkControlCommand::Offers { id: Some(_) }),
                "--offer-out requires Offers with one explicit allowance ID"
            );
            let reply = work(&client, authorization, &value).await?;
            if let Some(path) = offer_out {
                let WorkControlReply::Offers(offers) = &reply else {
                    anyhow::bail!("offer reply required")
                };
                let [offer] = offers.as_slice() else {
                    anyhow::bail!("one active offer required")
                };
                offer_fingerprints(offer)?;
                hellas_private::write_atomically(&path, ".writing", &offer.encode()?)?;
            }
            println!("{}", serde_json::to_string(&reply)?);
        }
        _ => anyhow::bail!("this command requires its offline or management entrypoint"),
    }
    Ok(())
}

/// Submit only the retained credential's verifier and confirm the exact durable record.
async fn issue<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    prepared: &Credential,
) -> Result<()>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let response = client
        .issue_credential(IssueCredentialRequest {
            authorization: authorization.0.to_vec(),
            credential: canonical_dag_cbor(prepared)?,
        })
        .await?;
    ensure!(
        response.record.len() <= MAX_ADMIN_BYTES,
        "credential reply exceeds limit"
    );
    let record: AdministrationRecord = decode_dag_cbor(&response.record)?;
    let AdministrationCommand::Credential(CredentialCommand::Issue {
        authorization: returned_authorization,
        credential,
    }) = record.command()
    else {
        anyhow::bail!("invalid credential issuance reply");
    };
    ensure!(
        *returned_authorization == authorization && credential.as_ref() == prepared,
        "credential issuance reply differs from request"
    );
    Ok(())
}

async fn work<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    command: &WorkControlCommand,
) -> Result<WorkControlReply>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let response = client
        .work_control(WorkControlRequest {
            authorization: authorization.0.to_vec(),
            command: canonical_dag_cbor(command)?,
        })
        .await?;
    ensure!(
        response.reply.len() <= MAX_ADMIN_BYTES,
        "Work reply exceeds limit"
    );
    Ok(decode_dag_cbor(&response.reply)?)
}

async fn offline(
    command: AdminCommand,
    identity: &LocalIdentity,
    passkey: &dyn Authenticator,
    home: &StoreLocation,
    now: UnixMillis,
    context: &commonware_runtime::tokio::Context,
) -> Result<()> {
    let (state, root, revision, bearer) = match command {
        AdminCommand::Bootstrap {
            root_grant,
            state,
            bearer_scope,
            bearer_out,
        } => {
            let id: GrantId = root_grant
                .parse()
                .context("root grant must be 16 bytes of hex")?;
            let bearer = match (bearer_scope, bearer_out) {
                (Some(scope), Some(out)) => {
                    Some((read::<GrantSpec>(&scope)?, credential_output(&out)?, out))
                }
                _ => None,
            };
            (state, Some(id), None, bearer)
        }
        AdminCommand::Recover {
            expected_revision,
            state,
        } => (state, None, Some(Revision(expected_revision)), None),
        _ => anyhow::bail!("offline command required"),
    };
    let OfflineArgs {
        journal,
        administrator,
        credential_scope,
        holder,
        credential_out,
    } = state;
    let _ownership =
        hellas_authority::work_store::grant::StartupLock::acquire(&home.child(&journal))?;
    let administrator: GrantSpec = read(&administrator)?;
    let scope: GrantSpec = read(&credential_scope)?;
    let CredentialHolder::Node(holder) = read(&holder)? else {
        anyhow::bail!("the initial credential must be held by a device");
    };
    let subject = scope.subject;
    let authority = scope.authority;
    let output = credential_output(&credential_out)?;
    let network = hellas_authority::model::grant::grant_network();
    let approve = |ownership| {
        super::super::owner::approve(passkey, ownership, &administrator, &scope, holder)
    };
    let (secret, revision) = match (root, revision) {
        (Some(root), None) => {
            let (store, secret) = NodeStore::bootstrap(
                &home.child(&journal),
                network,
                root,
                approve(Ownership::Bootstrap { root, target: None }).await?,
                Some(identity.enrollment.clone()),
                now,
            )
            .await?;
            let mut revision = store.state().authority().revision();
            if let Some((scope, output, out)) = bearer {
                let node =
                    hellas_authority::node::NodeCoordinator::new(store, context.child("authority"));
                let caller = node
                    .authenticate_session(&secret, SessionKey::Passkey(passkey))
                    .await?;
                let (credential, bearer) =
                    Credential::prepare(scope, CredentialHolder::Bearer, caller.generation())?;
                profile::save_credential(output, &out, &bearer)?;
                let record = node.issue_credential(&caller, root, credential).await.with_context(|| format!(
                    "bearer {} is retained at {} pending confirmation; inspect-offline before using it or retrying issuance",
                    bearer.id(), out.display(),
                ))?;
                revision = record.revision();
            }
            (secret, revision)
        }
        (None, Some(expected)) => {
            let (record, secret) = NodeStore::recover_offline(
                &home.child(&journal),
                network,
                expected,
                approve(Ownership::Recover { expected }).await?,
                now,
            )
            .await?;
            (secret, record.revision)
        }
        _ => anyhow::bail!("invalid offline operation"),
    };
    profile::save_credential(output, &credential_out, &secret)
        .with_context(|| format!("authority committed at revision {}; credential publication failed; inspect-offline before recovery", revision.0))?;
    println!(
        "{}",
        serde_json::json!({
            "credential_id": hex::encode(secret.id().0), "credential_file": credential_out,
            "revision": revision.0,
            "subject": hex::encode(subject.as_bytes()), "subject_fingerprint": subject.fingerprint(),
            "authority": hex::encode(authority.0.as_bytes()),
        })
    );
    Ok(())
}

fn credential_output(path: &Path) -> Result<tempfile::NamedTempFile> {
    ensure!(!path.try_exists()?, "credential output already exists");
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(hellas_private::private_tempfile(
        parent,
        ".credential-",
        ".issuing",
    )?)
}

/// A foreground gateway has an ephemeral HTTP authority and keeps its bearer in memory.
/// The authority lives as long as the gateway and reads time from `context`.
pub async fn gateway_authority(
    journal: &StoreLocation,
    identity: &LocalIdentity,
    passkey: &dyn Authenticator,
    context: &commonware_runtime::tokio::Context,
) -> Result<(
    hellas_authority::node::NodeCoordinator,
    hellas_gateway::GatewayAccess,
)> {
    let now = UnixMillis::from(context.current());
    let administrator = super::super::owner::administrator(passkey.public_key()?, now)?;
    let authority = administrator.authority;
    let root = super::super::owner::ROOT_GRANT;
    let holder = NodeKey::from_public_key(identity.node_key.public_key())?;
    let approval = super::super::owner::approve(
        passkey,
        Ownership::Bootstrap { root, target: None },
        &administrator,
        &administrator,
        holder,
    )
    .await?;
    let (store, secret) = NodeStore::bootstrap(
        journal,
        hellas_authority::model::grant::grant_network(),
        root,
        approval,
        None,
        now,
    )
    .await?;
    let node = hellas_authority::node::NodeCoordinator::new(store, context.child("authority"));
    let caller = node
        .authenticate_session(&secret, SessionKey::Passkey(passkey))
        .await?;
    let invoke =
        hellas_authority::operations::Operation::named(hellas_authority::node::GATEWAY_INVOKE)?
            .permission(authority, None)?;
    let scope = GrantSpec {
        authority,
        subject: administrator.subject,
        permissions: [invoke].into(),
        issuance: None,
        delegation_depth: 0,
        not_before: now,
        expires: administrator.expires,
    };
    let authorization = GrantId(rand::random());
    node.grant(
        &caller,
        hellas_auth::authority::GrantCommand::Issue {
            authorization: root,
            id: authorization,
            spec: scope.clone(),
        },
    )
    .await?;
    let (credential, bearer) =
        Credential::prepare(scope, CredentialHolder::Bearer, caller.generation())?;
    node.issue_credential(&caller, root, credential).await?;
    let access = hellas_gateway::GatewayAccess::new(node.clone(), authorization, bearer).await?;
    Ok((node, access))
}

/// Claim a fresh node with the invite it printed, as its administrator with
/// the default owner scope, and keep the profile as paired node `name`.
pub async fn pair(
    invite: &str,
    name: &str,
    identity: &LocalIdentity,
    passkey: &dyn Authenticator,
    home: &Path,
    context: &commonware_runtime::tokio::Context,
) -> Result<()> {
    let now = UnixMillis::from(context.current());
    super::super::daemon::validate_name(name)?;
    if !invite.starts_with("hellas-invite:") {
        let principal = hellas_auth::authority::PrincipalId::from_public_key(
            hellas_auth::PublicKey::P256(passkey.public_key()?.to_compressed()),
        )?;
        let holder = NodeKey::from_public_key(identity.node_key.public_key())?;
        let bundle =
            hellas_sdk::access_bundle::AccessBundle::load(Path::new(invite), &principal, &holder)?;
        let directory = super::paired_nodes(home).join(name);
        if directory.join("profile.json").try_exists()? {
            let pin = profile::ClientProfile::remote_node(&directory.join("profile.json"))?;
            let provider = bundle
                .offers
                .first()
                .context("empty access bundle")?
                .offer();
            ensure!(
                pin.is_some_and(|(node, _)| node.as_bytes()
                    == &grant_transport(&provider.provider).unwrap_or_default()),
                "contact name belongs to another node"
            );
        }
        hellas_private::create_dir_all_durable(&directory)?;
        bundle.save(&directory.join("access"))?;
        println!("Paired {name}");
        return Ok(());
    }
    let invitation = node_control::bootstrap::Invitation::decode(invite)?;
    let root = super::super::owner::ROOT_GRANT;
    let scope = super::super::owner::administrator(passkey.public_key()?, now)?;
    let holder = hellas_auth::authority::NodeKey::from_public_key(identity.node_key.public_key())?;
    let approval = super::super::owner::approve(
        passkey,
        Ownership::Bootstrap {
            root,
            target: Some(*invitation.node.as_bytes()),
        },
        &scope,
        &scope,
        holder,
    )
    .await?;
    let (approval, secret) = approval.prepare(Some(*invitation.node.as_bytes()))?;
    let profile = profile::install_remote(
        &super::paired_nodes(home).join(name),
        scope.authority,
        root,
        &secret,
    )?;
    profile::pin_remote(&profile, invitation.node, &invitation.addresses)?;
    let endpoint = control_endpoint(identity, invitation.node).await?;
    let result =
        node_control::bootstrap::connect(context, &endpoint, &invitation, root, approval).await;
    endpoint.close().await;
    result.with_context(|| format!("credential {} retained in {}; authenticate and inspect its exact ID after a lost reply", secret.id(), profile.display()))?;
    println!(
        "{}",
        serde_json::json!({"profile":profile,"node_id":invitation.node,"credential_id":secret.id()})
    );
    Ok(())
}

fn print_status(status: hellas_rpc::pb::host::HostStatus) -> Result<()> {
    let machine = status.machine.map(|m| -> Result<_> {
                let limits: Vec<hellas_authority::model::grant::budget::Limit> = decode_dag_cbor(&m.limits)?;
                Ok(serde_json::json!({"revision": m.revision, "max_in_flight": m.max_in_flight, "limits": limits}))
            }).transpose()?;
    println!(
        "{}",
        serde_json::json!({
            "authority": hex::encode(status.authority),
            "revision": status.authority_revision,
            "generation": status.generation,
            "machine": machine,
        })
    );
    Ok(())
}

use hellas_authority::{
    authenticator::Authenticator, node::SessionKey, work_store::grant::NodeStore,
};
