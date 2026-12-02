//! Typed requests on an authenticated HostControl connection.
use anyhow::{Result, ensure};
use hellas_auth::authority::{
    AdministrationCommand, AdministrationRecord, AuthorityInspection, Credential,
    CredentialCommand, GrantCommand, GrantId, InspectionQuery,
};
use hellas_authority::model::grant::admin::{
    MAX_ADMIN_BYTES, WorkControlCommand, WorkControlReply,
};
use hellas_rpc::{
    pb::host::{
        GrantControlRequest, InspectAuthorityRequest, IssueCredentialRequest, WorkControlRequest,
    },
    protocol::value::{canonical_dag_cbor, decode_bounded},
    services::host_control::HostControlClientImpl,
};
use hellas_wire::StreamTransport;

pub async fn inspect<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    query: InspectionQuery,
) -> Result<AuthorityInspection>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let response = client
        .inspect_authority(InspectAuthorityRequest {
            authorization: authorization.0.to_vec(),
            query: canonical_dag_cbor(&query)?,
        })
        .await?;
    Ok(decode_bounded(&response.reply, MAX_ADMIN_BYTES)?)
}

pub async fn issue<T>(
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
    let record: AdministrationRecord = decode_bounded(&response.record, MAX_ADMIN_BYTES)?;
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

pub async fn work<T>(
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
    Ok(decode_bounded(&response.reply, MAX_ADMIN_BYTES)?)
}

pub async fn grant<T>(
    client: &HostControlClientImpl<T>,
    command: GrantCommand,
) -> Result<AdministrationRecord>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let reply = client
        .grant_control(GrantControlRequest {
            command: canonical_dag_cbor(&command)?,
        })
        .await?;
    let record: AdministrationRecord = decode_bounded(&reply.reply, MAX_ADMIN_BYTES)?;
    ensure!(
        record.command() == &AdministrationCommand::Grant(command),
        "grant reply differs from request"
    );
    Ok(record)
}
