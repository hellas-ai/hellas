//! A grant channel's rows. Inputs, credentials and output bodies are not among
//! them.
use super::*;
use hellas_channel::model::work::PrivateRecord as _;
use hellas_rpc::protocol::value::{canonical_dag_cbor, decode_dag_cbor};
use sqlx::{SqliteConnection, query_file};

pub(super) async fn load(
    db: &mut SqliteConnection,
    channel: ChannelId,
) -> Result<ClientState, NodeStoreError> {
    let channel = channel.0.as_bytes().as_slice();
    let Some(row) = query_file!("queries/grant_client_channel.sql", channel)
        .fetch_optional(&mut *db)
        .await?
    else {
        return Ok(ClientState::default());
    };
    let mut state = ClientState {
        now: UnixMillis(row.clock.cast_unsigned()),
        ..Default::default()
    };
    state
        .book
        .proposal_nonces
        .insert((), row.nonce.cast_unsigned());
    state.book.pending_proposal = row.pending.map(digest).transpose()?;
    let jobs = query_file!("queries/grant_client_jobs.sql", channel)
        .fetch_all(db)
        .await?;
    for row in jobs {
        let work_id = digest(row.work)?;
        let result: Option<SignedResult> = row.result.as_deref().map(decode).transpose()?;
        let provider_signature = row.provider_signature.map(signature).transpose()?;
        let job = JobState {
            selection: row.selection.as_deref().map(decode).transpose()?,
            authorization: GrantJobAuthorizationV1::decode(&row.authorization)?,
            work_id,
            prepared_input: bytes::Bytes::new(),
            client_signature: signature(row.client_signature)?,
            provider_signature,
            phase: match (&provider_signature, &result) {
                (_, Some(_)) => JobPhase::Ready,
                (Some(_), None) => JobPhase::Accepted,
                (None, None) => JobPhase::HalfSigned,
            },
            result: result.map(|signed| (signed.result, signed.signature)),
            transcript: bytes::Bytes::new(),
        };
        state.book.jobs.insert(work_id, job);
    }
    Ok(state)
}

pub(super) async fn save(
    db: &mut SqliteConnection,
    channel: ChannelId,
    saved: &ClientState,
    next: &ClientState,
) -> Result<(), NodeStoreError> {
    let channel = channel.0.as_bytes().as_slice();
    let clock = next.now.0.cast_signed();
    let nonce = next.book.proposal_nonce_high_water(()).cast_signed();
    let pending = next.book.pending_proposal();
    let pending = pending.as_ref().map(|work| work.as_bytes().as_slice());
    query_file!(
        "queries/grant_client_save_channel.sql",
        channel,
        clock,
        nonce,
        pending
    )
    .execute(&mut *db)
    .await?;
    for work in saved.book.jobs.keys() {
        if !next.book.jobs.contains_key(work) {
            let work = work.as_bytes().as_slice();
            query_file!("queries/grant_client_forget_job.sql", channel, work)
                .execute(&mut *db)
                .await?;
        }
    }
    for (work, job) in &next.book.jobs {
        if saved.book.jobs.get(work) == Some(job) {
            continue;
        }
        let work = work.as_bytes().as_slice();
        let authorization = job.authorization.encode();
        let selection = job.selection.as_ref().map(encode).transpose()?;
        let client = job.client_signature.bytes().as_slice();
        let provider = job.provider_signature.as_ref();
        let provider = provider.map(|signature| signature.bytes().as_slice());
        let result = job
            .result
            .map(|(result, signature)| encode(&SignedResult { result, signature }));
        let result = result.transpose()?;
        query_file!(
            "queries/grant_client_save_job.sql",
            channel,
            work,
            authorization,
            selection,
            client,
            provider,
            result
        )
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

fn bytes<const N: usize>(stored: Vec<u8>) -> Result<[u8; N], NodeStoreError> {
    stored.try_into().map_err(|_| NodeStoreError::Malformed)
}
fn digest(stored: Vec<u8>) -> Result<Digest, NodeStoreError> {
    bytes(stored).map(Digest::from_bytes)
}
/// A grant channel's client and provider both sign with secp256k1 keys.
fn signature(stored: Vec<u8>) -> Result<Signature, NodeStoreError> {
    bytes(stored).map(Signature::Secp256k1)
}
fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, NodeStoreError> {
    canonical_dag_cbor(value).map_err(|_| NodeStoreError::Malformed)
}
fn decode<T: serde::de::DeserializeOwned>(stored: &[u8]) -> Result<T, NodeStoreError> {
    decode_dag_cbor(stored).map_err(|_| NodeStoreError::Malformed)
}
