//! A grant channel's rows. Inputs, credentials and output bodies are not among
//! them.
use super::*;
use crate::work_store::grant::codec::{decode, digest, encode, signature};
use hellas_channel::model::work::PrivateRecord as _;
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
    let jobs = query_file!("queries/grant_client_jobs.sql", channel)
        .fetch_all(db)
        .await?;
    for row in jobs {
        let work_id = digest(row.work)?;
        let mut job = JobState::proposed(
            GrantJobAuthorizationV1::decode(&row.authorization)?,
            work_id,
            row.selection.as_deref().map(decode).transpose()?,
            signature(row.client_signature)?,
        );
        if let Some(provider) = row.provider_signature {
            job.stage = JobStage::Accepted(signature(provider)?);
        } else {
            state.book.pending_proposal = Some(work_id);
        }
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
    query_file!(
        "queries/grant_client_save_channel.sql",
        channel,
        clock,
        nonce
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
        let provider = job.provider_signature();
        let provider = provider
            .as_ref()
            .map(|signature| signature.bytes().as_slice());
        query_file!(
            "queries/grant_client_save_job.sql",
            channel,
            work,
            authorization,
            selection,
            client,
            provider
        )
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}
