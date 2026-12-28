//! The buyer owns one nonce lane. Only signed evidence, selection and the
//! outstanding exchange are durable. No input, credentials or output bodies.
use super::super::db::write_one;
use super::*;
use sqlx::{Connection, SqliteConnection, query_file};

impl Binding {
    pub(super) async fn read(
        &self,
        db: &mut SqliteConnection,
    ) -> Result<Option<(ClientState, u64)>, NodeStoreError> {
        let mut tx = db.begin().await?;
        let header = query_file!("queries/client_book.sql")
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(NodeStoreError::Malformed)?;
        let revision = uint(&header.revision)?;
        if revision == 0
            && header.channel == [0; 32]
            && header.jobs == 0
            && uint(&header.clock)? == 0
            && uint(&header.high_water)? == 0
        {
            return Ok(None);
        }
        if revision == 0 {
            return Err(NodeStoreError::Malformed);
        }
        if header.channel != self.channel.id.0.as_bytes() {
            return Err(GrantError::Audience.into());
        }
        let rows = query_file!("queries/client_work.sql")
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        if rows.len() != header.jobs as usize || rows.len() > MAX_JOBS {
            return Err(NodeStoreError::Malformed);
        }
        let high = uint(&header.high_water)?;
        let mut state = ClientState {
            now: UnixMillis(uint(&header.clock)?),
            ..Default::default()
        };
        if high > 0 {
            state.book.proposal_nonces.insert((), high);
        }
        for row in rows {
            let authorization = GrantJobAuthorizationV1::decode(&row.authorization)?;
            if row.channel != header.channel
                || uint(&row.nonce)? != authorization.proposal_nonce
                || row.authorization != authorization.encode()
            {
                return Err(NodeStoreError::Malformed);
            }
            let id = self.restore_job(
                &mut state,
                StoredJob {
                    authorization,
                    selection: row.selection.as_deref().map(decode).transpose()?,
                    client_signature: decode(&row.proposal)?,
                    provider_signature: row.acceptance.as_deref().map(decode).transpose()?,
                    result: row.result.as_deref().map(decode).transpose()?,
                },
                high,
            )?;
            if row.work != id.as_bytes()
                || (row.pending != 0 && state.book.pending_proposal.replace(id).is_some())
            {
                return Err(NodeStoreError::Malformed);
            }
        }
        state.book.revalidate_exchange(Role::Client)?;
        Ok(Some((state, revision)))
    }

    pub(super) async fn save(
        &self,
        db: &mut Database,
        prior: Option<(&ClientState, u64)>,
        next: &ClientState,
    ) -> Result<u64, NodeStoreError> {
        let previous = prior.map_or(0, |(_, r)| r);
        let revision = previous
            .checked_add(1)
            .ok_or(StorageError::GenerationExhausted)?;
        let channel = self.channel.id.0.as_bytes().as_slice();
        let expected = if prior.is_some() { channel } else { &[0; 32] };
        let previous = previous.to_be_bytes();
        let nonce = next.book.proposal_nonce_high_water(()).to_be_bytes();
        let clock = next.now.0.to_be_bytes();
        let count = next.book.jobs.len() as i64;
        let rev = revision.to_be_bytes();
        let admission = prior.is_none_or(|(old, _)| {
            next.book.proposal_nonce_high_water(()) > old.book.proposal_nonce_high_water(())
        });
        db.ensure_headroom(admission).await?;
        let mut tx = db.begin().await?;
        write_one!(
            tx,
            "queries/client_save_book.sql",
            channel,
            &rev[..],
            &clock[..],
            &nonce[..],
            count,
            expected,
            &previous[..],
            &clock[..],
            &nonce[..]
        );
        if let Some((old, _)) = prior {
            for key in old
                .book
                .jobs
                .keys()
                .filter(|id| !next.book.jobs.contains_key(id))
            {
                let work = key.as_bytes().as_slice();
                write_one!(tx, "queries/client_delete.sql", work);
            }
        }
        for (id, job) in &next.book.jobs {
            let pending = next.book.pending_proposal() == Some(*id);
            if prior.is_some_and(|(old, _)| {
                old.book.job_by_id(*id) == Some(job)
                    && (old.book.pending_proposal() == Some(*id)) == pending
            }) {
                continue;
            }
            let work = id.as_bytes().as_slice();
            let nonce = job.authorization().proposal_nonce.to_be_bytes();
            let authorization = job.authorization().encode();
            let selection = job.selection.as_ref().map(encode).transpose()?;
            let proposal = encode(&job.client_signature())?;
            let acceptance = job.provider_signature().as_ref().map(encode).transpose()?;
            let result = job
                .result()
                .map(|(result, signature)| {
                    encode(&SignedResult {
                        result: *result,
                        signature: *signature,
                    })
                })
                .transpose()?;
            write_one!(
                tx,
                "queries/client_save_work.sql",
                channel,
                work,
                &nonce[..],
                authorization,
                selection,
                proposal,
                acceptance,
                result,
                pending
            );
        }
        tx.commit().await?;
        Ok(revision)
    }
}
