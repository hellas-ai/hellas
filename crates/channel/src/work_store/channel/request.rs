//! A numbered request belongs to the buyer. Its channel owns the proposal
//! and records how it ended before the job itself can be forgotten.
use super::rows::{array, digest};
use super::{Digest, WorkStoreError};
use crate::model::bundle::SetupId;
use hellas_private::FileLock;
use hellas_storage::home::{DatabaseError, HomeDatabase};
use sqlx::{SqliteConnection, query_file};

pub struct Request {
    database: HomeDatabase,
    pub id: Digest,
    _lease: FileLock,
}

pub enum Status {
    Try,
    Open {
        work: Digest,
        setup: Option<SetupId>,
    },
    Finished {
        work: Digest,
        setup: Option<SetupId>,
        transcript: Option<Vec<u8>>,
    },
    Unclear,
}

#[derive(Clone, Copy, Debug, sqlx::Type)]
#[sqlx(rename_all = "lowercase")]
pub enum Outcome {
    Unclear,
    Finished,
}

impl Outcome {
    pub async fn record(self, db: &mut SqliteConnection, work: Digest) -> Result<(), sqlx::Error> {
        let work = work.as_bytes().as_slice();
        query_file!("queries/request_end.sql", self, work)
            .execute(db)
            .await?;
        Ok(())
    }
}

impl Request {
    pub fn open(database: &HomeDatabase, id: Digest) -> Result<Self, DatabaseError> {
        Ok(Self {
            database: database.clone(),
            id,
            _lease: database.lease(&format!("request-{id}"))?,
        })
    }

    /// A writer waits for a commit still in flight when its caller stopped.
    pub async fn status(&self) -> Result<Status, WorkStoreError> {
        let id = self.id.as_bytes().as_slice();
        let mut tx = self.database.write().await?;
        let Some(row) = query_file!("queries/request_find.sql", id)
            .fetch_optional(tx.connection())
            .await?
        else {
            return Ok(Status::Try);
        };
        let work = digest(row.work)?;
        let setup = row.setup.map(array).transpose()?.map(SetupId::from_bytes);
        Ok(match row.outcome {
            Some(Outcome::Finished) => Status::Finished {
                work,
                setup,
                transcript: row.transcript,
            },
            Some(Outcome::Unclear) => Status::Unclear,
            None => Status::Open { work, setup },
        })
    }

    pub async fn pending(database: &HomeDatabase, work: Digest) -> Result<bool, WorkStoreError> {
        let mut tx = database.write().await?;
        Ok(Self::pending_in(tx.connection(), work).await?)
    }

    async fn pending_in(db: &mut SqliteConnection, work: Digest) -> Result<bool, sqlx::Error> {
        let work = work.as_bytes().as_slice();
        Ok(query_file!("queries/request_pending.sql", work)
            .fetch_optional(db)
            .await?
            .is_some())
    }

    pub async fn propose(
        &self,
        db: &mut SqliteConnection,
        setup: Option<SetupId>,
        work: Digest,
    ) -> Result<(), sqlx::Error> {
        let setup = setup.as_ref().map(|id| id.as_bytes().as_slice());
        let work = work.as_bytes().as_slice();
        let id = self.id.as_bytes().as_slice();
        query_file!("queries/request_propose.sql", id, work, setup)
            .execute(db)
            .await?;
        Ok(())
    }

    pub async fn save_transcript(
        db: &mut SqliteConnection,
        work: Digest,
        transcript: &[u8],
        outcome: Option<Outcome>,
    ) -> Result<(), sqlx::Error> {
        // Avoid binding a large transcript for an unnumbered job.
        if !Self::pending_in(db, work).await? {
            return Ok(());
        }
        let work = work.as_bytes().as_slice();
        query_file!("queries/request_transcript.sql", transcript, outcome, work)
            .execute(db)
            .await?;
        Ok(())
    }
}
