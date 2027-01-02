//! Authority, grants and provider authentication.
pub mod grant;
pub(crate) use hellas_channel::work_store::ChannelStateError;

use hellas_storage::{
    Transaction as _,
    home::{DatabaseError, HomeDatabase},
};

/// Commit the counter of a verified Apple Open before trusting its producer.
pub async fn advance_apple_counter(
    database: &HomeDatabase,
    credential: &[u8; 33],
    counter: u32,
) -> Result<bool, DatabaseError> {
    let credential = credential.as_slice();
    let counter = i64::from(counter);
    let mut tx = database.write().await?;
    let result = sqlx::query_file!("queries/advance_apple_counter.sql", credential, counter)
        .execute(tx.connection())
        .await?;
    tx.commit().await?;
    Ok(result.rows_affected() != 0)
}
