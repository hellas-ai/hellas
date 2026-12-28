use super::super::{GrantChannelState, GrantTerminal};
use super::*;
use crate::model::grant::budget::MAX_BUDGET_PATH_LEN;
use crate::model::grant::records::{GrantDef, GrantPolicy};
use hellas_admission::{Candidate, HoldId, Key, Reservation, Spec};
use hellas_auth::{Digest, authority::AuthorityState};
use hellas_channel::work_store::{Channel, JobBook, JobPhase, JobState, JobTerminal, Role};
use hellas_rpc::ProviderEnrollmentBundle;

fn id(bytes: &[u8]) -> Result<[u8; 32], NodeStoreError> {
    bytes.try_into().map_err(|_| NodeStoreError::Malformed)
}

/// Check all rows against one consistent owner revision. No live admission
/// or fresh policy selection takes place while materializing existing work.
pub(super) async fn load(
    conn: &mut SqliteConnection,
    network: NetworkId,
    authority: AuthorityId,
) -> Result<(u64, State), NodeStoreError> {
    let mut tx = conn.begin().await?;
    let meta = sqlx::query_file!("queries/provider_meta.sql")
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(NodeStoreError::Malformed)?;
    let revision = uint(&meta.revision)?;
    if meta.format != FORMAT
        || revision == 0
        || meta.network != network.as_str()
        || meta.authority_id != authority.0.as_bytes().as_slice()
    {
        return Err(NodeStoreError::Malformed);
    }
    let admin = sqlx::query_file!("queries/provider_admin.sql")
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(NodeStoreError::Malformed)?;
    let identity = AuthorityState::restore(decode(&admin.authority)?)?;
    if identity.authority() != authority {
        return Err(NodeStoreError::Malformed);
    }
    let enrollment = admin
        .enrollment
        .as_deref()
        .map(ProviderEnrollmentBundle::from_canonical_bytes)
        .transpose()
        .map_err(|_| NodeStoreError::Malformed)?;
    let mut state = State::initialized(network, identity, enrollment)?;
    state.configuration = admin.configuration.as_deref().map(decode).transpose()?;
    state.paid_policy = admin.paid_policy.as_deref().map(decode).transpose()?;
    state.last_administration = admin.administration.as_deref().map(decode).transpose()?;
    state.last_work_administration = admin
        .work_administration
        .as_deref()
        .map(decode)
        .transpose()?;
    let clock = uint(&meta.clock)?;
    if clock < state.authority.now().0 {
        return Err(NodeStoreError::Malformed);
    }
    state.ledger.advance(clock);
    budgets(&mut tx, &mut state).await?;

    for row in sqlx::query_file!("queries/provider_resource.sql")
        .fetch_all(&mut *tx)
        .await?
    {
        let policy: GrantPolicy = decode(&row.policy)?;
        if row.resource != policy.resource.0.as_bytes().as_slice() {
            return Err(NodeStoreError::Malformed);
        }
        state
            .resources
            .insert(policy.resource, decode(&row.health)?);
        state.catalogue.insert(policy.resource, policy);
    }
    for row in sqlx::query_file!("queries/provider_grant.sql")
        .fetch_all(&mut *tx)
        .await?
    {
        let def: GrantDef = decode(&row.definition)?;
        if row.grant_id != def.id.0 {
            return Err(NodeStoreError::Malformed);
        }
        state.generations.insert(def.id, uint(&row.generation)?);
        state.grants.insert(def.id, def);
    }
    for row in sqlx::query_file!("queries/provider_history.sql")
        .fetch_all(&mut *tx)
        .await?
    {
        let def: GrantDef = decode(&row.definition)?;
        if row.grant_id != def.id.0 || uint(&row.revision)? != def.revision.0 {
            return Err(NodeStoreError::Malformed);
        }
        state.history.insert((def.id, def.revision), def);
    }
    work(&mut tx, &mut state).await?;
    tx.commit().await?;
    if counts(&state)
        != [
            meta.budgets,
            meta.resources,
            meta.allowances,
            meta.histories,
            meta.channels,
            meta.works,
            meta.holds,
        ]
    {
        return Err(NodeStoreError::Malformed);
    }
    state.validate()?;
    Ok((revision, state))
}

async fn budgets(conn: &mut SqliteConnection, state: &mut State) -> Result<(), NodeStoreError> {
    let mut pending = Vec::new();
    for row in sqlx::query_file!("queries/provider_budget.sql")
        .fetch_all(&mut *conn)
        .await?
    {
        let mut usage = Usage::default();
        if row.usage.len() != std::mem::size_of::<Usage>() {
            return Err(NodeStoreError::Malformed);
        }
        for (used, bytes) in usage.iter_mut().flatten().zip(row.usage.as_chunks::<8>().0) {
            *used = uint(bytes)?;
        }
        pending.push((decode::<Key>(&row.node)?, decode::<Spec>(&row.spec)?, usage));
    }
    // Parents can sort after their children. Missing parents, cycles and
    // excessive delegation depth must all fail closed.
    for _ in 0..MAX_BUDGET_PATH_LEN {
        if pending.is_empty() {
            break;
        }
        let mut deferred = Vec::new();
        for (key, spec, usage) in pending {
            if spec
                .parent
                .is_some_and(|parent| state.ledger.node(parent).is_none())
            {
                deferred.push((key, spec, usage));
            } else {
                state
                    .ledger
                    .restore_calendar_node(key, spec, usage)
                    .map_err(|_| NodeStoreError::Malformed)?;
            }
        }
        pending = deferred;
    }
    if !pending.is_empty() {
        return Err(NodeStoreError::Malformed);
    }
    for row in sqlx::query_file!("queries/provider_hold.sql")
        .fetch_all(&mut *conn)
        .await?
    {
        let hold = HoldId(id(&row.work_id)?);
        let recorded: Reservation = decode(&row.reservation)?;
        let leaf = *recorded.scopes().last().ok_or(NodeStoreError::Malformed)?;
        let charge = recorded.uniform_charge().ok_or(NodeStoreError::Malformed)?;
        let candidate = Candidate::path(leaf, charge);
        state
            .ledger
            .restore(hold, &candidate, state.now().0)
            .map_err(|_| NodeStoreError::Malformed)?;
        if state.ledger.hold(hold) != Some(&recorded) {
            return Err(NodeStoreError::Malformed);
        }
    }
    Ok(())
}

async fn work(conn: &mut SqliteConnection, state: &mut State) -> Result<(), NodeStoreError> {
    for row in sqlx::query_file!("queries/provider_channel.sql")
        .fetch_all(&mut *conn)
        .await?
    {
        let funding: GrantChannelState = decode(&row.identity)?;
        if row.channel_id != funding.id.0.as_bytes().as_slice() || row.grant_id != funding.grant.0 {
            return Err(NodeStoreError::Malformed);
        }
        let mut book = JobBook::default();
        book.proposal_nonces.insert((), uint(&row.nonce)?);
        state.channels.insert(
            funding.id.0,
            Channel {
                funding,
                ledger: (),
                side: Role::Provider,
                book,
            },
        );
    }
    for row in sqlx::query_file!("queries/provider_work.sql")
        .fetch_all(&mut *conn)
        .await?
    {
        let work_id = Digest::from_bytes(id(&row.work_id)?);
        let authorization = GrantJobAuthorizationV1::decode(&row.authorization)?;
        if row.channel_id != authorization.channel_id.0.as_bytes().as_slice()
            || uint(&row.nonce)? != authorization.proposal_nonce
            || authorization.encode() != row.authorization
        {
            return Err(NodeStoreError::Malformed);
        }
        let book = &mut state
            .channels
            .get_mut(&authorization.channel_id.0)
            .ok_or(NodeStoreError::Malformed)?
            .book;
        let phase =
            JobPhase::from_code(u8::try_from(row.phase).map_err(|_| NodeStoreError::Malformed)?)?;
        let client_signature = decode(&row.client_signature)?;
        let provider_signature = decode(&row.provider_signature)?;
        if let Some(outcome) = row.outcome {
            book.terminals.insert(
                work_id,
                JobTerminal {
                    proposal: (),
                    work_id,
                    phase,
                    outcome: GrantTerminal {
                        authorization,
                        client_signature,
                        provider_signature,
                        outcome: decode(&outcome)?,
                        result: row.result.as_deref().map(decode).transpose()?,
                    },
                },
            );
        } else {
            if row.result.is_some() {
                return Err(NodeStoreError::Malformed);
            }
            book.jobs.insert(
                work_id,
                JobState {
                    selection: None,
                    authorization,
                    work_id,
                    prepared_input: bytes::Bytes::new(),
                    client_signature,
                    provider_signature: Some(provider_signature),
                    phase,
                    result: None,
                    transcript: bytes::Bytes::new(),
                },
            );
        }
        state.admissions.insert(work_id, decode(&row.admission)?);
    }
    Ok(())
}
