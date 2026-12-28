use super::*;
use db::write_one;

fn scalar(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

pub(super) async fn save(
    conn: &mut SqliteConnection,
    prior: Option<&State>,
    state: &State,
    revision: u64,
) -> Result<(), NodeStoreError> {
    let [
        budgets,
        resources,
        allowances,
        histories,
        channels,
        works,
        holds,
    ] = counts(state);
    let clock = scalar(state.now().0);
    if let Some(prior) = prior {
        write_one!(
            conn,
            "queries/provider_save_meta.sql",
            scalar(revision),
            clock,
            budgets,
            resources,
            allowances,
            histories,
            channels,
            works,
            holds,
            scalar(revision - 1),
            clock
        );
        prune(conn, prior, state).await?;
    } else {
        let authority = state.authority.authority();
        write_one!(
            conn,
            "queries/provider_initialize.sql",
            1,
            FORMAT,
            state.network.as_str(),
            authority.0.as_bytes().as_slice(),
            scalar(revision),
            clock,
            budgets,
            resources,
            allowances,
            histories,
            channels,
            works,
            holds
        );
    }

    if prior.is_none_or(|p| {
        p.authority != state.authority
            || p.provider != state.provider
            || p.configuration != state.configuration
            || p.last_administration != state.last_administration
            || p.last_work_administration != state.last_work_administration
            || p.paid_policy != state.paid_policy
    }) {
        write_one!(
            conn,
            "queries/provider_save_admin.sql",
            1,
            encode(&state.authority.snapshot())?,
            state.provider.as_ref().map(|p| p.canonical_bytes()),
            state.configuration.as_ref().map(encode).transpose()?,
            state.last_administration.as_ref().map(encode).transpose()?,
            state
                .last_work_administration
                .as_ref()
                .map(encode)
                .transpose()?,
            state.paid_policy.as_ref().map(encode).transpose()?,
        );
    }
    for (key, node) in state.ledger.nodes() {
        if prior.and_then(|p| p.ledger.node(*key)) == Some(node) {
            continue;
        }
        let mut usage = Vec::with_capacity(std::mem::size_of::<Usage>());
        for meter in Meter::ALL {
            for window in Window::CALENDAR {
                usage.extend_from_slice(&node.counter(meter, window).used.to_be_bytes());
            }
        }
        write_one!(
            conn,
            "queries/provider_save_budget.sql",
            encode(key)?,
            encode(node.spec())?,
            usage
        );
    }
    for (id, policy) in &state.catalogue {
        let health = state.resources.get(id).ok_or(NodeStoreError::Malformed)?;
        if prior.is_some_and(|p| {
            p.catalogue.get(id) == Some(policy) && p.resources.get(id) == Some(health)
        }) {
            continue;
        }
        write_one!(
            conn,
            "queries/provider_save_resource.sql",
            id.0.as_bytes().as_slice(),
            encode(policy)?,
            encode(health)?
        );
    }
    for (id, def) in &state.grants {
        let generation = state.generation(*id).ok_or(NodeStoreError::Malformed)?;
        if prior.is_some_and(|p| p.grant(*id) == Some(def) && p.generation(*id) == Some(generation))
        {
            continue;
        }
        write_one!(
            conn,
            "queries/provider_save_grant.sql",
            id.0.as_slice(),
            scalar(generation),
            encode(def)?
        );
    }
    for (key, def) in &state.history {
        if prior.is_some_and(|p| p.history.contains_key(key)) {
            continue;
        }
        write_one!(
            conn,
            "queries/provider_save_history.sql",
            def.id.0.as_slice(),
            scalar(def.revision.0),
            encode(def)?
        );
    }
    for (id, channel) in &state.channels {
        let before = prior.and_then(|p| p.channels.get(id));
        let nonce = channel.book.proposal_nonce_high_water(());
        if before.is_none_or(|p| p.book.proposal_nonce_high_water(()) != nonce) {
            write_one!(
                conn,
                "queries/provider_save_channel.sql",
                id.as_bytes().as_slice(),
                channel.funding.grant.0.as_slice(),
                encode(&channel.funding)?,
                scalar(nonce)
            );
        }

        let active = channel
            .book
            .jobs()
            .filter(|j| before.and_then(|c| c.book.job_by_id(j.work_id)) != Some(*j))
            .map(|j| {
                (
                    j.work_id,
                    j.phase,
                    &j.authorization,
                    &j.client_signature,
                    j.provider_signature.as_ref(),
                    None,
                )
            });
        let ended = channel
            .book
            .terminals()
            .filter(|t| {
                before
                    .and_then(|c| c.book.terminal_by_id(t.work_id))
                    .is_none()
            })
            .map(|t| {
                let e = &t.outcome;
                (
                    t.work_id,
                    t.phase,
                    &e.authorization,
                    &e.client_signature,
                    Some(&e.provider_signature),
                    Some(e),
                )
            });
        for (id, phase, a, client, provider, terminal) in active.chain(ended) {
            let admission = state.admissions.get(&id).ok_or(NodeStoreError::Malformed)?;
            let provider = provider.ok_or(NodeStoreError::Malformed)?;
            write_one!(
                conn,
                "queries/provider_save_work.sql",
                id.as_bytes().as_slice(),
                a.channel_id.0.as_bytes().as_slice(),
                scalar(a.proposal_nonce),
                a.encode(),
                encode(client)?,
                encode(provider)?,
                i64::from(phase.code()),
                encode(admission)?,
                terminal.map(|t| encode(&t.outcome)).transpose()?,
                terminal
                    .and_then(|t| t.result.as_ref())
                    .map(encode)
                    .transpose()?,
            );
        }
    }
    for (id, reservation) in state.ledger.holds() {
        if prior.is_some_and(|p| p.ledger.hold(*id).is_some()) {
            continue;
        }
        write_one!(
            conn,
            "queries/provider_save_hold.sql",
            id.0.as_slice(),
            encode(reservation)?
        );
    }
    Ok(())
}

async fn prune(
    conn: &mut SqliteConnection,
    prior: &State,
    state: &State,
) -> Result<(), NodeStoreError> {
    for (id, _) in prior.ledger.holds() {
        if state.ledger.hold(*id).is_none() {
            write_one!(conn, "queries/provider_delete_hold.sql", id.0.as_slice());
        }
    }
    for id in prior.admissions.keys() {
        if !state.admissions.contains_key(id) {
            write_one!(
                conn,
                "queries/provider_delete_work.sql",
                id.as_bytes().as_slice()
            );
        }
    }
    for id in prior.channels.keys() {
        if !state.channels.contains_key(id) {
            write_one!(
                conn,
                "queries/provider_delete_channel.sql",
                id.as_bytes().as_slice()
            );
        }
    }
    for (id, revision) in prior.history.keys() {
        if !state.history.contains_key(&(*id, *revision)) {
            write_one!(
                conn,
                "queries/provider_delete_history.sql",
                id.0.as_slice(),
                scalar(revision.0)
            );
        }
    }
    Ok(())
}
