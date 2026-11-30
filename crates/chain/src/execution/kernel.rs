use super::{store::UtxoDatabase, verifier::ChainVerifier, working_set::BlockWorkingSet};
use crate::domain::{
    Coin, MAX_EDGE_LIFETIME_BLOCKS, Object, ObjectId, ObjectKind, SettlementKey, Transaction,
    coin_object_id, edge_object_id, genesis_object_id, registry_chunk_object_id,
};
use commonware_codec::{Encode, EncodeSize};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_glue::stateful::db::DatabaseSet;
use commonware_runtime::Spawner;
use commonware_storage::Context as StorageContext;
use hellas_kernel::InvalidProofReason;
use hellas_kernel::{
    ApplyError, CloseKind, Coin as KernelCoin, CoinId, Context as KernelContext, EdgeId, Event,
    EventKind, RegistryChunkId, RegistryDiff, Reshape, State, TermsProfile, Tx as KernelTx,
    channel_record_slot,
};
use thiserror::Error;
use tracing::warn;

type Batch<E> = <UtxoDatabase<E> as DatabaseSet<E>>::Unmerkleized;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecutionError {
    #[error("object not found: {id:?}")]
    ObjectNotFound { id: ObjectId },
    #[error("wrong object kind for {id:?}: expected {expected}, found {actual}")]
    WrongObjectKind {
        id: ObjectId,
        expected: ObjectKind,
        actual: ObjectKind,
    },
    #[error("executed {0} root differs from the certified block")]
    RootMismatch(&'static str),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("kernel host/store contract failure: {error:?}")]
    KernelHostContract { error: ApplyError },
    #[error("kernel transaction rejected: {error:?}")]
    KernelApply { error: ApplyError },
    #[error("staked open lifetime {blocks} blocks exceeds the consensus cap {max}")]
    EdgeLifetimeExceeded { blocks: u64, max: u64 },
}

impl ExecutionError {
    pub fn is_transient_for_mempool(&self) -> bool {
        matches!(
            self,
            Self::ObjectNotFound { .. }
                | Self::KernelApply {
                    error: ApplyError::InvalidProof {
                        reason: InvalidProofReason::TimeoutNotReached,
                        ..
                    }
                }
        )
    }

    pub fn is_fatal_storage(&self) -> bool {
        matches!(self, Self::Storage(_) | Self::KernelHostContract { .. })
    }
}

fn storage_err<E: core::fmt::Debug>(err: E) -> ExecutionError {
    ExecutionError::Storage(format!("{err:?}"))
}

pub async fn execute_all<E>(
    context: KernelContext,
    verifier: &ChainVerifier,
    txs: &[Transaction],
    genesis_allocations: &[(SettlementKey, u64)],
    batches: Batch<E>,
) -> Result<Batch<E>, ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let mut batches = maybe_seed_genesis(context, genesis_allocations, batches, None).await?;
    for tx in txs {
        let next = apply_transaction(batches, context, verifier, tx)
            .await
            .map_err(|failure| failure.1)?;
        batches = next;
    }
    Ok(batches)
}

pub async fn execute_proposal<E>(
    context: KernelContext,
    verifier: &ChainVerifier,
    candidates: Vec<Transaction>,
    genesis_allocations: &[(SettlementKey, u64)],
    max_txs: usize,
    max_tx_bytes: usize,
    batches: Batch<E>,
) -> Result<(Batch<E>, Vec<Transaction>, Vec<Transaction>), ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let mut batches = maybe_seed_genesis(context, genesis_allocations, batches, None).await?;
    let mut included = Vec::new();
    let mut retained = Vec::new();
    let mut included_bytes = 0_usize;
    let mut candidates = candidates.into_iter();

    while let Some(tx) = candidates.next() {
        let next_bytes = included_bytes.saturating_add(tx.encode_size());
        if included.len() >= max_txs || next_bytes > max_tx_bytes {
            retained.push(tx);
            retained.extend(candidates);
            break;
        }

        match apply_transaction(batches, context, verifier, &tx)
            .await
            .map_err(|failure| *failure)
        {
            Ok(next) => {
                batches = next;
                included_bytes = next_bytes;
                included.push(tx);
            }
            Err((next, err))
                if err.is_transient_for_mempool() && !channel_edge_consumed(&tx, &err) =>
            {
                batches = next;
                retained.push(tx);
            }
            Err((next, err)) if err.is_fatal_storage() => {
                let _ = next;
                return Err(err);
            }
            Err((next, err)) => {
                warn!(
                    txid = %Sha256::hash(&tx.encode()),
                    error = ?err,
                    "dropping rejected transaction from proposal"
                );
                batches = next;
            }
        }
    }

    Ok((batches, included, retained))
}

fn channel_edge_consumed(transaction: &Transaction, error: &ExecutionError) -> bool {
    let Some((response, _)) = transaction.channel_move() else {
        return false;
    };
    matches!(
        error,
        ExecutionError::ObjectNotFound { id }
            if *id == edge_object_id(response.edge)
    )
}

// Preserve the validator's allocation limit and identifier derivation for replay.
fn genesis_coins(
    allocations: &[(SettlementKey, u64)],
) -> impl Iterator<Item = (ObjectId, Coin)> + '_ {
    allocations
        .iter()
        .enumerate()
        .map_while(|(idx, (owner, balance))| {
            let Ok(index) = u16::try_from(idx) else {
                warn!(
                    index = idx,
                    "validator index overflow; truncating genesis allocation"
                );
                return None;
            };
            Some((genesis_object_id(index), Coin::owned(*owner, *balance)))
        })
}

async fn maybe_seed_genesis<E>(
    context: KernelContext,
    genesis_allocations: &[(SettlementKey, u64)],
    mut batches: Batch<E>,
    mut changes: Option<&mut Vec<(ObjectId, Option<Object>)>>,
) -> Result<Batch<E>, ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    if context.block_height().get() != 1 {
        return Ok(batches);
    }

    for (id, coin) in genesis_coins(genesis_allocations) {
        batches = super::owner_tree::write_owned(batches, id, Some(Object::Coin(coin)))
            .await
            .map_err(|failure| failure.1)?;
        if let Some(changes) = changes.as_deref_mut() {
            changes.push((id, Some(Object::Coin(coin))));
        }
    }
    Ok(batches)
}

async fn apply_transaction<E>(
    batches: Batch<E>,
    context: KernelContext,
    verifier: &ChainVerifier,
    tx: &Transaction,
) -> Result<Batch<E>, Box<(Batch<E>, ExecutionError)>>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    match tx {
        Transaction::Kernel(tx) => apply_kernel_transaction(batches, context, verifier, tx).await,
    }
}

async fn load_coin_slot<E>(
    batches: &Batch<E>,
    working: &mut BlockWorkingSet,
    id: CoinId,
) -> Result<(), ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let object_id = coin_object_id(id);
    let coin = match batches.get(&object_id).await.map_err(storage_err)? {
        Some(Object::Coin(coin)) => Some(KernelCoin::from(coin)),
        Some(object) => {
            return Err(ExecutionError::WrongObjectKind {
                id: object_id,
                expected: ObjectKind::Coin,
                actual: object.kind(),
            });
        }
        None => None,
    };
    working.insert_coin_slot(id, coin);
    Ok(())
}

async fn load_edge_slot<E>(
    batches: &Batch<E>,
    working: &mut BlockWorkingSet,
    id: EdgeId,
) -> Result<(), ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let object_id = edge_object_id(id);
    let edge = match batches.get(&object_id).await.map_err(storage_err)? {
        Some(Object::Edge(edge)) => Some(edge),
        Some(object) => {
            return Err(ExecutionError::WrongObjectKind {
                id: object_id,
                expected: ObjectKind::Edge,
                actual: object.kind(),
            });
        }
        None => None,
    };
    working.insert_edge_slot(id, edge);
    Ok(())
}

/// Preloads the registry chunk slot `id` into `working`.
///
/// Kept beside the coin and edge loaders because the three obey one rule:
/// a slot the kernel may write has to be declared before apply, whether
/// it is currently occupied or not.
async fn load_registry_chunk_slot<E>(
    batches: &Batch<E>,
    working: &mut BlockWorkingSet,
    id: RegistryChunkId,
) -> Result<(), ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let object_id = registry_chunk_object_id(id);
    let chunk = match batches.get(&object_id).await.map_err(storage_err)? {
        Some(Object::RegistryChunk(chunk)) => Some(chunk),
        Some(object) => {
            return Err(ExecutionError::WrongObjectKind {
                id: object_id,
                expected: ObjectKind::RegistryChunk,
                actual: object.kind(),
            });
        }
        None => None,
    };
    working.insert_registry_chunk_slot(id, chunk);
    Ok(())
}

async fn load_kernel_slots<E>(
    batches: &Batch<E>,
    context: KernelContext,
    tx: &KernelTx,
) -> Result<BlockWorkingSet, ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let mut working = BlockWorkingSet::new();
    match tx {
        KernelTx::Open { funding, terms, .. } => {
            for id in funding
                .get(hellas_kernel::Side::A)
                .iter()
                .chain(funding.get(hellas_kernel::Side::B))
            {
                load_coin_slot(batches, &mut working, *id).await?;
            }
            load_edge_slot(batches, &mut working, KernelTx::edge_id_of(funding, terms)).await?;
        }
        KernelTx::Close {
            input,
            proof,
            outputs,
        } => {
            load_edge_slot(batches, &mut working, *input).await?;
            for id in KernelTx::close_output_ids(*input, outputs).iter() {
                load_coin_slot(batches, &mut working, *id).await?;
            }
            // Both paid proofs commit the presence or absence of the record.
            if matches!(proof.kind(), CloseKind::Agreed | CloseKind::Contested) {
                load_registry_chunk_slot(
                    batches,
                    &mut working,
                    channel_record_slot(context.network(), *input),
                )
                .await?;
            }
        }
        // A move consumes nothing. It reads the edge it addresses and
        // writes the one derived contest slot, and the host has to
        // declare both: `BlockWorkingSet` reports an undeclared read as
        // absence, which would let a live edge masquerade as missing.
        KernelTx::Move { action } => {
            let payment_edge = action.edge;
            load_edge_slot(batches, &mut working, payment_edge).await?;
            load_registry_chunk_slot(
                batches,
                &mut working,
                channel_record_slot(context.network(), payment_edge),
            )
            .await?;
        }
        // A reshape consumes its inputs and issues its outputs, and owns
        // nothing else.
        KernelTx::Owner(reshape) => {
            for id in reshape.inputs() {
                load_coin_slot(batches, &mut working, *id).await?;
            }
            let outputs =
                Reshape::output_ids(context.network(), reshape.inputs(), reshape.outputs());
            for id in &outputs {
                load_coin_slot(batches, &mut working, *id).await?;
            }
        }
    }
    Ok(working)
}

// `State::apply` uses the same MissingCoin/MissingEdge variants during its
// read-only validation and during its fold. The immutable parent working set
// distinguishes them: an absent preloaded value is user-controlled and
// transient, while a value that existed before apply but vanished during fold
// proves that the host violated the kernel Batch contract.
fn classify_kernel_error(working: &BlockWorkingSet, source: ApplyError) -> ExecutionError {
    match source {
        ApplyError::MissingCoin { id } if working.coin(id).is_none() => {
            ExecutionError::ObjectNotFound {
                id: coin_object_id(id),
            }
        }
        ApplyError::MissingEdge { id } if working.edge(id).is_none() => {
            ExecutionError::ObjectNotFound {
                id: edge_object_id(id),
            }
        }
        ApplyError::MissingRegistryChunk { id } if working.registry_chunk(id).is_none() => {
            ExecutionError::ObjectNotFound {
                id: registry_chunk_object_id(id),
            }
        }
        ApplyError::MissingCoin { .. }
        | ApplyError::CoinChanged { .. }
        | ApplyError::MissingEdge { .. }
        | ApplyError::EdgeChanged { .. }
        | ApplyError::MissingRegistryChunk { .. }
        | ApplyError::RegistryChunkChanged { .. }
        | ApplyError::CoinInsertRejected { .. }
        | ApplyError::EdgeInsertRejected { .. }
        | ApplyError::RegistryChunkInsertRejected { .. } => {
            ExecutionError::KernelHostContract { error: source }
        }
        ApplyError::OutputExists { .. }
        | ApplyError::EdgeExists { .. }
        | ApplyError::DuplicateInput { .. }
        | ApplyError::InvalidOpen { .. }
        | ApplyError::InvalidClose { .. }
        | ApplyError::InvalidProof { .. }
        | ApplyError::InvalidMove { .. }
        | ApplyError::InvalidReshape { .. } => ExecutionError::KernelApply { error: source },
    }
}

async fn replay_kernel_event<E>(
    mut batches: Batch<E>,
    working: &BlockWorkingSet,
    event: &Event,
) -> (Batch<E>, Option<ExecutionError>)
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    // Event order is the consensus-authoritative diff. Never enumerate the
    // HashMaps in BlockWorkingSet: their iteration order is process-local.
    match event.kind() {
        EventKind::EdgeOpened { inputs, output } => {
            for id in inputs {
                if working.coin(*id).is_some() {
                    return (
                        batches,
                        Some(ExecutionError::KernelHostContract {
                            error: ApplyError::CoinChanged { id: *id },
                        }),
                    );
                }
                batches = match super::owner_tree::write_owned(batches, coin_object_id(*id), None)
                    .await
                    .map_err(|failure| *failure)
                {
                    Ok(next) => next,
                    Err((next, error)) => return (next, Some(error)),
                };
            }
            let Some(edge) = working.edge(*output) else {
                return (
                    batches,
                    Some(ExecutionError::KernelHostContract {
                        error: ApplyError::MissingEdge { id: *output },
                    }),
                );
            };
            batches = match super::owner_tree::write_owned(
                batches,
                edge_object_id(*output),
                Some(Object::Edge(edge)),
            )
            .await
            .map_err(|failure| *failure)
            {
                Ok(next) => next,
                Err((next, error)) => return (next, Some(error)),
            };
        }
        EventKind::EdgeClosed { input, outputs } => {
            if working.edge(*input).is_some() {
                return (
                    batches,
                    Some(ExecutionError::KernelHostContract {
                        error: ApplyError::EdgeChanged { id: *input },
                    }),
                );
            }
            batches = match super::owner_tree::write_owned(batches, edge_object_id(*input), None)
                .await
                .map_err(|failure| *failure)
            {
                Ok(next) => next,
                Err((next, error)) => return (next, Some(error)),
            };
            for id in outputs {
                let Some(coin) = working.coin(*id) else {
                    return (
                        batches,
                        Some(ExecutionError::KernelHostContract {
                            error: ApplyError::MissingCoin { id: *id },
                        }),
                    );
                };
                batches = match super::owner_tree::write_owned(
                    batches,
                    coin_object_id(*id),
                    Some(Object::Coin(Coin::from(coin))),
                )
                .await
                .map_err(|failure| *failure)
                {
                    Ok(next) => next,
                    Err((next, error)) => return (next, Some(error)),
                };
            }
        }
        EventKind::CoinsReshaped { inputs, outputs } => {
            for id in inputs {
                if working.coin(*id).is_some() {
                    return (
                        batches,
                        Some(ExecutionError::KernelHostContract {
                            error: ApplyError::CoinChanged { id: *id },
                        }),
                    );
                }
                batches = match super::owner_tree::write_owned(batches, coin_object_id(*id), None)
                    .await
                    .map_err(|failure| *failure)
                {
                    Ok(next) => next,
                    Err((next, error)) => return (next, Some(error)),
                };
            }
            for id in outputs {
                let Some(coin) = working.coin(*id) else {
                    return (
                        batches,
                        Some(ExecutionError::KernelHostContract {
                            error: ApplyError::MissingCoin { id: *id },
                        }),
                    );
                };
                batches = match super::owner_tree::write_owned(
                    batches,
                    coin_object_id(*id),
                    Some(Object::Coin(Coin::from(coin))),
                )
                .await
                .map_err(|failure| *failure)
                {
                    Ok(next) => next,
                    Err((next, error)) => return (next, Some(error)),
                };
            }
        }
    }
    (batches, None)
}

/// Persists an operation's registry writes into the batch that already
/// carries its coin and edge effect.
///
/// The kernel's [`RegistryDiff`] is the authoritative slot list, in
/// replay order. Every mutation is first checked against the post-apply
/// working set: the kernel wrote these slots itself, so a working set
/// that reports anything else means the host's `Batch` is not the store
/// the kernel actually applied to — the same contract failure the event
/// replay below checks for coins and edges.
///
/// Nothing here is conditional on the operation having a public event.
/// A registry-only operation announces nothing, and replaying only
/// events would drop its state entirely.
fn replay_kernel_registry<E>(
    mut batches: Batch<E>,
    working: &BlockWorkingSet,
    registry: &RegistryDiff,
) -> (Batch<E>, Option<ExecutionError>)
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    for mutation in registry {
        let id = mutation.id();
        if working.registry_chunk(id) != mutation.chunk() {
            return (
                batches,
                Some(ExecutionError::KernelHostContract {
                    error: ApplyError::RegistryChunkChanged { id },
                }),
            );
        }
        batches = batches.write(
            registry_chunk_object_id(id),
            mutation.chunk().map(Object::RegistryChunk),
        );
    }
    (batches, None)
}

/// Basic edge lifetimes are bounded here. Channel opens enforce their rent horizon in the kernel.
fn check_open(context: KernelContext, tx: &KernelTx) -> Result<(), ExecutionError> {
    let KernelTx::Open { terms, .. } = tx else {
        return Ok(());
    };
    if !matches!(terms.profile(), TermsProfile::Basic) {
        return Ok(());
    }
    let blocks = terms
        .timeout()
        .get()
        .saturating_sub(context.block_height().get());
    if blocks > MAX_EDGE_LIFETIME_BLOCKS {
        return Err(ExecutionError::EdgeLifetimeExceeded {
            blocks,
            max: MAX_EDGE_LIFETIME_BLOCKS,
        });
    }
    Ok(())
}

async fn apply_kernel_transaction<E>(
    batches: Batch<E>,
    context: KernelContext,
    verifier: &ChainVerifier,
    tx: &KernelTx,
) -> Result<Batch<E>, Box<(Batch<E>, ExecutionError)>>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    apply_kernel_transaction_observed(batches, context, verifier, tx, None).await
}

async fn apply_kernel_transaction_observed<E>(
    batches: Batch<E>,
    context: KernelContext,
    verifier: &ChainVerifier,
    tx: &KernelTx,
    changes: Option<&mut Vec<(ObjectId, Option<Object>)>>,
) -> Result<Batch<E>, Box<(Batch<E>, ExecutionError)>>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    if let Err(err) = check_open(context, tx) {
        return Err((batches, err).into());
    }
    let working = match load_kernel_slots(&batches, context, tx).await {
        Ok(working) => working,
        Err(err) => return Err((batches, err).into()),
    };
    let mut state = State::new(working);
    let outcome = match state.apply(context, verifier, tx) {
        Ok(outcome) => outcome,
        Err(source) => {
            let err = classify_kernel_error(state.store(), source);
            return Err((batches, err).into());
        }
    };
    let working = state.into_store();
    // Both halves land in one batch, which the block commits or drops
    // as a unit: an event persisted without its registry writes would
    // be a partially applied operation.
    let (batches, replay_error) = match outcome.public_event() {
        Some(event) => replay_kernel_event(batches, &working, event).await,
        None => (batches, None),
    };
    if let Some(error) = replay_error {
        return Err((batches, error).into());
    }
    let (batches, replay_error) = replay_kernel_registry(batches, &working, outcome.registry());
    match replay_error {
        Some(error) => Err((batches, error).into()),
        None => {
            if let Some(changes) = changes {
                if let Some(event) = outcome.public_event() {
                    match event.kind() {
                        EventKind::EdgeOpened { inputs, output } => {
                            changes.extend(inputs.iter().map(|id| (coin_object_id(*id), None)));
                            changes.push((
                                edge_object_id(*output),
                                working.edge(*output).map(Object::Edge),
                            ));
                        }
                        EventKind::EdgeClosed { input, outputs } => {
                            changes.push((edge_object_id(*input), None));
                            changes.extend(outputs.iter().map(|id| {
                                (
                                    coin_object_id(*id),
                                    working.coin(*id).map(|coin| Object::Coin(Coin::from(coin))),
                                )
                            }));
                        }
                        EventKind::CoinsReshaped { inputs, outputs } => {
                            changes.extend(inputs.iter().map(|id| (coin_object_id(*id), None)));
                            changes.extend(outputs.iter().map(|id| {
                                (
                                    coin_object_id(*id),
                                    working.coin(*id).map(|coin| Object::Coin(Coin::from(coin))),
                                )
                            }));
                        }
                    }
                }
                changes.extend(outcome.registry().into_iter().map(|mutation| {
                    (
                        registry_chunk_object_id(mutation.id()),
                        mutation.chunk().map(Object::RegistryChunk),
                    )
                }));
            }
            Ok(batches)
        }
    }
}

/// Finalized replay with the authoritative kernel object and registry diffs.
/// Owner metadata remains in the QMDB batch and therefore participates in its root;
/// the public object projection stores only spendable/edge/registry objects.
#[cfg(feature = "indexer-api")]
pub(crate) async fn execute_all_observed<E>(
    context: KernelContext,
    verifier: &ChainVerifier,
    txs: &[Transaction],
    genesis_allocations: &[(SettlementKey, u64)],
    batches: Batch<E>,
) -> Result<(Batch<E>, Vec<(ObjectId, Option<Object>)>), ExecutionError>
where
    E: StorageContext + Spawner + Send + Sync + 'static,
{
    let mut changes = Vec::new();
    let mut batches =
        maybe_seed_genesis(context, genesis_allocations, batches, Some(&mut changes)).await?;
    for tx in txs {
        let Transaction::Kernel(kernel) = tx;
        batches = apply_kernel_transaction_observed(
            batches,
            context,
            verifier,
            kernel,
            Some(&mut changes),
        )
        .await
        .map_err(|failure| failure.1)?;
    }
    Ok((batches, changes))
}

#[cfg(test)]
mod tests;
