//! Future consumer contract for PR 10. Install as crates/sdk/tests/node_api.rs.
//! These function bodies type-check the public API. Real jobs live in node_parity.
//! Use a Cargo test target with required-features = ["integration-tests"].
use hellas_sdk::{
    job::Job,
    node::{
        CancelOutcome, ChannelRef, Completed, Error, Event, ExecutionFacts,
        FinalizedChannelSettlement, Node, NodeConfig, Operation, OperationId, PaidTarget,
        ProviderAddress, PurchaseIntent, RunOptions, Target, TargetSpec,
    },
};

async fn submit(
    node: &Node,
    spec: TargetSpec,
    id: OperationId,
    job: Job,
    write_result: fn(&Completed) -> Result<(), Error>,
) -> Result<Completed, Error> {
    let target: Target = node.resolve(spec).await?;
    let mut op: Operation = node.submit(id, target, job).await?;
    assert_eq!(op.id(), id);
    let done: Completed = op.result().await?;
    write_result(&done)?;
    op.report_delivered().await?;
    Ok(done)
}

async fn select(
    node: &Node,
    target: &PaidTarget,
    job: &Job,
    again: bool,
) -> Result<OperationId, Error> {
    let intent = if again {
        PurchaseIntent::BuyAgain
    } else {
        PurchaseIntent::ContinueOrStart
    };
    node.select_paid(target, job, intent).await
}

async fn find(node: &Node, job: &Job) -> Result<Option<(OperationId, ProviderAddress)>, Error> {
    node.find_paid(job).await
}

async fn retained(
    node: &Node,
    provider: Option<ProviderAddress>,
) -> Result<Vec<ChannelRef>, Error> {
    let channels = node.retained_channels(provider).await?;
    for channel in &channels {
        let _: ProviderAddress = channel.provider();
        let _: Option<FinalizedChannelSettlement> = node.settlement(channel).await?;
    }
    Ok(channels)
}

async fn submit_with_deadline(
    node: &Node,
    id: OperationId,
    target: Target,
    job: Job,
    deadline: std::time::SystemTime,
) -> Result<Operation, Error> {
    let opts = RunOptions {
        deadline: Some(deadline),
        ..RunOptions::default()
    };
    node.submit_with(id, target, job, opts).await
}

async fn reconcile(node: &Node, id: OperationId) -> Result<ExecutionFacts, Error> {
    node.recover(id).await
}

async fn purge(node: &Node, id: OperationId) -> Result<(), Error> {
    node.purge_result(id).await
}

async fn stream(op: &mut Operation, publish: fn(&Event) -> Result<(), Error>) -> Result<(), Error> {
    while let Some(event) = op.next().await? {
        publish(&event)?;
        if matches!(event, Event::Completed(_)) {
            return op.report_delivered().await;
        }
    }
    panic!("a fresh successful stream must have exactly one terminal");
}

async fn reopen(node: &Node, id: OperationId, input: Option<Job>) -> Result<Operation, Error> {
    let _: Option<ExecutionFacts> = node.operation(id).await?;
    match input {
        Some(job) => node.resume_with(id, job).await,
        None => node.resume(id).await,
    }
}

async fn open_close(config: NodeConfig) -> Result<(), Error> {
    let node = Node::open(config).await?;
    node.shutdown().await
}

async fn close_account(node: &Node, id: OperationId) -> Result<FinalizedChannelSettlement, Error> {
    let channel: ChannelRef = node.channel(id).await?;
    node.settle(channel).await
}

async fn cancel(op: &mut Operation) -> Result<CancelOutcome, Error> {
    op.cancel().await
}

#[test]
fn native_contract_is_sendable() {
    fn shared<T: Send + Sync>() {}
    fn owned<T: Send>() {}
    fn key<T: Copy + Eq + std::hash::Hash + std::fmt::Debug>() {}
    shared::<Node>();
    owned::<Target>();
    owned::<Operation>();
    key::<OperationId>();
    let _: fn() -> Result<OperationId, Error> = OperationId::generate;
    let _ = (
        submit,
        submit_with_deadline,
        select,
        find,
        retained,
        stream,
        reopen,
        open_close,
        close_account,
        cancel,
        reconcile,
        purge,
    );
}
