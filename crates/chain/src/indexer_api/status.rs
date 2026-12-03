//! `GET /api/v1/status` and its gauges. Every value is read from state its
//! component already holds, so a status read never waits on the archive,
//! execution or the index it reports on.
use super::*;
use crate::edge_index::{Checkpoint, ExecutionState, IndexerStatus, SCHEMA_VERSION};
use crate::node::NodeState;
use std::sync::atomic::Ordering;

/// How many blocks execution and the EdgeIndex may trail the newest finalized
/// height this process knows and still be `ready`: about two seconds of chain
/// time, room for the blocks in flight between archive and publication.
const READY_LAG: u64 = 8;

fn snapshot(node: &crate::node::FullNode) -> IndexerStatus {
    let publication = node
        .publication()
        .expect("index API opened an indexed node");
    // Read downstream first, so a block published meanwhile cannot make the
    // index look ahead of the execution that produced it.
    let edge_index = Some(publication.published.load(Ordering::Acquire)).filter(|&h| h > 0);
    let readiness = node.status();
    let executed = node.executed_cursor();
    let (archive, archive_block_time_ms) = publication.archive_head.snapshot();
    let observed = node.source_status();
    let seen = match readiness {
        NodeState::CatchingUp { observed, .. } => observed,
        NodeState::Ready { height } => Some(height),
        NodeState::Halted { .. } => None,
    };
    let newest = seen
        .max(archive.map(|(height, _)| height))
        .max(observed.highest_finalized);
    let behind = newest
        .unwrap_or(0)
        .saturating_sub(executed.height.min(edge_index.unwrap_or(0)));
    let state = match readiness {
        NodeState::Halted { .. } => ExecutionState::Halted,
        _ if seen.is_some() && behind <= READY_LAG => ExecutionState::Ready,
        _ => ExecutionState::CatchingUp,
    };
    IndexerStatus {
        schema_version: SCHEMA_VERSION,
        network_id: node.config().genesis().network_id.clone(),
        trust_sha256: publication.verifier.trust_sha256().into(),
        state: state as i32,
        archive: archive.map(|(height, payload)| Checkpoint {
            height,
            payload: hex::encode(payload),
        }),
        archive_block_time_ms,
        executed: Some(Checkpoint {
            height: executed.height,
            payload: hex::encode(executed.payload),
        }),
        edge_index_height: edge_index,
        observed_height: observed.highest_finalized,
        recent_sources: observed.recent_sources,
    }
}

pub(super) async fn get(State(state): State<OriginState>, headers: HeaderMap) -> Response {
    let Some(protobuf) = representation(&headers) else {
        return failure(
            &headers,
            StatusCode::NOT_ACCEPTABLE,
            "supported representations are JSON and protobuf",
        );
    };
    let (content_type, body) = crate::http_api::encode(&snapshot(&state.node), protobuf, 4096)
        .expect("indexer status fits in 4 KiB");
    respond(StatusCode::OK, content_type, body)
}

/// `hellas.indexer.height{component}`, `hellas.indexer.gap{upstream,downstream}`,
/// `hellas.indexer.archive.block_time` and `hellas.indexer.sources.recent`.
/// Values that are not yet known are omitted.
#[cfg(feature = "otel")]
pub(super) fn register_metrics(meter: opentelemetry::metrics::Meter, node: crate::node::FullNode) {
    use opentelemetry::{KeyValue, metrics::AsyncInstrument};
    let gauge = |name, help, unit, record: fn(&dyn AsyncInstrument<u64>, IndexerStatus)| {
        let node = node.clone();
        meter
            .u64_observable_gauge(name)
            .with_description(help)
            .with_unit(unit)
            .with_callback(move |observer| record(observer, snapshot(&node)))
            .build();
    };
    gauge(
        "hellas.indexer.height",
        "Finalized height each indexer component has reached",
        "{block}",
        |g, s| {
            for (component, height) in [
                ("source", s.observed_height),
                ("archive", s.archive.map(|c| c.height)),
                ("execution", s.executed.map(|c| c.height)),
                ("edge_index", s.edge_index_height),
            ] {
                if let Some(height) = height {
                    g.observe(height, &[KeyValue::new("component", component)]);
                }
            }
        },
    );
    gauge(
        "hellas.indexer.gap",
        "Blocks a downstream indexer component trails its upstream",
        "{block}",
        |g, s| {
            let archive = s.archive.map(|c| c.height);
            let executed = s.executed.map(|c| c.height);
            for (upstream, downstream, up, down) in [
                ("source", "archive", s.observed_height, archive),
                ("archive", "execution", archive, executed),
                ("source", "execution", s.observed_height, executed),
            ] {
                if let (Some(up), Some(down)) = (up, down) {
                    g.observe(
                        up.saturating_sub(down),
                        &[
                            KeyValue::new("upstream", upstream),
                            KeyValue::new("downstream", downstream),
                        ],
                    );
                }
            }
        },
    );
    gauge(
        "hellas.indexer.archive.block_time",
        "Block time of the archive's newest block, Unix milliseconds",
        "ms",
        |g, s| {
            if let Some(time) = s.archive_block_time_ms {
                g.observe(time, &[]);
            }
        },
    );
    gauge(
        "hellas.indexer.sources.recent",
        "Sources that delivered a verified block within the feed idle timeout",
        "{source}",
        |g, s| g.observe(u64::from(s.recent_sources), &[]),
    );
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests {
    use super::*;
    use commonware_runtime::Supervisor as _;
    use prost::Message as _;
    use tower::ServiceExt as _;

    async fn read(
        context: &commonware_runtime::tokio::Context,
        node: &crate::node::FullNode,
        protobuf: bool,
    ) -> IndexerStatus {
        let accept = if protobuf {
            "application/x-protobuf"
        } else {
            "application/json"
        };
        let response = router(OriginState::new(node.clone(), context.child("api")).unwrap())
            .oneshot(
                axum::http::Request::get("/api/v1/status")
                    .header(header::ACCEPT, accept)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        if protobuf {
            IndexerStatus::decode(body).unwrap()
        } else {
            serde_json::from_slice(&body).unwrap()
        }
    }

    /// The 2 December shape: the archive holds the tip while execution is
    /// behind. Status must say so, then report ready once execution catches up,
    /// and recover the archive tip after a restart.
    #[test]
    fn status_reports_execution_behind_the_archive() {
        crate::execution::test_support::run_qmdb(|context| async move {
            use crate::edge_index::IndexedNodeHarness as Harness;
            let mut source = Harness::new(context.child("source"), vec![], "status-source").await;
            let local = Harness::new(context.child("local"), vec![], "status-local").await;
            let tip = READY_LAG + 2;
            for _ in 0..tip {
                source.append(vec![]).await;
            }
            let history = source.node.publication().unwrap().archive;
            let block = |height| history.get_finalized_block(FinalizedBlockQuery::Height(height));

            // The tip is archived; execution cannot apply it without its ancestors.
            let newest = block(tip).await.unwrap().unwrap();
            local.node.accept_finalized(&newest).await.unwrap();
            // Wait for the archive, not for execution.
            let archive = local.node.publication().unwrap().archive;
            assert_eq!(
                archive.get_latest_block().await.unwrap().unwrap().height,
                tip
            );
            let behind = read(&context, &local.node, true).await;
            assert_eq!(behind.state(), ExecutionState::CatchingUp);
            assert_eq!(
                behind.archive,
                Some(Checkpoint {
                    height: tip,
                    payload: hex::encode(newest.snapshot.payload)
                })
            );
            assert_eq!(
                behind.archive_block_time_ms,
                Some(
                    crate::FinalizedBlockView::decode(&newest)
                        .unwrap()
                        .timestamp()
                )
            );
            assert_eq!(behind.executed.as_ref().unwrap().height, 0);
            assert_eq!(behind.edge_index_height, None);
            assert_eq!(behind.trust_sha256, local.verifier.trust_sha256());
            assert_eq!(read(&context, &local.node, false).await, behind);

            for height in 1..tip {
                local
                    .node
                    .accept_finalized(&block(height).await.unwrap().unwrap())
                    .await
                    .unwrap();
            }
            local.node.wait_ready().await.unwrap();
            let mut caught_up = read(&context, &local.node, false).await;
            assert_eq!(caught_up.state(), ExecutionState::Ready);
            assert_eq!(caught_up.executed, caught_up.archive);
            assert_eq!(caught_up.edge_index_height, Some(tip));

            let config = local.node.config().clone();
            local.node.clone().shutdown().await.unwrap();
            assert_eq!(
                read(&context, &local.node, true).await.state(),
                ExecutionState::Halted
            );
            drop(local.node);
            drop(local.index);
            let reopened = crate::node::FullNode::start_indexed(config, "edge-test".into())
                .await
                .unwrap();
            // Nothing has been seen since the restart, so it is not ready yet.
            caught_up.state = ExecutionState::CatchingUp as i32;
            assert_eq!(read(&context, &reopened, true).await, caught_up);
            reopened.shutdown().await.unwrap();
        });
    }
}
