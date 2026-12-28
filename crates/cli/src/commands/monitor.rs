//! Discovery / peer-interrogation monitor.
//!
//! Races peer-discovery feeds (DHT + mDNS + peer-exchange) for the Node
//! service, optionally interrogates each peer with `get_node_info` +
//! `get_known_peers`, and prints the events as whitespace-separated
//! `key=value` records that downstream pipelines can grep.
//! Peer text uses quoted Rust string escapes to keep each event on one line.
//!
//! Uses `hellas_wire::iroh::swarm::ServiceRegistry` plus per-service
//! pools for peer discovery and interrogation.

use std::collections::HashSet;
use std::future;
use std::time::Duration;

use anyhow::Context;
use commonware_runtime::Clock as _;
use futures::StreamExt;
use hellas_client::iroh::build_client_registry;
use hellas_rpc::pb::swarm::{GetKnownPeersRequest, GetNodeInfoRequest, GetNodeInfoResponse};
use hellas_rpc::services::node::{Node, NodeClientImpl};
use hellas_wire::admission::{ConnectionPermit, ConnectionSlots};
use hellas_wire::iroh::pool::PoolOptions;
use hellas_wire::iroh::swarm::{Peer, ServiceRegistry};
use hellas_wire::peers::{DiscoverySource, PeerId, PeerManager, RpcService, TransportSecurity};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointId, SecretKey};
use tokio::task::JoinSet;

use crate::commands::CliResult;
use crate::stdio::{line, show};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// One peer's interrogation: a dial and two RPCs.
const INTERROGATION_TIMEOUT: Duration = Duration::from_secs(9);
const MAX_INTERROGATIONS: usize = 32;
const MAX_KNOWN_PEERS: usize = 128;

type Interrogations = JoinSet<(
    EndpointId,
    anyhow::Result<PeerInterrogationOutcome>,
    ConnectionPermit,
)>;

struct PeerInterrogationOutcome {
    node_info: GetNodeInfoResponse,
    known_peers: Vec<EndpointId>,
    invalid_known_peers: usize,
    known_peers_error: Option<String>,
}

struct DiscoveryEventContext<'a> {
    runtime: &'a commonware_runtime::tokio::Context,
    registry: &'a ServiceRegistry,
    peer_manager: &'a PeerManager,
    interrogate: bool,
    interrogated: &'a mut usize,
    interrogations: &'a mut Interrogations,
    admission: &'a ConnectionSlots,
}

pub async fn run(
    timeout_secs: Option<u64>,
    interrogate: bool,
    secret_key: SecretKey,
    context: &commonware_runtime::tokio::Context,
) -> CliResult<()> {
    // Bind an iroh endpoint with the Node ALPN advertised (so peers can
    // route to us), then start an mDNS address-lookup keyed by the
    // endpoint id. The endpoint's address_lookup service isn't wired to
    // mDNS here because the discovery feed only needs subscribe()
    // semantics — peers in turn discover us via the endpoint's
    // default-preset N0 discovery path.
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .alpns(vec![Node::ALPN.as_bytes().to_vec()])
        .bind()
        .await
        .context("failed to bind iroh endpoint")?;

    let discovery =
        hellas_wire::iroh::close_on_error(&endpoint, async { build_client_registry(&endpoint) })
            .await?;
    let mdns_ready = discovery_readiness(discovery.mdns_subscribed);
    tokio::pin!(mdns_ready);
    let mut registry = discovery.registry;
    registry.with_pool_options(PoolOptions {
        connect_timeout: CONNECT_TIMEOUT,
        ..PoolOptions::default()
    });
    let peer_exchange = discovery.peer_exchange;

    let peer_manager = PeerManager::default();
    let mut node_discovery = Box::pin(registry.discover::<Node>());

    let mut interrogations = JoinSet::new();
    let mut interrogated = 0usize;
    let admission =
        ConnectionSlots::new(MAX_INTERROGATIONS, MAX_INTERROGATIONS, MAX_INTERROGATIONS);

    let mut interrogation_ok = 0usize;
    let mut interrogation_failed = 0usize;
    let mut hinted_peers = 0usize;
    let mut node_done = false;

    let mut records = vec![format!(
        "event=monitor-start local_peer={} interrogate={} timeout_secs={}",
        endpoint.id(),
        interrogate,
        timeout_secs
            .map(|secs| secs.to_string())
            .unwrap_or_else(|| "none".to_string())
    )];
    let mut ready = false;

    let deadline = timeout_secs.map(|secs| context.current() + Duration::from_secs(secs));
    let monitor_timeout = async {
        match deadline {
            Some(deadline) => context.sleep_until(deadline).await,
            None => future::pending::<()>().await,
        }
    };
    let stop = async {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "signal",
            () = monitor_timeout => "timeout",
        }
    };
    tokio::pin!(stop);

    // At most one event (including its bounded peer hints) awaits output.
    let reason = loop {
        if !records.is_empty() {
            tokio::select! {
                reason = &mut stop => break reason,
                result = show(line(records.join("\n"))) => if let Err(error) = result {
                    endpoint.close().await;
                    return Err(error);
                },
            }
            records.clear();
        }
        if node_done && interrogations.is_empty() {
            break "discovery-exhausted";
        }
        tokio::select! {
            reason = &mut stop => break reason,
            unavailable = &mut mdns_ready, if !ready => {
                if let Some(reason) = unavailable {
                    records.push(error_record("discovery-unavailable source=mdns", None, &reason));
                }
                ready = true;
                records.push("event=monitor-ready message=\"press Ctrl+C to stop\"".into());
            }
            peer = node_discovery.next(), if !node_done => {
                match peer {
                    Some(Ok(peer)) => {
                        records.extend(handle_discovery_event::<Node>(
                            "node",
                            &peer,
                            DiscoveryEventContext {
                                runtime: context,
                                registry: &registry,
                                peer_manager: &peer_manager,
                                interrogate,
                                interrogated: &mut interrogated,
                                interrogations: &mut interrogations,
                                admission: &admission,
                            },
                        ));
                    }
                    Some(Err(err)) => {
                        records.push(error_record("discovery-error service=node", None, &err.to_string()));
                    }
                    None => {
                        node_done = true;
                        records.push("event=discovery-complete service=node".into());
                    }
                }
            }
            joined = interrogations.join_next(), if !interrogations.is_empty() => {
                match joined {
                    Some(Ok((peer_id, Ok(outcome), _permit))) => {
                        interrogation_ok += 1;
                        records.push(node_info_record(peer_id, &outcome.node_info));

                        if let Some(err) = outcome.known_peers_error.as_deref() {
                            records.push(error_record("known-peers-error", Some(peer_id), err));
                        }

                        if outcome.invalid_known_peers > 0 {
                            records.push(format!(
                                "event=known-peers-invalid peer={} invalid_count={}",
                                peer_id,
                                outcome.invalid_known_peers
                            ));
                        }

                        records.push(format!(
                            "event=known-peers peer={} count={}",
                            peer_id,
                            outcome.known_peers.len()
                        ));

                        if !outcome.known_peers.is_empty() {
                            hinted_peers += outcome.known_peers.len();
                            for hinted in &outcome.known_peers {
                                records.push(format!("event=peer-hint from={peer_id} peer={hinted}"));
                            }
                            peer_exchange.ingest_peers(outcome.known_peers.iter().copied());
                        }
                    }
                    Some(Ok((peer_id, Err(err), _permit))) => {
                        interrogation_failed += 1;
                        records.push(error_record("interrogate-error", Some(peer_id), &format!("{err:#}")));
                    }
                    Some(Err(err)) => {
                        interrogation_failed += 1;
                        records.push(error_record("interrogate-error", None, &format!("task join failed: {err}")));
                    }
                    None => {}
                }
            }
        }
    };
    drop(interrogations);

    let unique_peers = peer_manager
        .with_registry(|registry| registry.len())
        .unwrap_or(0);

    let summary = line(format!(
        "event=monitor-stop reason={reason}\nevent=monitor-summary unique_peers={} interrogated={} interrogation_ok={} interrogation_failed={} hinted_peers={}",
        unique_peers, interrogated, interrogation_ok, interrogation_failed, hinted_peers
    ));

    endpoint.close().await;
    tokio::select! {
        result = show(summary) => result,
        () = context.sleep(Duration::from_millis(100)) => Ok(()),
    }
}

fn node_info_record(peer_id: EndpointId, info: &GetNodeInfoResponse) -> String {
    format!(
        "event=node-info peer={} reported_node_id={:?} version={:?} build={:?} os={:?} uptime_seconds={} graffiti={:?}",
        peer_id,
        info.node_id,
        info.version,
        info.build,
        info.os,
        info.uptime_seconds,
        String::from_utf8_lossy(&info.graffiti),
    )
}

fn error_record(event: &str, peer_id: Option<EndpointId>, error: &str) -> String {
    match peer_id {
        Some(peer_id) => format!("event={event} peer={peer_id} error={error:?}"),
        None => format!("event={event} error={error:?}"),
    }
}

async fn discovery_readiness(
    subscription: Result<tokio::sync::watch::Receiver<bool>, String>,
) -> Option<String> {
    match subscription {
        Ok(mut subscribed) => subscribed
            .wait_for(|ready| *ready)
            .await
            .err()
            .map(|_| "mDNS discovery stopped before subscribing".to_owned()),
        Err(reason) => Some(reason),
    }
}

fn handle_discovery_event<S: RpcService>(
    service: &str,
    peer: &Peer,
    context: DiscoveryEventContext<'_>,
) -> Option<String> {
    let peer_id = peer.id();
    let service_inserted = context
        .peer_manager
        .peer(PeerId::from(*peer_id.as_bytes()))
        .service::<S>()
        .observe_discovered(
            discovery_source(peer.source()),
            TransportSecurity::Untrusted,
        )
        .is_ok_and(|observation| observation.service_inserted && !observation.dropped);
    if !service_inserted {
        return None;
    }

    let mut record = format!(
        "event=discovered service={} peer={} source={} trust={} remote_trust={} source_trust={}",
        service,
        peer_id,
        peer.source(),
        peer.trust(),
        peer.remote_trust(),
        peer.source_trust()
    );

    if context.interrogate
        && let Some(permit) = context.admission.try_acquire(None)
    {
        *context.interrogated += 1;
        let registry = context.registry.clone();
        let expiry = context.runtime.sleep(INTERROGATION_TIMEOUT);
        context.interrogations.spawn(async move {
            let result = interrogate_peer(registry, peer_id, expiry).await;
            // Keep occupancy until the result is drained, bounding completed
            // tasks and their responses as well as active dials and RPCs.
            (peer_id, result, permit)
        });
        record.push_str(&format!("\nevent=interrogate-start peer={peer_id}"));
    }
    Some(record)
}

fn discovery_source(source: &str) -> DiscoverySource {
    match source {
        "dht" => DiscoverySource::Dht,
        "peer-exchange" => DiscoverySource::PeerExchange,
        "mdns" => DiscoverySource::Mdns,
        _ => DiscoverySource::Transport("discovery"),
    }
}

/// Interrogates `peer_id` until `expiry`, the interrogation's one deadline.
async fn interrogate_peer(
    registry: ServiceRegistry,
    peer_id: EndpointId,
    expiry: impl Future<Output = ()>,
) -> anyhow::Result<PeerInterrogationOutcome> {
    tokio::pin!(expiry);
    let pool = registry.pool::<Node>();
    let transport = tokio::select! {
        transport = pool.transport(peer_id) => transport
            .map_err(|err| anyhow::anyhow!("failed to dial Node service: {err}"))?,
        () = &mut expiry => {
            return Err(anyhow::anyhow!(
                "Node dial outlasted the {INTERROGATION_TIMEOUT:?} interrogation"
            ));
        }
    };

    let client = NodeClientImpl::new(transport);

    let node_info = tokio::select! {
        info = client.get_node_info(GetNodeInfoRequest {}) => info
            .map_err(|err| anyhow::anyhow!("get_node_info RPC failed: {err}"))?,
        () = &mut expiry => {
            return Err(anyhow::anyhow!(
                "get_node_info outlasted the {INTERROGATION_TIMEOUT:?} interrogation"
            ));
        }
    };

    let mut known_peers = Vec::new();
    let mut invalid_known_peers = 0usize;
    let mut known_peers_error = None;

    tokio::select! {
        peers = client.get_known_peers(GetKnownPeersRequest {
            service_alpn: String::new(),
        }) => match peers {
            Ok(resp) => {
                (known_peers, invalid_known_peers) = decode_known_peers(peer_id, resp.peer_ids);
            }
            Err(err) => {
                known_peers_error = Some(format!("get_known_peers RPC failed: {err}"));
            }
        },
        () = &mut expiry => {
            known_peers_error = Some(format!(
                "get_known_peers outlasted the {INTERROGATION_TIMEOUT:?} interrogation"
            ));
        }
    }

    drop(client);
    Ok(PeerInterrogationOutcome {
        node_info,
        known_peers,
        invalid_known_peers,
        known_peers_error,
    })
}

fn decode_known_peers(peer_id: EndpointId, peer_ids: Vec<Vec<u8>>) -> (Vec<EndpointId>, usize) {
    let mut known_peers = Vec::new();
    let mut invalid = 0;
    let mut dedupe = HashSet::new();
    for raw_id in peer_ids.into_iter().take(MAX_KNOWN_PEERS) {
        match decode_endpoint_id(&raw_id) {
            Ok(id) if id != peer_id => {
                if dedupe.insert(id) {
                    known_peers.push(id);
                }
            }
            Ok(_) => {}
            Err(_) => invalid += 1,
        }
    }
    (known_peers, invalid)
}

fn decode_endpoint_id(raw_id: &[u8]) -> anyhow::Result<EndpointId> {
    let bytes: [u8; 32] = raw_id
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid endpoint id length: {}", raw_id.len()))?;
    EndpointId::from_bytes(&bytes).context("invalid endpoint id bytes")
}

#[cfg(test)]
mod tests;
