//! Application-facing composition facade for Hellas.
//!
//! This crate owns no protocol definitions. It gives hosts one narrow place
//! to consume the canonical RPC, transport, client, gateway, and attestation
//! crates without making a CLI binary their library boundary.

pub use hellas_attestation::{AttestationError, RootProver};
pub use hellas_rpc as rpc;
pub use hellas_wire as wire;

// The paid client and provider dial the chain natively. Test builds enable
// hellas-chain's `client` through its test support, so only this check
// stops a release build from shipping the connection stub.
const _: () = assert!(
    hellas_chain::client::CAN_CONNECT,
    "hellas-sdk dials the chain natively: enable hellas-chain's `client` feature"
);

#[cfg(test)]
use hellas_authority::test_support::common_node as test_node;

mod counter_store;
pub use counter_store::FilesystemAssertionCounterStore;
mod assurance_name;
pub mod client_chain;
pub mod client_owner;
pub mod coin_owner;

pub use hellas_client as client;
pub use iroh;
mod remote;
pub use hellas_gateway as gateway;
mod provider;
pub use hellas_executor::{FetchRoute, FetchRouteEntry, FetchRouteRegistry};
pub use hellas_kernel as kernel;
pub use hellas_providers::HttpProviderConfig;
pub use provider::{ProviderError, ProviderOpen};
pub use remote::NodeIdentity;

pub mod local {
    pub use hellas_wire::local::{LOCAL_MUX_SLOTS, LocalControlServer, connect, transport};
}

pub mod chain_home;
pub mod home;
pub mod identity;
pub mod paid_provider;
pub mod work_config;
pub mod work_router;

pub mod execution;
pub mod job;
pub mod paid_client;
pub mod transact;
mod work_link;

#[cfg(test)]
mod test_support;

pub mod grant_client;

pub mod access_bundle;
mod application_handshake;
pub mod contact;
pub mod node_control;

pub mod daemon;
pub mod daemon_config;
mod gateway_work;
pub use gateway_work::{
    Backend, BackendEntry, BackendState, ExecutorGateway, GrantBackend, PaidBackend, WorkRequest,
    grant_routes, offered_routes,
};

#[cfg(test)]
mod test_identity;

mod transport_admission;
