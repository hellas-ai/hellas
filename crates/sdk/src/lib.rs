//! Application-facing composition facade for Hellas.
//!
//! This crate owns no protocol definitions. It gives hosts one narrow place
//! to consume the canonical RPC, transport, client, gateway, and attestation
//! crates without making a CLI binary their library boundary.
//!
//! The host parts are default features: `gateway` (the HTTP gateway, daemon,
//! paid and granted execution, and the provider host), which needs `chain`,
//! `executor` and `providers`. Without them this crate is `hellas-client`'s
//! grant and Fetch client plus local identities; a device that wants only
//! those should depend on `hellas-client` with `grant` directly.

pub use hellas_attestation::{AttestationError, RootProver};
pub use hellas_rpc as rpc;
pub use hellas_wire as wire;

// The paid client and provider dial the chain natively. Test builds enable
// hellas-chain's `client` through its test support, so only this check
// stops a release build from shipping the connection stub.
#[cfg(feature = "chain")]
const _: () = assert!(
    hellas_chain::client::CAN_CONNECT,
    "hellas-sdk dials the chain natively: enable hellas-chain's `client` feature"
);

#[cfg(all(test, feature = "gateway"))]
use hellas_authority::test_support::common_node as test_node;

pub use hellas_client::FilesystemAssertionCounterStore;
#[cfg(feature = "gateway")]
pub mod client_chain;
#[cfg(feature = "gateway")]
pub mod client_owner;
#[cfg(feature = "gateway")]
pub mod coin_owner;

pub use hellas_client as client;
pub use iroh;
mod remote;
#[cfg(feature = "gateway")]
pub use hellas_gateway as gateway;
#[cfg(feature = "gateway")]
mod provider;
#[cfg(feature = "executor")]
pub use hellas_executor::{FetchRoute, FetchRouteEntry, FetchRouteRegistry};
pub use hellas_kernel as kernel;
#[cfg(feature = "providers")]
pub use hellas_providers::HttpProviderConfig;
#[cfg(feature = "gateway")]
pub use provider::{ProviderError, ProviderOpen};
pub use remote::NodeIdentity;

pub mod local {
    pub use hellas_wire::local::{LOCAL_MUX_SLOTS, LocalControlServer, connect, transport};
}

#[cfg(feature = "gateway")]
pub mod chain_home;
#[cfg(feature = "gateway")]
pub mod home;
pub use hellas_client::identity;
#[cfg(feature = "gateway")]
pub mod paid_provider;
#[cfg(feature = "chain")]
pub mod work_config;
#[cfg(feature = "gateway")]
pub mod work_router;

#[cfg(feature = "gateway")]
pub mod execution;
pub use hellas_client::job;
#[cfg(feature = "gateway")]
pub mod paid_client;
#[cfg(feature = "gateway")]
pub mod transact;

#[cfg(all(test, feature = "gateway"))]
mod job_policy_tests;
#[cfg(all(test, feature = "gateway"))]
mod test_support;

pub mod grant_client;

pub use hellas_client::grant::access_bundle;
pub mod contact;
#[cfg(feature = "gateway")]
pub mod node_control;

#[cfg(feature = "gateway")]
pub mod daemon;
#[cfg(feature = "gateway")]
pub mod daemon_config;
#[cfg(feature = "gateway")]
mod gateway_work;
#[cfg(feature = "gateway")]
pub use gateway_work::{
    Backend, BackendEntry, BackendState, ExecutorGateway, GrantBackend, PaidBackend, WorkRequest,
    grant_routes, offered_routes,
};

#[cfg(all(test, feature = "gateway"))]
mod test_identity;

#[cfg(feature = "gateway")]
mod transport_admission;
