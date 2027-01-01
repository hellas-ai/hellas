//! Reusable Hellas client orchestration.

mod error;
#[cfg(feature = "fetch")]
pub mod fetch;
#[cfg(feature = "grant")]
pub mod grant;
#[cfg(feature = "grant")]
pub mod identity;
#[cfg(feature = "iroh")]
pub mod iroh;
#[cfg(feature = "fetch")]
pub mod job;
pub mod model;
#[cfg(feature = "grant")]
mod offer;
#[cfg(feature = "work")]
pub mod work;
#[cfg(feature = "grant")]
pub use offer::{PinnedOffer, UnpinnedOffer};

pub use error::{ClientError, ClientResult};
// A device that depends on this crate alone names these types in its calls.
#[cfg(feature = "grant")]
pub use commonware_runtime;
#[cfg(feature = "iroh")]
pub use hellas_attestation::ApplePolicy;
#[cfg(feature = "fetch")]
pub use hellas_fetch;
#[cfg(feature = "fetch")]
pub use hellas_private::{Durability, StoreLocation};
pub use hellas_rpc as rpc;
#[cfg(feature = "iroh")]
pub use iroh::{
    ProviderAddress, ProviderAddressError, ProviderTrustAnchor, RemoteNodeTarget, confidential_open,
};
