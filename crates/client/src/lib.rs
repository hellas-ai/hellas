//! Reusable Hellas client orchestration.

#[cfg(feature = "grant")]
mod counter_store;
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
#[cfg(all(feature = "iroh", feature = "work"))]
mod offer;
#[cfg(feature = "work")]
pub mod work;
#[cfg(all(feature = "iroh", feature = "work"))]
pub use offer::{PinnedOffer, UnpinnedOffer};

#[cfg(feature = "grant")]
pub use counter_store::FilesystemAssertionCounterStore;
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
