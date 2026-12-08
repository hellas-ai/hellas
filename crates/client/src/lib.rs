//! Reusable Hellas client orchestration.

mod error;
#[cfg(feature = "iroh")]
pub mod iroh;
pub mod model;
#[cfg(all(feature = "iroh", feature = "work"))]
mod offer;
#[cfg(feature = "work")]
pub mod work;
#[cfg(all(feature = "iroh", feature = "work"))]
pub use offer::{PinnedOffer, UnpinnedOffer};

pub use error::{ClientError, ClientResult};
#[cfg(feature = "iroh")]
pub use hellas_attestation::ApplePolicy;
#[cfg(feature = "iroh")]
pub use iroh::{
    ProviderAddress, ProviderAddressError, ProviderTrustAnchor, RemoteNodeTarget, confidential_open,
};
