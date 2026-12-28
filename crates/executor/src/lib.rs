mod error;
pub use error::ExecutorError;
#[cfg(feature = "compute")]
pub mod catena;
mod executor;
mod http_route;
mod http_transport;
#[cfg(feature = "otel")]
mod metrics;

#[cfg(feature = "compute")]
pub use catena::child_main;
#[cfg(feature = "compute")]
pub use catena_lang::codegen::GpuDialect;
#[cfg(feature = "compute")]
pub use executor::{DEFAULT_GPU_SESSION_ASSET_BYTES, DEFAULT_GPU_SESSION_PROGRAMS, GpuConfig};
pub use executor::{Executor, ExecutorHandle, ExecutorSpawnConfig};
pub use http_route::BoundHttpRoute;
pub use http_transport::{
    CheckedHttpRequest, FetchProviderError, FetchProviderErrorKind, FetchProviderFuture,
    FetchProviderResponse, FetchProviderStream, HttpResponseHead, HttpTransport,
};
#[cfg(feature = "otel")]
pub use metrics::ExecutorMetrics;
