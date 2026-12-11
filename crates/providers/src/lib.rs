//! Audited Fetch HTTP egress shared by native hosts and the Hellas CLI:
//! clients, deadlines and credentials.

mod http;
pub use http::{
    HttpCredential, HttpCredentialConfig, HttpEgressPolicy, HttpFetchAdaptorFactory,
    HttpFetchProvider, HttpProviderConfig, HttpSecret, HttpSecretConfig, HttpSecretStore,
    LOGIN_SERVICE, Login, LoginProvider, MAX_TOKEN_LIFETIME, OAuthLogin, RETIRED, sign_in,
};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
