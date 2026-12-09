//! Audited sealed-Fetch HTTP egress shared by native hosts and the Hellas
//! CLI: clients, deadlines, credentials and the fixed vendor endpoints.

mod http;
mod openai_responses;
mod responses_fetch;
pub use http::{
    HttpCredential, HttpCredentialConfig, HttpEgressPolicy, HttpFetchAdaptorFactory,
    HttpFetchProvider, HttpProviderConfig, HttpSecret, HttpSecretConfig, HttpSecretStore,
    LOGIN_SERVICE, Login, LoginProvider, OAuthLogin, sign_in,
};

pub use openai_responses::{OpenAiConfigError, OpenAiResponsesFetchProvider, openai_bearer};
pub use responses_fetch::{execute_responses_request, responses_http_client};

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
