//! Shares a vendor API account through Hellas grants: a sealed Fetch route
//! backed by the owner's account, its grant terms and the host wiring that
//! serves it. Wire formats live in adaptors; HTTP egress lives in providers.
// The SDK host's nested transport futures exceed rustc's default query depth.
#![recursion_limit = "256"]

mod grant;
mod host;
pub use host::ResponsesUpstream;
mod paid;
pub use grant::{
    FriendGrant, MeteredQuota, PreparedGrant, QuotaError, ResourceGrant, prepare_grant,
};
pub use paid::{PaidTerms, publish_paid};
