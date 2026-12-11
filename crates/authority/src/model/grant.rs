//! Grant policy, resource and administration records.
use hellas_admission::Revision;
use hellas_auth::Digest;
use hellas_auth::authority::{GrantId, NodeKey, PrincipalId, ResourceId, UnixMillis};
use hellas_kernel::NetworkId;
use hellas_rpc::ContentId;
pub mod admin;
pub mod budget;
pub mod configuration;
pub mod records;
pub mod resource;
pub mod standing;
pub use hellas_channel::model::grant::{
    ChannelClient, ChannelId, GrantJobAuthorizationV1, grant_channel_id, grant_network,
    grant_work_id, owner_grant_id,
};
