//! Structured grant refusals. Diagnostics never select client recovery
//! policy; the one fact a client acts on is a stale nonce's high-water mark.
use super::{NodeStoreError, ledger::LedgerError};
use crate::model::grant::records::GrantError;
use hellas_admission::{Limit, Meter, Why, Window};
use hellas_channel::work_store::ChannelStateError;
use hellas_fetch::resource::TemplateError;
use hellas_rpc::pb::work::{
    GrantLimit, GrantMeter, GrantRefusal, GrantRefusalCode, GrantWindow, WorkRefusalCode,
    WorkRefused,
};

pub fn refused(code: GrantRefusalCode) -> WorkRefused {
    let outer = match code {
        GrantRefusalCode::Expired => WorkRefusalCode::Expired,
        GrantRefusalCode::Paused
        | GrantRefusalCode::Revoked
        | GrantRefusalCode::StaleRevision
        | GrantRefusalCode::StaleGeneration
        | GrantRefusalCode::Budget
        | GrantRefusalCode::Concurrency
        | GrantRefusalCode::StateCapacity
        | GrantRefusalCode::QueueCapacity
        | GrantRefusalCode::Quarantined
        | GrantRefusalCode::OutputUnavailable
        | GrantRefusalCode::Released
        | GrantRefusalCode::Indeterminate => WorkRefusalCode::Declined,
        GrantRefusalCode::StorageUnavailable => WorkRefusalCode::Unavailable,
        _ => WorkRefusalCode::Invalid,
    };
    WorkRefused {
        code: outer as i32,
        reason: code.as_str_name().into(),
        grant: Some(GrantRefusal {
            code: code as i32,
            current_revision: 0,
            terminal: None,
            limit: None,
            proposal_nonce_high_water: 0,
        }),
    }
}
/// The budget limit a refusal names on the wire.
fn limit_to_wire(limit: &Limit) -> GrantLimit {
    let (window, refill_every_ms) = match limit.window {
        Window::Held => (GrantWindow::Held, 0),
        Window::Bucket { every, .. } => (GrantWindow::Bucket, every),
        Window::Hour => (GrantWindow::Hour, 0),
        Window::Day => (GrantWindow::Day, 0),
        Window::Week => (GrantWindow::Week, 0),
        Window::Total => (GrantWindow::Total, 0),
    };
    GrantLimit {
        meter: match limit.meter {
            Meter::Requests => GrantMeter::Requests,
            Meter::InputTokens => GrantMeter::InputTokens,
            Meter::OutputTokens => GrantMeter::OutputTokens,
            Meter::DeviceMillis => GrantMeter::DeviceMillis,
            Meter::UsdMicros => GrantMeter::UsdMicros,
            Meter::CachedInputTokens => GrantMeter::CachedInputTokens,
            Meter::CacheWriteTokens => GrantMeter::CacheWriteTokens,
        } as i32,
        window: window as i32,
        amount: limit.amount,
        refill_every_ms,
    }
}
/// The limit named by a refusal, or `None` when the wire value is not one.
pub fn limit_from_wire(limit: &GrantLimit) -> Option<Limit> {
    let meter = match GrantMeter::try_from(limit.meter).ok()? {
        GrantMeter::Unspecified => return None,
        GrantMeter::Requests => Meter::Requests,
        GrantMeter::InputTokens => Meter::InputTokens,
        GrantMeter::OutputTokens => Meter::OutputTokens,
        GrantMeter::DeviceMillis => Meter::DeviceMillis,
        GrantMeter::UsdMicros => Meter::UsdMicros,
        GrantMeter::CachedInputTokens => Meter::CachedInputTokens,
        GrantMeter::CacheWriteTokens => Meter::CacheWriteTokens,
    };
    let window = match GrantWindow::try_from(limit.window).ok()? {
        GrantWindow::Unspecified => return None,
        GrantWindow::Held => Window::Held,
        GrantWindow::Bucket => Window::Bucket {
            every: limit.refill_every_ms,
            basis: hellas_admission::BucketBasis::Exposure,
        },
        GrantWindow::Hour => Window::Hour,
        GrantWindow::Day => Window::Day,
        GrantWindow::Week => Window::Week,
        GrantWindow::Total => Window::Total,
    };
    Some(Limit::new(meter, window, limit.amount))
}
impl From<NodeStoreError> for WorkRefused {
    fn from(error: NodeStoreError) -> Self {
        Self::from(&error)
    }
}

impl From<&NodeStoreError> for WorkRefused {
    fn from(error: &NodeStoreError) -> Self {
        use GrantRefusalCode as C;
        let code = match error {
            NodeStoreError::Storage(hellas_channel::work_store::StorageError::Capacity) => {
                C::StateCapacity
            }
            NodeStoreError::Io(_)
            | NodeStoreError::Uninitialized
            | NodeStoreError::Storage(_)
            | NodeStoreError::ClockJump
            | NodeStoreError::WriterPoisoned
            | NodeStoreError::Completion(_)
            | NodeStoreError::Task(_) => C::StorageUnavailable,
            NodeStoreError::Authority(error) => match error {
                hellas_auth::authority::AuthorityError::Denied
                | hellas_auth::authority::AuthorityError::StepUp
                | hellas_auth::authority::AuthorityError::Credential
                | hellas_auth::authority::AuthorityError::Audience
                | hellas_auth::authority::AuthorityError::Missing => C::Unauthorized,
                hellas_auth::authority::AuthorityError::Revoked => C::Revoked,
                hellas_auth::authority::AuthorityError::Expired => C::Expired,
                hellas_auth::authority::AuthorityError::Revision => C::StaleRevision,
                hellas_auth::authority::AuthorityError::Capacity => C::StateCapacity,
                _ => C::Malformed,
            },
            NodeStoreError::AlreadyInitialized
            | NodeStoreError::MissingProvider
            | NodeStoreError::MissingMachine
            | NodeStoreError::ProviderBound => C::Malformed,
            NodeStoreError::Grant(error) => match error {
                GrantError::Unauthorized | GrantError::Signature | GrantError::Audience => {
                    C::Unauthorized
                }
                GrantError::Expired => C::Expired,
                GrantError::Paused => C::Paused,
                GrantError::Revision(_) => C::StaleRevision,
                GrantError::OutOfScope | GrantError::AccountBacked => C::OutOfScope,
                GrantError::StateCapacity => C::StateCapacity,
                GrantError::Generation => C::StaleGeneration,
                GrantError::Quarantined => C::Quarantined,
                GrantError::Malformed
                | GrantError::UnsupportedKey
                | GrantError::UnsupportedRoot
                | GrantError::Limits
                | GrantError::InputWindow => C::Malformed,
            },
            NodeStoreError::Refused(refusal) => match refusal.why {
                Why::Limit(_, Window::Held, _) | Why::Impossible(_, Window::Held, _) => {
                    C::Concurrency
                }
                Why::Limit(..) | Why::Impossible(..) => C::Budget,
                _ => C::Malformed,
            },
            NodeStoreError::Ledger(error) => match error {
                LedgerError::Revision => C::StaleRevision,
                LedgerError::Capacity => C::StateCapacity,
                _ => C::Malformed,
            },
            NodeStoreError::Resource(error) => match error {
                TemplateError::Model
                | TemplateError::BodyCap
                | TemplateError::Fixed(_)
                | TemplateError::FeeBearingTool(_)
                | TemplateError::AudioOutput => C::OutOfScope,
                TemplateError::Origin => C::Origin,
                TemplateError::PathMethod => C::PathMethod,
                TemplateError::Tls => C::Tls,
                TemplateError::Headers => C::Headers,
                TemplateError::GenerationCap | TemplateError::GenerationOutOfBounds { .. } => {
                    C::GenerationCap
                }
                TemplateError::StreamUsage => C::StreamUsage,
                TemplateError::ResponseCap => C::ResponseCap,
                TemplateError::Overlap | TemplateError::Profile | TemplateError::Malformed => {
                    C::Malformed
                }
            },
            NodeStoreError::Channel(error) => match error {
                // The only channel rule an acceptance can break once
                // `precheck_acceptance` has answered a known work id.
                ChannelStateError::StaleNonce { .. } => C::StaleNonce,
                ChannelStateError::AcceptanceLate { .. } | ChannelStateError::DispatchLate { .. } => {
                    C::Expired
                }
                ChannelStateError::Indeterminate => C::Indeterminate,
                // A held or ended job with this work id is answered by
                // `precheck_acceptance` before an acceptance commits.
                ChannelStateError::Conflict { .. }
                | ChannelStateError::Terminated { .. }
                | ChannelStateError::WrongPhase { .. }
                | ChannelStateError::WrongRole { .. }
                // Records a grant journal never holds.
                | ChannelStateError::WrongChannel { .. }
                | ChannelStateError::Record(_)
                | ChannelStateError::BadSignature { .. }
                | ChannelStateError::OverCredit { .. }
                | ChannelStateError::ReceiptLate { .. }
                | ChannelStateError::PaymentLate { .. }
                | ChannelStateError::CursorBehind { .. }
                | ChannelStateError::CursorNotContiguous { .. }
                | ChannelStateError::Closing { .. }
                | ChannelStateError::MissingSettlement
                | ChannelStateError::Malformed => C::Malformed,
            },
            NodeStoreError::Input(_)
            | NodeStoreError::PaidResource(_)
            | NodeStoreError::Malformed => C::Malformed,
        };
        WorkRefused {
            grant: Some(GrantRefusal {
                code: code as i32,
                current_revision: match error {
                    NodeStoreError::Grant(GrantError::Revision(revision)) => revision.0,
                    _ => 0,
                },
                terminal: None,
                // Only the recipient's own subject budget is named; the owner's
                // pool, account and machine limits stay private.
                limit: match error {
                    NodeStoreError::Refused(refusal)
                        if matches!(refusal.at, hellas_admission::Key::Subject(..)) =>
                    {
                        match refusal.why {
                            Why::Limit(meter, window, amount)
                            | Why::Impossible(meter, window, amount) => {
                                Some(limit_to_wire(&Limit::new(meter, window, amount)))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                },
                proposal_nonce_high_water: match error {
                    NodeStoreError::Channel(ChannelStateError::StaleNonce {
                        high_water, ..
                    }) => *high_water,
                    _ => 0,
                },
            }),
            ..refused(code)
        }
    }
}
