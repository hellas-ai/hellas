//! Funding types bind a job's authorization, clock and terminal obligations.

use super::{PaymentState, TerminalOutcome};
use crate::model::work::WorkResult;
use crate::model::work::{CreditLedger, WorkAuthorization};
use hellas_kernel::Sig;
use std::fmt::{self, Debug};

mod sealed {
    pub trait Funding {}
    pub trait Authorization {}
    pub trait Clock {}
}

/// A clock value whose unit cannot be confused with another funding clock.
pub trait Clock: sealed::Clock + Copy + Debug + Eq + Ord {
    /// Unit displayed in diagnostics, fixed by this sealed clock type.
    const UNIT: &'static str;
    /// Scalar value for diagnostics, never for choosing another clock's deadline.
    fn value(self) -> u64;
    /// A diagnostic reading retaining this clock's unit.
    fn diagnostic(self) -> ClockReading {
        ClockReading {
            value: self.value(),
            unit: Self::UNIT,
        }
    }
}

/// A diagnostic reading constructed only from a typed funding clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockReading {
    value: u64,
    unit: &'static str,
}
impl fmt::Display for ClockReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.unit, self.value)
    }
}

/// A finalized block height, distinct from wall-clock milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct FinalizedHeight(pub u64);
impl sealed::Clock for FinalizedHeight {}
impl Clock for FinalizedHeight {
    const UNIT: &'static str = "finalized height";
    fn value(self) -> u64 {
        self.0
    }
}

/// The lifecycle fields common to signed job authorizations.
pub trait JobAuthorization: sealed::Authorization + Clone + Debug + Eq {
    /// Deadline unit fixed by the funding model.
    type Clock: Clock;
    type Payer: Copy + Debug + Ord;
    fn payer(&self) -> Self::Payer;
    /// Monotone proposal sequence within its channel.
    fn proposal_nonce(&self) -> u64;
}
impl sealed::Authorization for WorkAuthorization {}
impl JobAuthorization for WorkAuthorization {
    type Clock = FinalizedHeight;
    type Payer = hellas_kernel::Side;
    fn payer(&self) -> Self::Payer {
        self.worker.other()
    }
    fn proposal_nonce(&self) -> u64 {
        self.proposal_nonce
    }
}

/// A terminal is funding-specific; a paid certificate is not a grant settlement.
pub trait JobOutcome: Clone + Debug + Eq {
    /// Stable diagnostic spelling, without payload or payment details.
    fn name(&self) -> &'static str;
}
impl JobOutcome for TerminalOutcome {
    fn name(&self) -> &'static str {
        self.name()
    }
}

/// Closed set of funding models with distinct authority and terminal duties.
/// Adding grants requires an explicit implementation inside this crate.
pub trait Funding: sealed::Funding + Copy + Debug + Eq {
    /// Signed proposal carrying this funding model's authority.
    type Authorization: JobAuthorization<Clock = Self::Clock>;
    /// Deadline unit associated with the authorization.
    type Clock: Clock;
    type Endpoint: Copy + Debug + Eq;
    /// Funding-specific channel identity, observation and close state.
    type State: Clone + Debug + Eq;
    /// Funding-specific credit or reservation ledger.
    type Ledger: Clone + Debug + Eq;
    /// Canonical result bound to the accepted work.
    type Result: Clone + Debug + Eq;
    /// Signature evidence retained at each durable boundary.
    type Signature: Copy + Debug + Eq;
    /// Additional signed proposal evidence kept alongside its terminal.
    type ProposalEvidence: Clone + Debug + Eq;
    /// Terminal obligations discharged by this funding model.
    type Terminal: JobOutcome;
}

/// Uninhabited marker for channels insured and settled by edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentFunding {}
impl sealed::Funding for PaymentFunding {}
impl Funding for PaymentFunding {
    type Authorization = WorkAuthorization;
    type Clock = FinalizedHeight;
    type Endpoint = hellas_kernel::Side;
    type State = PaymentState;
    type Ledger = [CreditLedger; 2];
    type Result = hellas_kernel::WorkResult;
    type Signature = Sig;
    type ProposalEvidence = Box<super::ArchivedProposal>;
    type Terminal = TerminalOutcome;
}

impl sealed::Clock for hellas_auth::authority::UnixMillis {}
impl Clock for hellas_auth::authority::UnixMillis {
    const UNIT: &'static str = "Unix milliseconds";
    fn value(self) -> u64 {
        self.0
    }
}
impl sealed::Authorization for crate::model::grant::GrantJobAuthorizationV1 {}
impl JobAuthorization for crate::model::grant::GrantJobAuthorizationV1 {
    type Clock = hellas_auth::authority::UnixMillis;
    type Payer = ();
    fn payer(&self) {}
    fn proposal_nonce(&self) -> u64 {
        self.proposal_nonce
    }
}
/// Uninhabited marker: grant channels have no financial state or certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantFunding {}
impl sealed::Funding for GrantFunding {}
impl Funding for GrantFunding {
    type Authorization = crate::model::grant::GrantJobAuthorizationV1;
    type Clock = hellas_auth::authority::UnixMillis;
    type Endpoint = crate::work_store::Role;
    type State = crate::work_store::grant::GrantChannelState;
    // Shared ancestor accounting is owned once by the provider journal.
    type Ledger = ();
    type Result = WorkResult;
    type Signature = hellas_auth::Signature;
    type ProposalEvidence = ();
    type Terminal = crate::work_store::grant::GrantTerminal;
}
