//! One verified input and its funding-bound execution admission.
use super::BackendFault;
use super::admission::{AdmittedWork, CapacityDomain, WorkAdmission, WorkPermit};
use hellas_rpc::Retention;
use hellas_rpc::protocol::invocation::{
    AdmissionFacts, InvocationPolicy, Limits, PreparedInvocation,
};
use hellas_store::content::{LocalStore, Scope};

pub struct Admitted<I = PreparedInvocation, A = WorkAdmission> {
    input: I,
    pure_setup_entries: std::collections::BTreeSet<String>,
    facts: Option<AdmissionFacts>,
    limits: Limits,
    domain: CapacityDomain,
    content: (LocalStore, Scope),
    admission: A,
}

impl<I, A: std::fmt::Debug> std::fmt::Debug for Admitted<I, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admitted")
            .field("limits", &self.limits)
            .field("domain", &self.domain)
            .field("retention", &self.retention())
            .field("admission", &self.admission)
            .finish()
    }
}

impl<I> Admitted<I> {
    /// The endpoint has checked the input and policy before creating this ticket.
    /// Retention includes the funding model's memory-only restriction.
    pub fn new(
        input: I,
        limits: Limits,
        domain: CapacityDomain,
        content: (LocalStore, Scope),
        admission: WorkAdmission,
    ) -> Self {
        Self {
            input,
            pure_setup_entries: Default::default(),
            facts: None,
            limits,
            domain,
            content,
            admission,
        }
    }

    pub fn with_permit(mut self, permit: WorkPermit) -> Self {
        self.admission = self.admission.with_permit(permit);
        self
    }

    pub async fn reserve(
        self,
        payment: impl core::future::Future<Output = Result<WorkPermit, BackendFault>>,
    ) -> Result<Admitted<I, AdmittedWork>, BackendFault> {
        let admission = self.admission.reserve(self.domain, payment).await?;
        Ok(Admitted {
            input: self.input,
            pure_setup_entries: self.pure_setup_entries,
            facts: self.facts,
            limits: self.limits,
            domain: self.domain,
            content: self.content,
            admission,
        })
    }
}

impl Admitted<PreparedInvocation> {
    pub fn checked(
        input: PreparedInvocation,
        policy: &InvocationPolicy,
        facts: AdmissionFacts,
        content: (LocalStore, Scope),
        admission: WorkAdmission,
    ) -> Result<Self, BackendFault> {
        let pure_setup_entries = policy
            .admitted_setup(input.manifest())
            .ok_or_else(|| BackendFault::caused_by(hellas_store::content::Error::Denied))?;
        // Hosts may supply a previously selected admission, never wider limits.
        if let Some(selection) = facts.fetch()
            && policy
                .accepted_fetch(&input, selection)
                .map_err(BackendFault::caused_by)?
                != facts
        {
            return Err(BackendFault::caused_by(
                hellas_store::content::Error::Denied,
            ));
        }
        Ok(Self {
            input,
            pure_setup_entries,
            facts: Some(facts),
            limits: facts.limits,
            domain: facts.capacity_domain,
            content,
            admission,
        })
    }
}

impl<I, A> Admitted<I, A> {
    pub fn pure_setup_entries(&self) -> &std::collections::BTreeSet<String> {
        &self.pure_setup_entries
    }
    pub const fn admission(&self) -> &A {
        &self.admission
    }
    pub const fn invocation(&self) -> &I {
        &self.input
    }
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }
    pub const fn facts(&self) -> Option<AdmissionFacts> {
        self.facts
    }
    pub const fn capacity_domain(&self) -> CapacityDomain {
        self.domain
    }
    pub const fn retention(&self) -> Retention {
        self.content.0.retention()
    }
    pub(crate) fn bind_scope(&mut self, scope: Scope) {
        self.content.1 = scope;
    }
    pub const fn content(&self) -> &(LocalStore, Scope) {
        &self.content
    }
    pub fn into_parts_and_admission(self) -> (I, Limits, (LocalStore, Scope), A) {
        (self.input, self.limits, self.content, self.admission)
    }
}
