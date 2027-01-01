//! Application checks exposed to funding code as neutral resource facts.
use super::{
    Admission, CapacityDomain, InvocationPolicy, Limits, MAX_INVOCATION_BYTES, PreparedInvocation,
    compute, error, fetch::FetchProduct, output,
};
use crate::protocol::value::CanonicalDecodeError;
use crate::{ContentId, ContentRef, ProgramManifest, Retention};
use hellas_auth::PublicKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionFacts {
    pub(super) fetch: Option<super::fetch::FetchSelection>,
    pub limits: Limits,
    pub capacity_domain: CapacityDomain,
    pub retention: Retention,
    pub max_encoded_prepared_input: u32,
    pub max_encoded_result_frame: u32,
    pub max_spool_bytes: u64,
    pub max_output_events: u64,
    pub max_transcript_payload_bytes: u64,
}
impl AdmissionFacts {
    pub const fn fetch(&self) -> Option<super::fetch::FetchSelection> {
        self.fetch
    }

    fn for_admission(admission: &Admission, limits: Limits) -> Result<Self, CanonicalDecodeError> {
        let hard = MAX_INVOCATION_BYTES as u64;
        let (input, frame, spool, events, payload) = match admission {
            Admission::Compute(_) => {
                let bounds = output::compute_bounds(limits)?;
                (
                    hard,
                    bounds.frame,
                    bounds.spool,
                    bounds.events,
                    bounds.payload,
                )
            }
            Admission::Fetch { admission } => {
                let framing = u64::from(admission.limits.max_output_events)
                    .saturating_mul(4)
                    .saturating_add(2);
                (
                    u64::from(admission.limits.max_encoded_prepared_input),
                    u64::from(admission.limits.max_encoded_result_frame),
                    admission.limits.max_spool_bytes,
                    limits.max_output_bytes.saturating_add(framing),
                    admission.limits.max_spool_bytes,
                )
            }
        };
        let spool = spool.min(hard);
        Ok(Self {
            fetch: None,
            limits,
            capacity_domain: admission.capacity_domain(),
            retention: admission.retention(),
            max_encoded_prepared_input: input.min(hard) as u32,
            max_encoded_result_frame: frame.min(spool).min(hard) as u32,
            max_spool_bytes: spool,
            max_output_events: events.min(spool),
            max_transcript_payload_bytes: payload.min(spool),
        })
    }
    fn union(&mut self, other: Self) -> Result<(), CanonicalDecodeError> {
        if self.capacity_domain != other.capacity_domain || self.retention != other.retention {
            return Err(error("ambiguous invocation capacity or retention"));
        }
        self.max_encoded_prepared_input = self
            .max_encoded_prepared_input
            .max(other.max_encoded_prepared_input);
        self.max_encoded_result_frame = self
            .max_encoded_result_frame
            .max(other.max_encoded_result_frame);
        self.max_spool_bytes = self.max_spool_bytes.max(other.max_spool_bytes);
        self.max_output_events = self.max_output_events.max(other.max_output_events);
        self.max_transcript_payload_bytes = self
            .max_transcript_payload_bytes
            .max(other.max_transcript_payload_bytes);
        Ok(())
    }
}

/// The authenticated stream and application result accepted for this invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOutput {
    output: output::InvocationOutput,
    output_id: ContentId,
    transcript: ContentRef,
    transcript_bytes: Vec<u8>,
    input: crate::InputCommitment,
    terminal: crate::EventCommitment,
}

impl VerifiedOutput {
    pub fn output(&self) -> &output::InvocationOutput {
        &self.output
    }
    pub fn output_id(&self) -> ContentId {
        self.output_id
    }
    pub fn transcript(&self) -> ContentRef {
        self.transcript
    }
    pub fn input(&self) -> crate::InputCommitment {
        self.input
    }
    pub fn terminal(&self) -> crate::EventCommitment {
        self.terminal
    }
    pub fn into_parts(self) -> (output::InvocationOutput, Vec<u8>) {
        (self.output, self.transcript_bytes)
    }
}

impl InvocationPolicy {
    /// The manifest opens one application-owned root. Funding code only needs
    /// these exact content identities and sizes, never application parameters.
    pub fn content_closure(
        &self,
        manifest: &ProgramManifest,
        program_root: &[u8],
        input: Option<ContentRef>,
    ) -> Result<Vec<ContentRef>, CanonicalDecodeError> {
        self.classify_manifest(manifest)?;
        if manifest.model().is_none() {
            if !program_root.is_empty() {
                return Err(error("Fetch has no program-root content opening"));
            }
            return Ok(input.into_iter().collect());
        }
        let environment = compute::Environment::open(manifest, program_root)?;
        let root = ContentRef::new(manifest.root(), program_root.len() as u64);
        let source_bytes = environment
            .sources
            .iter()
            .try_fold(0u64, |sum, source| sum.checked_add(source.bytes()));
        if source_bytes.is_none_or(|bytes| bytes > compute::MAX_SOURCE_BYTES) {
            return Err(error("compute sources exceed the 16 MiB limit"));
        }
        let mut objects = std::collections::BTreeMap::new();
        for object in std::iter::once(root)
            .chain(environment.sources)
            .chain(environment.model.assets.iter().map(|asset| asset.object))
            .chain(input)
        {
            if objects
                .insert(object.id(), object.bytes())
                .is_some_and(|bytes| bytes != object.bytes())
            {
                return Err(error("compute content identity has conflicting lengths"));
            }
        }
        Ok(objects
            .into_iter()
            .map(|(id, bytes)| ContentRef::new(id, bytes))
            .collect())
    }

    /// Only admitted, known application metadata may determine staging retention.
    pub fn classify_manifest(
        &self,
        manifest: &ProgramManifest,
    ) -> Result<AdmissionFacts, CanonicalDecodeError> {
        self.validate()?;
        self.facts(self.candidates_for(manifest))
    }
    fn facts<'a>(
        &self,
        admissions: impl Iterator<Item = &'a Admission>,
    ) -> Result<AdmissionFacts, CanonicalDecodeError> {
        let mut facts: Option<AdmissionFacts> = None;
        for admission in admissions {
            let next = AdmissionFacts::for_admission(admission, self.limits)?;
            if let Some(facts) = &mut facts {
                facts.union(next)?;
            } else {
                facts = Some(next);
            }
        }
        facts.ok_or_else(|| error("invocation application is unknown or not admitted"))
    }
    /// The admissions the signed input satisfies. A Fetch request satisfies
    /// exactly one: one economic match, or generic egress named explicitly.
    fn matching_inputs<'a>(
        &'a self,
        prepared: &PreparedInvocation,
        caller: &PublicKey,
    ) -> Result<Vec<(&'a Admission, Option<FetchProduct>)>, CanonicalDecodeError> {
        prepared.validate()?;
        if prepared.application_policy.as_bytes() != self.canonical_bytes()?.as_slice() {
            return Err(error(
                "invocation application policy differs from the owner-approved policy",
            ));
        }
        let encoded = prepared.encode_validated()?;
        if encoded.len() > MAX_INVOCATION_BYTES {
            return Err(error("invocation input exceeds its byte bound"));
        }
        let mut admitted = Vec::new();
        let mut last = None;
        for admission in self.candidates_for(prepared.manifest()) {
            let facts = AdmissionFacts::for_admission(admission, self.limits)?;
            let result = if encoded.len() > facts.max_encoded_prepared_input as usize {
                Err(error("invocation input exceeds its admitted bound"))
            } else {
                match admission {
                    Admission::Compute(_) => {
                        compute::Plan::from_canonical_bytes(prepared.input.parameters.as_bytes())
                            .and_then(|plan| plan.validate_bounds(&self.limits).map(|_| None))
                    }
                    Admission::Fetch {
                        admission: _admission,
                    } => {
                        #[cfg(feature = "fetch")]
                        {
                            super::fetch::check_request(
                                prepared,
                                _admission,
                                self.limits.max_output_bytes,
                                caller,
                            )
                            .map(|admitted| Some(admitted.product))
                        }
                        #[cfg(not(feature = "fetch"))]
                        {
                            let _ = caller;
                            Err(error("Fetch support is disabled"))
                        }
                    }
                }
            };
            match result {
                Ok(authority) => admitted.push((admission, authority)),
                Err(error) => last = Some(error),
            }
        }
        if admitted.is_empty() {
            return Err(
                last.unwrap_or_else(|| error("invocation application is unknown or not admitted"))
            );
        }
        if admitted.len() > 1
            && admitted
                .iter()
                .any(|(admission, _)| matches!(admission, Admission::Fetch { .. }))
        {
            return Err(error("more than one Fetch admission matches the request"));
        }
        Ok(admitted)
    }
    pub fn admit(
        &self,
        prepared: &PreparedInvocation,
        caller: &PublicKey,
    ) -> Result<AdmissionFacts, CanonicalDecodeError> {
        use super::fetch::FetchSelection;
        let matches = self.matching_inputs(prepared, caller)?;
        let mut facts = self.facts(matches.iter().map(|(a, _)| *a))?;
        if let [(entry, Some(product))] = matches.as_slice() {
            let admission = self
                .admissions
                .iter()
                .position(|a| a == *entry)
                .ok_or_else(|| error("unknown admission"))?;
            facts.fetch = Some(FetchSelection {
                admission,
                terms: ContentId::hash(prepared.application_policy.as_bytes()),
                input: prepared.request.input,
                product: *product,
            });
        }
        Ok(facts)
    }
    /// Use the Fetch selection saved for this policy, or None for Compute.
    /// All Compute admissions share the same frame bound.
    pub fn result_frame_limit(
        &self,
        fetch: Option<super::fetch::FetchSelection>,
    ) -> Result<u32, CanonicalDecodeError> {
        let admission = match fetch {
            Some(selected) => self.admissions.get(selected.admission),
            None => self
                .admissions
                .iter()
                .find(|a| matches!(a, Admission::Compute(_))),
        };
        Ok(self.facts(admission.into_iter())?.max_encoded_result_frame)
    }

    /// Restore the selection of accepted work, whose co-signed authorization and
    /// prepared-input digest were checked when it was accepted.
    pub fn accepted_fetch(
        &self,
        prepared: &PreparedInvocation,
        selection: super::fetch::FetchSelection,
    ) -> Result<AdmissionFacts, CanonicalDecodeError> {
        prepared.validate()?;
        selection.resolve(self)?;
        if selection.input != prepared.request.input
            || prepared.application_policy.as_bytes() != self.canonical_bytes()?
        {
            return Err(error("accepted Fetch selection is for a different request"));
        }
        let mut facts =
            AdmissionFacts::for_admission(&self.admissions[selection.admission], self.limits)?;
        facts.fetch = Some(selection);
        Ok(facts)
    }
}
impl PreparedInvocation {
    #[cfg(any(test, feature = "test-support"))]
    pub fn verify_output(
        &self,
        policy: &InvocationPolicy,
        caller: &PublicKey,
        provider: &PublicKey,
        events: &[crate::OutputEventEnvelope],
    ) -> Result<VerifiedOutput, CanonicalDecodeError> {
        let facts = policy.admit(self, caller)?;
        let mut stream = output::StreamVerifier::admitted(&self.request, *provider, facts)?;
        for event in events {
            stream.push(event.clone())?;
        }
        stream.finish_admitted(self, policy, facts)
    }

    pub(super) fn check_output(
        &self,
        policy: &InvocationPolicy,
        output: output::InvocationOutput,
        transcript: output::Transcript,
    ) -> Result<VerifiedOutput, CanonicalDecodeError> {
        self.validate()?;
        let limit = policy.limits.max_output_bytes;
        if let Some(selected) = transcript.facts.fetch {
            if selected.input != self.request.input {
                return Err(error("Fetch admission input mismatch"));
            }
            #[cfg(feature = "fetch")]
            {
                let (admission, operation) = selected.resolve(policy)?;
                let headers = operation.map(|op| op.response_headers.as_slice());
                if output.is_success() {
                    super::fetch::validate_output(
                        self,
                        admission,
                        headers,
                        limit,
                        &self.request.runner_public_key,
                        &output,
                    )?;
                } else {
                    super::fetch::validate_failed_output(self, admission, headers, limit, &output)?;
                }
            }
            #[cfg(not(feature = "fetch"))]
            return Err(error("Fetch support is disabled"));
        } else {
            if transcript.facts.capacity_domain != CapacityDomain::Gpu {
                return Err(error("missing verified Fetch selection"));
            }
            if output.is_success() {
                let plan = compute::Plan::from_canonical_bytes(self.input.parameters.as_bytes())?;
                compute::validate_output(&plan, &output)?;
            } else {
                compute::validate_failed_output(&output, limit)?;
            }
        }
        let input = transcript.input;
        let terminal = transcript.last;
        let transcript_bytes = transcript.finish();
        Ok(VerifiedOutput {
            output_id: output.content_id()?,
            output,
            transcript: ContentRef::for_bytes(&transcript_bytes),
            transcript_bytes,
            input,
            terminal,
        })
    }
}
