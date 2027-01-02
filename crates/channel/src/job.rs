//! Invocation binding shared by paid and granted jobs.
use crate::model::grant::GrantJobAuthorizationV1;
use crate::model::work::{
    EncodedNetwork, PaidChannel, PaidWorkError, WorkAnchor, WorkAuthorization, WorkResult,
    WorkResultOutcome, rpc_content, work_content, work_id, xfh,
};
use hellas_auth::{Digest, PublicKey};
use hellas_kernel::{Key, NetworkId, Side, WorkRetention};
use hellas_rpc::protocol::invocation::{AdmissionFacts, InvocationPolicy, PreparedInvocation};
use hellas_rpc::{
    ContentId, ContentRef, OutputEventEnvelope, ProgramManifest, RequestCommitment, Retention,
};

const POLICY: &[u8] = b"hellas.work.invocation-policy.v1";
const INPUT: &[u8] = b"hellas.work.prepared-input.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkContext {
    pub network: NetworkId,
    pub channel: Digest,
    pub client: Key,
    pub provider: Key,
}
impl WorkContext {
    pub fn paid(channel: &PaidChannel, worker: Side) -> Self {
        Self {
            network: channel.network(),
            channel: channel.id(),
            client: channel.signer(worker.other()),
            provider: channel.signer(worker),
        }
    }
}

/// Exact application and content commitments, with funding's retention rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobInputBinding {
    pub work_policy_digest: Digest,
    pub input_content: ContentRef,
    pub prepared_input_digest: Digest,
    pub request_commitment: RequestCommitment,
    pub environment_commitment: ContentId,
    pub retention: Retention,
}
impl From<&WorkAuthorization> for JobInputBinding {
    fn from(a: &WorkAuthorization) -> Self {
        Self {
            work_policy_digest: a.work_policy_digest,
            input_content: rpc_content(a.input_content),
            prepared_input_digest: a.prepared_input_digest,
            request_commitment: RequestCommitment::from_digest(a.request_commitment),
            environment_commitment: ContentId::from_bytes(a.environment_commitment.into_bytes()),
            retention: Retention::from(a.retention.should_retain()),
        }
    }
}
impl From<&GrantJobAuthorizationV1> for JobInputBinding {
    fn from(a: &GrantJobAuthorizationV1) -> Self {
        Self {
            work_policy_digest: a.work_policy_digest,
            input_content: a.input_content,
            prepared_input_digest: a.prepared_input_digest,
            request_commitment: a.request_commitment,
            environment_commitment: a.environment_commitment,
            retention: Retention::Ephemeral,
        }
    }
}

pub fn policy_digest(
    network: NetworkId,
    channel: Digest,
    policy: &InvocationPolicy,
) -> Result<Digest, PaidWorkError> {
    Ok(xfh(
        POLICY,
        &[
            EncodedNetwork::new(network).as_slice(),
            channel.as_bytes(),
            &policy.canonical_bytes()?,
        ],
    ))
}

pub fn bound_prepared_input_digest(
    network: NetworkId,
    channel: Digest,
    input: &PreparedInvocation,
) -> Result<Digest, PaidWorkError> {
    Ok(xfh(
        INPUT,
        &[
            EncodedNetwork::new(network).as_slice(),
            channel.as_bytes(),
            &input.canonical_bytes()?,
        ],
    ))
}

pub fn prepared_input_digest(
    channel: &PaidChannel,
    input: &PreparedInvocation,
) -> Result<Digest, PaidWorkError> {
    bound_prepared_input_digest(channel.network(), channel.id(), input)
}

/// Derive the proposed bytes; the receiver independently admits their contents.
pub fn propose(
    channel: &PaidChannel,
    worker: Side,
    policy: &InvocationPolicy,
    fixed_price: u64,
    input: &PreparedInvocation,
    proposal_nonce: u64,
    anchor: WorkAnchor,
) -> Result<WorkAuthorization, PaidWorkError> {
    let facts = policy.admit(
        input,
        &PublicKey::Secp256k1(channel.signer(worker.other()).to_bytes()),
    )?;
    let (route_commitment, contract_commitment) = execution_commitments(input, facts)?;
    Ok(WorkAuthorization {
        worker,
        channel_id: channel.id(),
        work_policy_digest: policy_digest(channel.network(), channel.id(), policy)?,
        input_content: work_content(ContentRef::for_bytes(&input.canonical_bytes()?)),
        prepared_input_digest: prepared_input_digest(channel, input)?,
        proposal_nonce,
        anchor,
        request_commitment: input.request.commitment()?.digest(),
        environment_commitment: input.request.execution_environment.digest(),
        route_commitment,
        contract_commitment,
        max_transcript_bytes: facts.max_spool_bytes,
        price: fixed_price,
        retention: if facts.retention.should_retain() {
            WorkRetention::Retain
        } else {
            WorkRetention::Ephemeral
        },
    })
}

/// Checks the signed terms, credit and acceptance window of a paid proposal.
pub fn check_authorization(
    channel: &PaidChannel,
    authorization: &WorkAuthorization,
    policy: &InvocationPolicy,
    fixed_price: u64,
    finalized_height: u64,
) -> Result<Digest, PaidWorkError> {
    if authorization.channel_id != channel.id() {
        return Err(PaidWorkError::Mismatch {
            field: "channel_id",
        });
    }
    if authorization.work_policy_digest != policy_digest(channel.network(), channel.id(), policy)? {
        return Err(PaidWorkError::Mismatch {
            field: "work_policy_digest",
        });
    }

    let max_job_price = channel.payment_terms().side[authorization.worker.index()].job_price_max;
    if authorization.price == 0 || authorization.price > max_job_price {
        return Err(PaidWorkError::PriceOutOfRange {
            price: authorization.price,
            max_job_price,
        });
    }
    if authorization.price != fixed_price {
        return Err(PaidWorkError::Mismatch { field: "price" });
    }

    let credit = channel
        .channel_policy()
        .for_payer(authorization.worker.other());
    for (field, limit) in [
        (
            "price against compute_credit_limit",
            credit.compute_credit_limit,
        ),
        (
            "price against delivery_credit_limit",
            credit.delivery_credit_limit,
        ),
    ] {
        if limit < authorization.price {
            return Err(PaidWorkError::OverEnvelope {
                field,
                actual: authorization.price,
                limit,
            });
        }
    }

    let deadlines = channel.deadlines(authorization)?;
    if finalized_height < authorization.anchor.height.get() {
        return Err(PaidWorkError::Mismatch {
            field: "proposal anchor is in the future",
        });
    }
    if finalized_height > deadlines.acceptance.get() {
        return Err(PaidWorkError::AcceptanceExpired {
            height: finalized_height,
            deadline: deadlines.acceptance.get(),
        });
    }

    Ok(work_id(channel, authorization))
}

/// Every input byte, identity, policy and funded retention rule is authenticated
/// before RPC performs the application's admission checks.
pub fn check_input(
    context: &WorkContext,
    binding: &JobInputBinding,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
) -> Result<AdmissionFacts, PaidWorkError> {
    let bytes = input.canonical_bytes()?;
    let checks = [
        (
            "work_policy_digest",
            binding.work_policy_digest == policy_digest(context.network, context.channel, policy)?,
        ),
        (
            "input_content",
            binding.input_content == ContentRef::for_bytes(&bytes),
        ),
        (
            "prepared_input_digest",
            binding.prepared_input_digest
                == bound_prepared_input_digest(context.network, context.channel, input)?,
        ),
        (
            "request_commitment",
            binding.request_commitment == input.request.commitment()?,
        ),
        (
            "environment_commitment",
            binding.environment_commitment == input.request.execution_environment,
        ),
        (
            "runner_public_key",
            input.request.runner_public_key == PublicKey::Secp256k1(context.provider.to_bytes()),
        ),
        (
            "retention",
            input.request.retain == binding.retention.should_retain(),
        ),
        (
            "application_policy",
            input.application_policy.as_bytes() == policy.canonical_bytes()?.as_slice(),
        ),
    ];
    for (field, valid) in checks {
        if !valid {
            return Err(PaidWorkError::Mismatch { field });
        }
    }
    Ok(policy.admit(input, &PublicKey::Secp256k1(context.client.to_bytes()))?)
}

/// Paid acceptance checks app retention again even when uploads were already held.
pub fn check_paid_input(
    channel: &PaidChannel,
    a: &WorkAuthorization,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
) -> Result<AdmissionFacts, PaidWorkError> {
    let facts = check_input(
        &WorkContext::paid(channel, a.worker),
        &a.into(),
        policy,
        input,
    )?;
    let (route, contract) = execution_commitments(input, facts)?;
    for (field, matches) in [
        (
            "paid content retention",
            a.retention.should_retain() == facts.retention.should_retain(),
        ),
        ("route commitment", a.route_commitment == route),
        ("contract commitment", a.contract_commitment == contract),
        (
            "encoded transcript ceiling",
            a.max_transcript_bytes == facts.max_spool_bytes,
        ),
    ] {
        if !matches {
            return Err(PaidWorkError::Mismatch { field });
        }
    }
    Ok(facts)
}

fn execution_commitments(
    input: &PreparedInvocation,
    facts: AdmissionFacts,
) -> Result<(Digest, Digest), PaidWorkError> {
    let application = input.manifest().application();
    let contract = hellas_auth::hash_tuple(
        "hellas.work.execution-contract.v1",
        &[
            application.evaluator().as_bytes(),
            application.adaptor().as_bytes(),
            input.request.execution_environment.as_bytes(),
        ],
    );
    let route = match facts.capacity_domain {
        hellas_rpc::protocol::invocation::CapacityDomain::Gpu => hellas_auth::hash_tuple(
            "hellas.work.compute-route.v1",
            &[input.request.execution_environment.as_bytes()],
        ),
        hellas_rpc::protocol::invocation::CapacityDomain::Fetch => {
            let selection = facts.fetch().ok_or(PaidWorkError::Mismatch {
                field: "accepted Fetch selection",
            })?;
            selection.commitment()?
        }
    };
    Ok((route, contract))
}

pub(crate) fn job_facts(
    channel: &PaidChannel,
    authorization: &WorkAuthorization,
    input: &PreparedInvocation,
) -> Result<(InvocationPolicy, AdmissionFacts), PaidWorkError> {
    let policy = InvocationPolicy::from_canonical_bytes(input.application_policy.as_bytes())?;
    let facts = check_paid_input(channel, authorization, &policy, input)?;
    Ok((policy, facts))
}

/// A result in the kernel's signed work format whose outcome says whether
/// the execution succeeded. A grant settles through its own accounting; a
/// paid result is built by [`paid_admitted_result`].
pub fn admitted_terminal_result(
    context: &WorkContext,
    work: Digest,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
    facts: AdmissionFacts,
) -> Result<(WorkResult, hellas_rpc::protocol::invocation::VerifiedOutput), PaidWorkError> {
    let verified = input.verify_admitted_output(
        policy,
        facts,
        &PublicKey::Secp256k1(context.provider.to_bytes()),
        events,
    )?;
    let terminal = events
        .last()
        .ok_or_else(|| PaidWorkError::Transcript("missing terminal".into()))?;
    let (route_commitment, contract_commitment) = execution_commitments(input, facts)?;
    let outcome = if verified.output.is_success() {
        WorkResultOutcome::Finished
    } else {
        WorkResultOutcome::Failed
    };
    Ok((
        WorkResult {
            work_id: work,
            terminal_transcript_commitment: terminal.event_commitment().digest(),
            canonical_output_digest: verified.output_id.digest(),
            outcome,
            transcript_content: work_content(verified.transcript),
            request_commitment: terminal.event().body().input().digest(),
            environment_commitment: input.request.execution_environment.digest(),
            route_commitment,
            contract_commitment,
        },
        verified,
    ))
}

/// A paid result in the kernel's signed work format. Its outcome is the
/// payment decision: `Finished` is payable.
pub(crate) fn paid_admitted_result(
    context: &WorkContext,
    work: Digest,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
    facts: AdmissionFacts,
) -> Result<(WorkResult, hellas_rpc::protocol::invocation::VerifiedOutput), PaidWorkError> {
    let (mut result, verified) =
        admitted_terminal_result(context, work, policy, input, events, facts)?;
    result.outcome = if payable(policy, facts, &verified.output) {
        WorkResultOutcome::Finished
    } else {
        WorkResultOutcome::Failed
    };
    Ok((result, verified))
}

/// Whether a verified result is paid for. The outcome classifier decides a
/// Fetch exchange: it pays the fixed price when its row pays usage or a
/// request fee, and nothing when the row pays zero, whatever the response
/// status. A Compute result pays when it succeeded. A cancelled execution pays
/// nothing here: only the reply to the buyer's `CancelWork` charges for one.
fn payable(
    policy: &InvocationPolicy,
    facts: AdmissionFacts,
    output: &hellas_rpc::protocol::invocation::output::InvocationOutput,
) -> bool {
    use hellas_rpc::protocol::invocation::{
        CapacityDomain,
        fetch::{ending, http_events},
        output::{FailureReason, Outcome},
    };
    if output.outcome == Outcome::Failed(FailureReason::Cancelled) {
        return false;
    }
    if facts.capacity_domain == CapacityDomain::Gpu {
        return output.is_success();
    }
    let Some(Ok((_, operation))) = facts.fetch().map(|selection| selection.resolve(policy)) else {
        return false;
    };
    http_events(output)
        .ok()
        .and_then(|events| {
            hellas_fetch::usage::ExchangeReader::verified(
                operation.and_then(|op| op.profile.as_ref()),
                operation.is_some_and(|op| !op.replace.is_empty()),
                events,
                ending(output),
            )
        })
        .is_some_and(|exchange| exchange.outcome.payment != hellas_fetch::outcome::Payment::Zero)
}

/// Builds a grant result in the kernel's signed work format.
pub fn grant_terminal_result(
    context: &WorkContext,
    work: Digest,
    binding: &JobInputBinding,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
) -> Result<WorkResult, PaidWorkError> {
    let facts = check_input(context, binding, policy, input)?;
    admitted_terminal_result(context, work, policy, input, events, facts).map(|(result, _)| result)
}

/// Builds a paid result in the kernel's signed work format.
pub fn paid_terminal_result(
    channel: &PaidChannel,
    a: &WorkAuthorization,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
) -> Result<WorkResult, PaidWorkError> {
    let facts = check_paid_input(channel, a, policy, input)?;
    paid_admitted_result(
        &WorkContext::paid(channel, a.worker),
        work_id(channel, a),
        policy,
        input,
        events,
        facts,
    )
    .map(|(result, _)| result)
}

#[cfg(test)]
mod tests;

/// The exact neutral object set named by this manifest and prepared-input reference.
pub fn content_closure(
    policy: &InvocationPolicy,
    manifest: &ProgramManifest,
    program_root: &[u8],
    prepared: ContentRef,
) -> Result<Vec<ContentRef>, PaidWorkError> {
    Ok(policy.content_closure(manifest, program_root, Some(prepared))?)
}

/// Verify the content opening against an authenticated paid or grant proposal.
pub fn check_content_opening(
    binding: JobInputBinding,
    policy: &InvocationPolicy,
    opening: &hellas_rpc::pb::content::WorkOpening,
    prepared_input: &[u8],
) -> Result<(ProgramManifest, AdmissionFacts, Option<ContentRef>), PaidWorkError> {
    let manifest = ProgramManifest::from_canonical_bytes(&opening.manifest)?;
    if manifest.content_id() != binding.environment_commitment
        || hellas_rpc::protocol::content::decode_reference(prepared_input)
            != Some(binding.input_content)
    {
        return Err(PaidWorkError::Mismatch {
            field: "signed content opening",
        });
    }
    let facts = policy.classify_manifest(&manifest)?;
    if binding.input_content.bytes() > u64::from(facts.max_encoded_prepared_input) {
        return Err(PaidWorkError::Mismatch {
            field: "prepared input length",
        });
    }
    let root = match (&opening.root, manifest.model()) {
        (Some(root), Some(_))
            if root.id.as_slice() == manifest.root().as_bytes()
                && root.bytes <= crate::content::MAX_PROGRAM_ROOT_BYTES as u64 =>
        {
            Some(ContentRef::new(manifest.root(), root.bytes))
        }
        (None, None) => None,
        _ => {
            return Err(PaidWorkError::Mismatch {
                field: "signed program root",
            });
        }
    };
    Ok((manifest, facts, root))
}

/// The one upload signature binds the complete routed opening and root length to
/// this live connection. Individual Content pages carry no application signature.
pub fn opening_digest(
    opening: &hellas_rpc::pb::content::WorkOpening,
    exporter: &[u8; 32],
) -> Digest {
    let root = opening
        .root
        .as_ref()
        .map(|root| {
            let mut bytes = root.id.clone();
            bytes.extend_from_slice(&root.bytes.to_be_bytes());
            bytes
        })
        .unwrap_or_default();
    hellas_auth::hash_tuple(
        "hellas.work.content-opening.v1",
        &[&opening.signed_opening, &opening.manifest, &root, exporter],
    )
}
