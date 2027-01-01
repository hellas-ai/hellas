use super::*;
use crate::model::grant::ChannelId;
use crate::model::work::next_payment;
use crate::test_support::channel as fixture;
use hellas_admission::Revision;
use hellas_auth::authority::{GrantId, ResourceId, UnixMillis};
use hellas_rpc::JsonBytes;
use hellas_rpc::protocol::invocation::output::{FailureReason, InvocationOutput, Outcome};

fn grant(a: &WorkAuthorization) -> GrantJobAuthorizationV1 {
    GrantJobAuthorizationV1 {
        channel_id: ChannelId(a.channel_id),
        generation: 0,
        grant_id: GrantId([7; 16]),
        grant_revision: Revision(1),
        resource_id: ResourceId(Digest::hash(b"resource")),
        resource_revision: Revision(1),
        pricing_revision: Revision(1),
        work_policy_digest: a.work_policy_digest,
        input_content: rpc_content(a.input_content),
        prepared_input_digest: a.prepared_input_digest,
        proposal_nonce: a.proposal_nonce,
        acceptance_deadline_ms: UnixMillis(100),
        request_commitment: RequestCommitment::from_digest(a.request_commitment),
        environment_commitment: ContentId::from_bytes(a.environment_commitment.into_bytes()),
        terminal_deadline_ms: UnixMillis(200),
        delivery_deadline_ms: UnixMillis(300),
    }
}
#[test]
fn every_invocation_binding_is_checked_for_both_funding_forms() {
    let ready = fixture::ready();
    let context = WorkContext::paid(ready.channel(), hellas_kernel::Side::B);
    let policy = fixture::work_policy();
    let paid_input = fixture::bundle(1);
    let paid = propose(
        ready.channel(),
        hellas_kernel::Side::B,
        &policy,
        fixture::fixed_price(),
        &paid_input,
        1,
        fixture::anchor_at(fixture::CURSOR),
    )
    .unwrap();
    let mut granted_input = paid_input.clone();
    granted_input.request.retain = false;
    let granted = grant(
        &propose(
            ready.channel(),
            hellas_kernel::Side::B,
            &policy,
            fixture::fixed_price(),
            &granted_input,
            1,
            fixture::anchor_at(fixture::CURSOR),
        )
        .unwrap(),
    );
    for (input, binding) in [
        (&paid_input, JobInputBinding::from(&paid)),
        (&granted_input, JobInputBinding::from(&granted)),
    ] {
        assert!(check_input(&context, &binding, &policy, input).is_ok());
        let prepared = hellas_rpc::protocol::content::encode_reference(binding.input_content);
        let root = ContentRef::for_bytes(&fixture::program_root(input));
        let mut opening = hellas_rpc::pb::content::WorkOpening {
            manifest: input.manifest().canonical_bytes(),
            root: Some(hellas_rpc::pb::content::ContentRef {
                id: root.id().as_bytes().to_vec(),
                bytes: root.bytes(),
            }),
            ..Default::default()
        };
        let check = |opening: &_, prepared: &[u8]| {
            check_content_opening(binding, &policy, opening, prepared)
        };
        assert_eq!(check(&opening, &prepared).unwrap().2, Some(root));
        assert!(check(&opening, &[]).is_err());
        let mut wrong_manifest = opening.clone();
        wrong_manifest.manifest = hellas_rpc::ProgramManifest::new(
            input.manifest().application().clone(),
            ContentId::hash(b"other root"),
            None,
        )
        .canonical_bytes();
        assert!(check(&wrong_manifest, &prepared).is_err());
        opening.root.as_mut().unwrap().bytes = crate::content::MAX_PROGRAM_ROOT_BYTES as u64 + 1;
        assert!(check(&opening, &prepared).is_err());
        opening.root.as_mut().unwrap().bytes = root.bytes();
        opening.root.as_mut().unwrap().id[0] ^= 1;
        assert!(check(&opening, &prepared).is_err());
        opening.root = None;
        assert!(check(&opening, &prepared).is_err());
        let changes: &[fn(&mut JobInputBinding)] = &[
            |a| a.work_policy_digest = Digest::hash(b"another policy"),
            |a| {
                a.input_content = ContentRef::new(a.input_content.id(), a.input_content.bytes() + 1)
            },
            |a| a.prepared_input_digest = Digest::hash(b"another prepared input"),
            |a| {
                a.request_commitment =
                    RequestCommitment::from_digest(Digest::hash(b"another request"))
            },
            |a| a.environment_commitment = ContentId::hash(b"another manifest"),
            |a| {
                a.retention = if a.retention == Retention::Retain {
                    Retention::Ephemeral
                } else {
                    Retention::Retain
                }
            },
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut changed = binding;
            change(&mut changed);
            assert!(
                check_input(&context, &changed, &policy, input).is_err(),
                "unbound funded input field {index}"
            );
        }
    }
}
#[test]
fn fetch_opening_carries_only_the_prepared_input() {
    let input = fixture::fetch_bundle(1);
    let binding = JobInputBinding {
        environment_commitment: input.manifest().content_id(),
        ..(&fixture::authorization()).into()
    };
    let reference = hellas_rpc::protocol::content::encode_reference(binding.input_content);
    let mut opening = hellas_rpc::pb::content::WorkOpening {
        manifest: input.manifest().canonical_bytes(),
        ..Default::default()
    };
    let policy = fixture::fetch_policy();
    assert!(check_content_opening(binding, &policy, &opening, &reference).is_ok());
    opening.root = Some(hellas_rpc::pb::content::ContentRef {
        id: input.manifest().root().as_bytes().to_vec(),
        bytes: 1,
    });
    assert!(check_content_opening(binding, &policy, &opening, &reference).is_err());
}
#[test]
fn fresh_authorizations_cannot_admit_another_provider_or_owner_policy() {
    let ready = fixture::ready();
    let policy = fixture::work_policy();
    for provider in [false, true] {
        let mut input = fixture::bundle(1);
        if provider {
            input.request.runner_public_key =
                PublicKey::Secp256k1(fixture::signer(0x23).party_key().to_bytes());
        } else {
            let mut other = policy.clone();
            other.limits.max_output_bytes += 1;
            input.application_policy = JsonBytes(other.canonical_bytes().unwrap());
        }
        let mut authorization = propose(
            ready.channel(),
            hellas_kernel::Side::B,
            &policy,
            fixture::fixed_price(),
            &fixture::bundle(1),
            1,
            fixture::anchor_at(fixture::CURSOR),
        )
        .unwrap();
        authorization.input_content =
            work_content(ContentRef::for_bytes(&input.canonical_bytes().unwrap()));
        authorization.prepared_input_digest =
            prepared_input_digest(ready.channel(), &input).unwrap();
        authorization.request_commitment = input.request.commitment().unwrap().digest();
        assert!(check_paid_input(ready.channel(), &authorization, &policy, &input).is_err());
    }
}
#[test]
fn grants_override_compute_retention_and_paid_compute_cannot_bypass_it() {
    let ready = fixture::ready();
    let policy = fixture::work_policy();
    let mut input = fixture::bundle(1);
    input.request.retain = false;
    let authorization = propose(
        ready.channel(),
        hellas_kernel::Side::B,
        &policy,
        fixture::fixed_price(),
        &input,
        1,
        fixture::anchor_at(fixture::CURSOR),
    )
    .unwrap();
    assert!(check_paid_input(ready.channel(), &authorization, &policy, &input).is_err());
    assert!(
        check_input(
            &WorkContext::paid(ready.channel(), hellas_kernel::Side::B),
            &(&grant(&authorization)).into(),
            &policy,
            &input
        )
        .is_ok()
    );
    input.request.retain = true;
    let retained = propose(
        ready.channel(),
        hellas_kernel::Side::B,
        &policy,
        fixture::fixed_price(),
        &input,
        1,
        fixture::anchor_at(fixture::CURSOR),
    )
    .unwrap();
    assert!(
        check_input(
            &WorkContext::paid(ready.channel(), hellas_kernel::Side::B),
            &(&grant(&retained)).into(),
            &policy,
            &input
        )
        .is_err()
    );
}
#[test]
fn signed_failed_terminals_are_authentic_and_never_payable() {
    let ready = fixture::ready();
    let input = fixture::bundle(1);
    let policy = fixture::work_policy();
    let authorization = propose(
        ready.channel(),
        hellas_kernel::Side::B,
        &policy,
        fixture::fixed_price(),
        &input,
        1,
        fixture::anchor_at(fixture::CURSOR),
    )
    .unwrap();
    let events = InvocationOutput {
        outcome: Outcome::Failed(FailureReason::Execution),
        artifacts: vec![],
        metadata: JsonBytes(vec![]),
    }
    .sign(&input.request, &fixture::provider_producer(), 1024)
    .unwrap();
    let result =
        fixture::paid_terminal_result(ready.channel(), &authorization, &policy, &input, &events)
            .unwrap();
    assert_eq!(result.outcome, WorkResultOutcome::Failed);
    assert!(next_payment(ready.channel(), &authorization, &result, 0).is_err());
}
#[test]
fn verification_accepts_signed_declared_shapes_without_reexecuting_the_program() {
    let ready = fixture::ready();
    let input = fixture::bundle(1);
    let policy = fixture::work_policy();
    let authorization = propose(
        ready.channel(),
        hellas_kernel::Side::B,
        &policy,
        fixture::fixed_price(),
        &input,
        1,
        fixture::anchor_at(fixture::CURSOR),
    )
    .unwrap();
    let events = fixture::transcript_for(&input.request, &[999, 42]);
    let result =
        fixture::paid_terminal_result(ready.channel(), &authorization, &policy, &input, &events)
            .unwrap();
    assert_eq!(result.outcome, WorkResultOutcome::Finished);
    assert!(!result.violates(&authorization));
}

#[test]
fn every_prepared_invocation_and_policy_field_is_bound_for_paid_and_grant_inputs() {
    use hellas_rpc::protocol::invocation::{Admission, Artifact};
    let ready = fixture::ready();
    let policy = fixture::work_policy();
    for granted in [false, true] {
        let mut input = fixture::bundle(1);
        input.request.retain = !granted;
        input
            .input
            .artifacts
            .push(Artifact::new("seed", "catena.bytes.v1", vec![1]));
        input.request.input = input.input.content_id().unwrap();
        let a = propose(
            ready.channel(),
            hellas_kernel::Side::B,
            &policy,
            fixture::fixed_price(),
            &input,
            1,
            fixture::anchor_at(fixture::CURSOR),
        )
        .unwrap();
        let binding = if granted {
            JobInputBinding::from(&grant(&a))
        } else {
            JobInputBinding::from(&a)
        };
        let context = WorkContext::paid(ready.channel(), hellas_kernel::Side::B);
        assert!(check_input(&context, &binding, &policy, &input).is_ok());
        let changes: &[fn(&mut PreparedInvocation)] = &[
            |p| p.request.execution_environment = ContentId::hash(b"foreign environment"),
            |p| p.request.input = ContentId::hash(b"foreign input"),
            |p| {
                p.request.runner_public_key =
                    PublicKey::Secp256k1(fixture::signer(0x23).party_key().to_bytes())
            },
            |p| p.request.nonce[0] ^= 1,
            |p| p.request.assurance = hellas_rpc::Assurance::AppleAppAttest,
            |p| p.request.retain = !p.request.retain,
            |p| {
                p.input.parameters.0.push(0);
                p.request.input = p.input.content_id().unwrap();
            },
            |p| {
                p.input.artifacts[0].name = "other".into();
                p.request.input = p.input.content_id().unwrap();
            },
            |p| {
                p.input.artifacts[0].format = "other.format.v1".into();
                p.request.input = p.input.content_id().unwrap();
            },
            |p| {
                p.input.artifacts[0].bytes.0[0] ^= 1;
                p.request.input = p.input.content_id().unwrap();
            },
            |p| p.application_policy.0.push(0),
            |p| {
                let old = p.manifest();
                let manifest = hellas_rpc::ProgramManifest::new(
                    old.application().clone(),
                    ContentId::hash(b"another root"),
                    None,
                );
                p.request.execution_environment = manifest.content_id();
                *p = PreparedInvocation::new(
                    p.request.clone(),
                    &manifest,
                    p.input.clone(),
                    p.application_policy.0.clone(),
                )
                .unwrap();
            },
            |p| {
                let old = p.manifest();
                let manifest = hellas_rpc::ProgramManifest::new(
                    hellas_rpc::Application::new("other/evaluator", old.application().adaptor())
                        .unwrap(),
                    old.root(),
                    None,
                );
                p.request.execution_environment = manifest.content_id();
                *p = PreparedInvocation::new(
                    p.request.clone(),
                    &manifest,
                    p.input.clone(),
                    p.application_policy.0.clone(),
                )
                .unwrap();
            },
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut changed = input.clone();
            change(&mut changed);
            assert!(
                check_input(&context, &binding, &policy, &changed).is_err(),
                "prepared field {index}, granted={granted}"
            );
            if let Ok(digest) = prepared_input_digest(ready.channel(), &changed) {
                assert_ne!(digest, binding.prepared_input_digest);
            }
        }
        let mut policies = Vec::new();
        for field in [
            "max_upload_bytes",
            "max_output_bytes",
            "max_steps",
            "execution_timeout_ms",
        ] {
            let mut value = serde_json::to_value(&policy).unwrap();
            value["limits"][field] =
                serde_json::json!(value["limits"][field].as_u64().unwrap() + 1);
            policies.push(serde_json::from_value::<InvocationPolicy>(value).unwrap());
        }
        let mut other = policy.clone();
        other.admissions = vec![Admission::evaluator("other/evaluator".into())];
        policies.push(other);
        for changed in policies {
            assert_ne!(
                policy_digest(context.network, context.channel, &changed).unwrap(),
                binding.work_policy_digest
            );
            assert!(check_input(&context, &binding, &changed, &input).is_err());
        }
    }
}

#[tokio::test]
async fn source_hints_preserve_paid_and_granted_work_ids_and_connection_bindings() {
    use crate::model::work::PrivateRecord;
    use futures::StreamExt as _;
    use hellas_rpc::pb::{content as pb, work::AcceptWorkRequest};
    use hellas_store::content::SourceHints;
    use prost::Message as _;

    let ready = fixture::ready();
    let paid = fixture::authorization();
    let granted = grant(&paid);
    let content = rpc_content(paid.input_content);
    let hints = SourceHints::new(std::collections::BTreeMap::from([(
        content.id(),
        vec!["https://example.test/asset".parse().unwrap()],
    )]))
    .unwrap();
    let exporter = [7; 32];
    let context = hellas_wire::TransportContext {
        open_exporter: Some(exporter),
        ..Default::default()
    };
    for (granted_work, authorization) in [(false, paid.encode()), (true, granted.encode())] {
        let request = AcceptWorkRequest {
            authorization,
            prepared_input: hellas_rpc::protocol::content::encode_reference(content),
            ..Default::default()
        };
        let mut opening = pb::WorkOpening {
            signed_opening: request.encode_to_vec(),
            ..Default::default()
        };
        opening.binding_signature = vec![1; 64];
        let expected_binding = opening_digest(&opening, &exporter);
        let expected_id = if granted_work {
            crate::model::grant::grant_work_id(ready.channel().network(), &granted)
        } else {
            work_id(ready.channel(), &paid)
        };
        for source_hints in [Vec::new(), hints.encode()] {
            let has_hints = !source_hints.is_empty();
            let frame = pb::UploadRequest {
                part: Some(pb::upload_request::Part::Open(pb::UploadOpen {
                    object: Some(pb::ContentRef {
                        id: content.id().as_bytes().to_vec(),
                        bytes: content.bytes(),
                    }),
                    work: Some(opening.clone()),
                    pin: None,
                    source_hints,
                })),
            };
            let (bound, decoded, exporter, read_hints, _) = crate::content::WorkUpload::read(
                futures::stream::iter([Ok(frame)]).boxed(),
                &context,
            )
            .await
            .unwrap()
            .into_parts();
            assert_eq!(decoded, request);
            assert_eq!(bound.binding_signature, opening.binding_signature);
            assert_eq!(opening_digest(&bound, &exporter), expected_binding);
            assert_eq!(
                read_hints.sources(content.id()).len(),
                usize::from(has_hints)
            );
            let actual_id = if granted_work {
                crate::model::grant::grant_work_id(
                    ready.channel().network(),
                    &GrantJobAuthorizationV1::decode(&decoded.authorization).unwrap(),
                )
            } else {
                work_id(
                    ready.channel(),
                    &WorkAuthorization::decode(&decoded.authorization).unwrap(),
                )
            };
            assert_eq!(actual_id, expected_id);
        }
    }
}
