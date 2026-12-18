use super::fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy};
use super::*;
use crate::{Assurance, FetchContract, Retention};
use hellas_auth::ProducerSigningKey;

fn fetch_admission() -> FetchAdmission {
    FetchAdmission {
        resource: None,
        contract: FetchContract::http().unwrap(),
        route: FetchRoutePolicy::open_fetch(false, vec!["example.com".into()]),
        limits: FetchLimits {
            max_request_body_bytes: 64 << 10,
            max_output_events: 1024,
            max_spool_bytes: 4 << 20,
            max_encoded_result_frame: 1 << 20,
            max_encoded_prepared_input: 1 << 20,
        },
    }
}
fn policy() -> InvocationPolicy {
    InvocationPolicy {
        admissions: vec![
            Admission::evaluator(compute::EVALUATOR.into()),
            Admission::Fetch {
                admission: fetch_admission(),
            },
        ],
        limits: Limits {
            max_upload_bytes: 1 << 20,
            max_output_bytes: 1 << 20,
            max_steps: 1024,
            execution_timeout_ms: 90_000,
        },
    }
}
fn fetch_mut(policy: &mut InvocationPolicy) -> &mut FetchAdmission {
    let Admission::Fetch { admission } = &mut policy.admissions[1] else {
        unreachable!()
    };
    admission
}

#[test]
fn every_policy_term_changes_the_committed_identity() {
    let base = policy();
    let id = base.content_id().unwrap();
    let changes: &[fn(&mut InvocationPolicy)] = &[
        |p| p.limits.max_upload_bytes += 1,
        |p| p.limits.max_output_bytes += 1,
        |p| p.limits.max_steps += 1,
        |p| p.limits.execution_timeout_ms += 1,
        |p| p.admissions.remove(0).validate().unwrap(),
        |p| p.admissions[0] = Admission::evaluator("another/evaluator-1".into()),
        |p| fetch_mut(p).route = FetchRoutePolicy::open_fetch(true, vec!["example.com".into()]),
        |p| fetch_mut(p).route = FetchRoutePolicy::open_fetch(false, vec!["example.net".into()]),
        |p| fetch_mut(p).route = FetchRoutePolicy::sealed_route("http", "fetch").unwrap(),
        |p| fetch_mut(p).limits.max_request_body_bytes += 1,
        |p| fetch_mut(p).limits.max_output_events += 1,
        |p| fetch_mut(p).limits.max_spool_bytes += 1,
        |p| fetch_mut(p).limits.max_encoded_result_frame += 1,
        |p| fetch_mut(p).limits.max_encoded_prepared_input += 1,
        |p| fetch_mut(p).contract = FetchContract::new("http-0.0.2", "driver").unwrap(),
        |p| fetch_mut(p).contract = FetchContract::new("http-0.0.2", "another-driver").unwrap(),
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut changed = base.clone();
        change(&mut changed);
        assert_ne!(
            changed.content_id().unwrap(),
            id,
            "unbound policy field {index}"
        );
        let bytes = changed.canonical_bytes().unwrap();
        assert_eq!(
            InvocationPolicy::from_canonical_bytes(&bytes).unwrap(),
            changed
        );
        let mut prepared = prepared("https://example.com/", false, Retention::Ephemeral);
        let original_policy = prepared.policy_digest();
        prepared.application_policy = JsonBytes(bytes);
        assert_ne!(prepared.policy_digest(), original_policy);
    }
    let contract = |adaptor: &str, driver: &str| FetchContract::new(adaptor, driver).unwrap();
    let mut base = policy();
    fetch_mut(&mut base).contract = contract("adapter-1", "driver-1");
    let expected = base.content_id().unwrap();
    for (adaptor, driver) in [("adapter-2", "driver-1"), ("adapter-1", "driver-2")] {
        let mut altered = base.clone();
        fetch_mut(&mut altered).contract = contract(adaptor, driver);
        assert_ne!(altered.content_id().unwrap(), expected);
    }
}

#[test]
fn policy_is_bounded_canonical_and_has_no_compile_budget() {
    let p = policy();
    let bytes = p.canonical_bytes().unwrap();
    assert_eq!(
        p.content_id().unwrap().to_string(),
        "d3bdf526071546750f67db6a0ae30ea2e35d0a41ebd9ae59f7434d5d7a060004"
    );
    assert_eq!(InvocationPolicy::from_canonical_bytes(&bytes).unwrap(), p);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(InvocationPolicy::from_canonical_bytes(&trailing).is_err());
    assert!(
        InvocationPolicy::from_canonical_bytes(&vec![0; policy::MAX_POLICY_BYTES + 1]).is_err()
    );
    let mut empty = p.clone();
    empty.admissions.clear();
    assert!(empty.canonical_bytes().is_err());
    let mut duplicate = p.clone();
    duplicate.admissions.push(duplicate.admissions[0].clone());
    assert!(duplicate.canonical_bytes().is_err());
    for zero in 0..4 {
        let mut p = p.clone();
        match zero {
            0 => p.limits.max_upload_bytes = 0,
            1 => p.limits.max_output_bytes = 0,
            2 => p.limits.max_steps = 0,
            _ => p.limits.execution_timeout_ms = 0,
        }
        assert!(p.canonical_bytes().is_err());
    }
    let mut json = serde_json::to_value(&p).unwrap();
    json["limits"]["compile_timeout_ms"] = 120000.into();
    assert!(serde_json::from_value::<InvocationPolicy>(json).is_err());
}

#[test]
fn fetch_route_bytes_keep_the_existing_vectors() {
    let sealed = FetchRoutePolicy::sealed_route("openai", "responses").unwrap();
    let hex = |bytes: Vec<u8>| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(sealed.canonical_body_bytes()),
        "83782168656c6c61732e776f726b2e66657463682d726f7574652e7365616c65642e7631666f70656e616969726573706f6e736573"
    );
    let open = FetchRoutePolicy::open_fetch(
        true,
        vec![" API.OpenAI.com ".into(), "api.openai.com".into()],
    );
    assert_eq!(
        hex(open.canonical_body_bytes()),
        "83781f68656c6c61732e776f726b2e66657463682d726f7574652e6f70656e2e763101816e6170692e6f70656e61692e636f6d"
    );
    assert_eq!(
        FetchRoutePolicy::from_canonical_body_bytes(&open.canonical_body_bytes()).unwrap(),
        open
    );
}

fn caller() -> hellas_auth::PublicKey {
    ProducerSigningKey::from_secret_bytes([9; 32])
        .unwrap()
        .public_key()
}
fn runner() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([17; 32]).unwrap()
}
fn prepared(url: &str, pinned: bool, retention: Retention) -> PreparedInvocation {
    prepared_for(FetchContract::http().unwrap(), url, pinned, retention)
}
fn prepared_for(
    contract: FetchContract,
    url: &str,
    pinned: bool,
    retention: Retention,
) -> PreparedInvocation {
    let key = ProducerSigningKey::from_secret_bytes([9; 32]).unwrap();
    let request = hellas_fetch::http::HttpFetchRequest {
        url: url.into(),
        method: "GET".into(),
        headers: vec![],
        body_base64: String::new(),
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: if pinned {
                vec!["11".repeat(32)]
            } else {
                vec![]
            },
        }),
        max_response_bytes: 64,
    };
    let events = crate::fetch::build_input_events_with_retention(
        crate::fetch::FetchTarget::Generic,
        "http",
        "fetch",
        &serde_json::to_vec(&request).unwrap(),
        contract.manifest_id(),
        Assurance::ProducerSigned,
        &key,
        retention,
    )
    .unwrap();
    fetch::prepare(
        &events,
        &contract,
        runner().public_key(),
        policy().canonical_bytes().unwrap(),
        [7; 32],
    )
    .unwrap()
}

#[test]
fn fetch_invocation_preserves_the_signed_request_and_enforces_egress() {
    let output_bytes = policy().limits.max_output_bytes;
    let p = prepared("https://example.com/", true, Retention::Ephemeral);
    let mut admission = fetch_admission();
    let input = fetch::validate_input(&p, &admission, output_bytes, &caller())
        .unwrap()
        .input;
    assert_eq!(input.retention, Retention::Ephemeral);
    assert_eq!(
        Admission::Fetch {
            admission: admission.clone()
        }
        .retention(),
        Retention::Ephemeral
    );
    assert_eq!(input.caller_key, caller());
    assert_eq!(p.request.runner_public_key, runner().public_key());
    assert_ne!(input.caller_key, p.request.runner_public_key);
    let output = output::InvocationOutput {
        outcome: output::Outcome::Succeeded,
        artifacts: vec![],
        metadata: JsonBytes(vec![]),
    };
    let events = output.sign(&p.request, &runner(), 64).unwrap();
    output::verify(
        &p.request,
        &runner().public_key(),
        &events,
        MAX_INVOCATION_BYTES,
    )
    .unwrap();
    assert!(output::verify(&p.request, &caller(), &events, MAX_INVOCATION_BYTES).is_err());
    let events: Vec<crate::InputEventEnvelope> =
        crate::protocol::value::decode_canonical_dag_cbor(p.input.artifacts[0].bytes.as_bytes())
            .unwrap();
    assert_eq!(input, crate::fetch::verify_input_events(&events).unwrap());
    admission.route = FetchRoutePolicy::open_fetch(true, vec!["example.com".into()]);
    fetch::validate_input(&p, &admission, output_bytes, &caller()).unwrap();
    assert!(
        fetch::validate_input(
            &prepared("https://example.net/", true, Retention::Ephemeral),
            &admission,
            output_bytes,
            &caller()
        )
        .is_err()
    );
    assert!(
        fetch::validate_input(
            &prepared("https://example.com/", false, Retention::Ephemeral),
            &admission,
            output_bytes,
            &caller()
        )
        .is_err()
    );
    admission.route = FetchRoutePolicy::sealed_route("http", "another-method").unwrap();
    assert!(fetch::validate_input(&p, &admission, output_bytes, &caller()).is_err());
}

#[test]
fn fetch_resource_boundaries_refuse_before_execution() {
    let output_bytes = policy().limits.max_output_bytes;
    let p = prepared("https://example.com/", false, Retention::Ephemeral);
    let mut admission = fetch_admission();
    let bytes = fetch::validate_input(&p, &admission, output_bytes, &caller())
        .unwrap()
        .input
        .body
        .0
        .len() as u32;
    admission.limits.max_request_body_bytes = bytes;
    fetch::validate_input(&p, &admission, output_bytes, &caller()).unwrap();
    admission.limits.max_request_body_bytes = bytes - 1;
    assert!(fetch::validate_input(&p, &admission, output_bytes, &caller()).is_err());
    admission.limits.max_request_body_bytes = bytes;
    admission.limits.max_encoded_prepared_input = p.canonical_bytes().unwrap().len() as u32;
    fetch::validate_input(&p, &admission, output_bytes, &caller()).unwrap();
    admission.limits.max_encoded_prepared_input -= 1;
    assert!(fetch::validate_input(&p, &admission, output_bytes, &caller()).is_err());
    admission = fetch_admission();
    let needed = fetch::http_event_bytes(64, admission.limits.max_output_events)
        + fetch::HTTP_TERMINAL_BYTES;
    fetch::validate_input(&p, &admission, needed, &caller()).unwrap();
    assert!(fetch::validate_input(&p, &admission, needed - 1, &caller()).is_err());
}

#[test]
fn fetch_inner_signature_and_outer_identity_are_both_required() {
    let output_bytes = policy().limits.max_output_bytes;
    let p = prepared("https://example.com/", false, Retention::Ephemeral);
    let admission = fetch_admission();
    let wrong_client = ProducerSigningKey::from_secret_bytes([10; 32])
        .unwrap()
        .public_key();
    assert!(fetch::validate_input(&p, &admission, output_bytes, &wrong_client).is_err());
    let mut assurance = p.clone();
    assurance.request.assurance = Assurance::AppleAppAttest;
    assert!(fetch::validate_input(&assurance, &admission, output_bytes, &caller()).is_err());
    let mut retention = p.clone();
    retention.request.retain = true;
    assert!(fetch::validate_input(&retention, &admission, output_bytes, &caller()).is_err());
    let mut forged = p.clone();
    let mut events: Vec<crate::InputEventEnvelope> =
        crate::protocol::value::decode_canonical_dag_cbor(
            forged.input.artifacts[0].bytes.as_bytes(),
        )
        .unwrap();
    let index = events
        .iter()
        .position(|event| event.event().body().kind() == "request.body")
        .unwrap();
    let original = &events[index];
    let commitment = original.event_commitment();
    let signed = crate::SignedInputEvent::from_parts(
        original.event().body().clone(),
        *events[0].event().signature(),
        *original.event().public_key(),
    )
    .unwrap();
    // Only the signature changes; payload hashes and the complete chain remain
    // valid, so chain checks cannot conceal a missing signature verification.
    let payload = original.payload().to_vec();
    events[index] = crate::InputEventEnvelope::new(signed, payload).unwrap();
    assert_eq!(events[index].event_commitment(), commitment);
    forged.input.artifacts[0].bytes = JsonBytes(encode(&events).unwrap());
    forged.request.input = forged.input.content_id().unwrap();
    forged.validate().unwrap();
    assert!(fetch::validate_input(&forged, &admission, output_bytes, &caller()).is_err());
    let mut role = p.clone();
    role.input.artifacts[0].name = "another-role".into();
    role.request.input = role.input.content_id().unwrap();
    assert!(fetch::validate_input(&role, &admission, output_bytes, &caller()).is_err());
    let mut contract = p.clone();
    contract.input.parameters = JsonBytes(
        fetch::Parameters {
            contract: FetchContract::new("another-adaptor", "driver").unwrap(),
        }
        .canonical_bytes()
        .unwrap(),
    );
    contract.request.input = contract.input.content_id().unwrap();
    assert!(fetch::validate_input(&contract, &admission, output_bytes, &caller()).is_err());
}

#[test]
fn retained_fetch_is_refused_even_when_inner_and_outer_requests_agree() {
    let output_bytes = policy().limits.max_output_bytes;
    let mut p = prepared("https://example.com/", false, Retention::Ephemeral);
    let admission = fetch_admission();
    let input = fetch::validate_input(&p, &admission, output_bytes, &caller())
        .unwrap()
        .input;
    let key = ProducerSigningKey::from_secret_bytes([9; 32]).unwrap();
    let events = crate::fetch::build_input_events_with_retention(
        crate::fetch::FetchTarget::Generic,
        "http",
        "fetch",
        input.body.as_bytes(),
        admission.contract.manifest_id(),
        Assurance::ProducerSigned,
        &key,
        Retention::Retain,
    )
    .unwrap();
    assert!(
        fetch::prepare(
            &events,
            &admission.contract,
            runner().public_key(),
            p.application_policy.0.clone(),
            [8; 32]
        )
        .is_err()
    );
    p.input.artifacts[0].bytes = JsonBytes(encode(&events).unwrap());
    p.request.input = p.input.content_id().unwrap();
    p.request.retain = true;
    p.validate().unwrap();
    assert!(
        fetch::validate_input(&p, &admission, output_bytes, &caller())
            .unwrap_err()
            .to_string()
            .contains("ephemeral")
    );
}

fn compute_prepared(policy: &InvocationPolicy, plan: &compute::Plan) -> PreparedInvocation {
    let manifest = compute::Environment {
        sources: vec![crate::ContentRef::for_bytes(b"program")],
        model: Default::default(),
    }
    .manifest(crate::protocol::invocation::compute::EVALUATOR)
    .unwrap();
    let input = InvocationInput {
        parameters: JsonBytes(plan.canonical_bytes().unwrap()),
        artifacts: vec![],
    };
    PreparedInvocation::new(
        InvocationRequest {
            execution_environment: manifest.content_id(),
            input: input.content_id().unwrap(),
            runner_public_key: runner().public_key(),
            nonce: [31; 32],
            assurance: Assurance::ProducerSigned,
            retain: true,
        },
        &manifest,
        input,
        policy.canonical_bytes().unwrap(),
    )
    .unwrap()
}
fn step_plan() -> compute::Plan {
    compute::Plan {
        calls: vec![],
        step: Some(compute::Step {
            entry: "next".into(),
            args: vec![],
            bind: vec![compute::Bind::Name("token".into())],
            stop: Some(compute::Stop {
                slot: "token".into(),
                any_of: vec![9],
            }),
            chunks: vec![compute::Chunk::tokens("token")],
            max_steps: 2,
        }),
        outputs: vec![],
    }
}
fn compute_result(values: &[u64], stop: compute::StopReason) -> output::InvocationOutput {
    output::InvocationOutput {
        outcome: output::Outcome::Succeeded,
        artifacts: vec![Artifact::new(
            "emitted",
            "catena.u64le.v1",
            values.iter().flat_map(|v| v.to_le_bytes()).collect(),
        )],
        metadata: JsonBytes(
            encode(&compute::RunMetadata {
                steps: values.len() as u64,
                stop: Some(stop),
            })
            .unwrap(),
        ),
    }
}
fn http_result(events: Vec<hellas_fetch::http::HttpResponseEvent>) -> output::InvocationOutput {
    let events: Vec<_> = events
        .into_iter()
        .map(|event| {
            crate::fetch::encode_fetch_event_payload(&crate::output::OutputEvent::Adaptor(
                crate::output::AdaptorEvent::Http(event),
            ))
            .unwrap()
        })
        .collect();
    let terminal = crate::fetch::encode_http_terminal(crate::output::HttpFraming::Length).unwrap();
    fetch::output(&events, &terminal).unwrap()
}
fn http_head() -> hellas_fetch::http::HttpResponseEvent {
    hellas_fetch::http::HttpResponseEvent::Head {
        dropped_non_ascii: false,
        status: 200,
        headers: vec![],
    }
}
fn http_body(bytes: &[u8]) -> hellas_fetch::http::HttpResponseEvent {
    use base64::Engine;
    hellas_fetch::http::HttpResponseEvent::Body {
        base64: base64::engine::general_purpose::STANDARD.encode(bytes),
    }
}

#[test]
fn application_admission_binds_owner_bytes_caller_and_staging_classification() {
    let p = policy();
    let mut prepared = prepared("https://example.com/", false, Retention::Ephemeral);
    let admitted = p.admit(&prepared, &caller()).unwrap();
    assert_eq!(admitted.capacity_domain, CapacityDomain::Fetch);
    assert_eq!(admitted.retention, Retention::Ephemeral);
    assert_eq!(admitted.max_spool_bytes, 4 << 20);
    assert_eq!(admitted.max_encoded_result_frame, 1 << 20);
    let staged = p.classify_manifest(prepared.manifest()).unwrap();
    assert!(admitted.fetch.is_some());
    assert_eq!(
        staged,
        AdmissionFacts {
            fetch: None,
            ..admitted
        }
    );
    assert!(p.admit(&prepared, &runner().public_key()).is_err());
    prepared.application_policy.0.push(0);
    assert!(p.admit(&prepared, &caller()).is_err());
    let mut approved = p.clone();
    approved.limits.max_upload_bytes += 1;
    prepared.application_policy = JsonBytes(approved.canonical_bytes().unwrap());
    assert!(p.admit(&prepared, &caller()).is_err());

    let compute = compute_prepared(&p, &step_plan());
    let facts = p.classify_manifest(compute.manifest()).unwrap();
    assert_eq!(facts.capacity_domain, CapacityDomain::Gpu);
    assert_eq!(facts.retention, Retention::Retain);
    let wrong = crate::ProgramManifest::new(
        crate::Application::new(compute::EVALUATOR, "another-adaptor").unwrap(),
        compute.manifest().root(),
        None,
    );
    assert!(p.classify_manifest(&wrong).is_err());
    let mut routes = p.clone();
    let mut other = fetch_admission();
    other.route = FetchRoutePolicy::open_fetch(false, vec!["example.net".into()]);
    routes
        .admissions
        .push(Admission::Fetch { admission: other });
    routes.validate().unwrap();
    assert_eq!(
        routes
            .candidates_for(&FetchContract::http().unwrap().manifest())
            .count(),
        2
    );
    let mut forged = p;
    forged.admissions = vec![Admission::evaluator(
        crate::protocol::fetch_contract::FETCH_EVALUATOR.into(),
    )];
    assert!(forged.classify_manifest(prepared.manifest()).is_err());
}

#[test]
fn compute_program_selection_binds_sources_and_weights_before_admission() {
    let environment = compute::Environment {
        sources: vec![crate::ContentRef::for_bytes(b"approved program")],
        model: crate::protocol::invocation::compute::Model::new(vec![compute::NamedAsset {
            name: "weights".into(),
            object: crate::ContentRef::for_bytes(b"approved weights"),
        }])
        .unwrap(),
    };
    let manifest = environment
        .manifest(crate::protocol::invocation::compute::EVALUATOR)
        .unwrap();
    let mut restricted = policy();
    restricted.admissions[0] = Admission::Compute(Match {
        evaluator: Some(compute::EVALUATOR.into()),
        program: Some(manifest.content_id()),
        ..Default::default()
    });
    assert_ne!(
        restricted.content_id().unwrap(),
        policy().content_id().unwrap()
    );
    let bytes = restricted.canonical_bytes().unwrap();
    assert_eq!(
        InvocationPolicy::from_canonical_bytes(&bytes).unwrap(),
        restricted
    );
    let json = serde_json::to_value(&restricted).unwrap();
    assert_eq!(
        json["admissions"][0]["program"],
        manifest.content_id().to_string()
    );
    assert_eq!(
        serde_json::from_value::<InvocationPolicy>(json.clone()).unwrap(),
        restricted
    );
    // Printable operator IDs must not become a second signed representation.
    assert!(
        InvocationPolicy::from_canonical_bytes(
            &encode(&("hellas.invocation.policy.v2", json)).unwrap()
        )
        .is_err()
    );
    let original = compute_prepared(&restricted, &step_plan());
    let prepare = |manifest: &crate::ProgramManifest, mut input: InvocationInput, retain| {
        // Different request data remains legal for the same program.
        input.artifacts.push(Artifact::new(
            "prompt",
            "catena.u64le.v1",
            7_u64.to_le_bytes().to_vec(),
        ));
        PreparedInvocation::new(
            InvocationRequest {
                execution_environment: manifest.content_id(),
                input: input.content_id().unwrap(),
                retain,
                ..original.request.clone()
            },
            manifest,
            input,
            bytes.clone(),
        )
        .unwrap()
    };
    // Paid requests retain results; grant requests may be ephemeral. Both use
    // the same program restriction at staging and at prepared-input admission.
    for retain in [true, false] {
        let good = prepare(&manifest, original.input.clone(), retain);
        restricted.classify_manifest(&manifest).unwrap();
        restricted.admit(&good, &caller()).unwrap();
        for change in [0, 1, 2] {
            let mut changed = environment.clone();
            match change {
                0 => changed.sources[0] = crate::ContentRef::for_bytes(b"other program"),
                1 => {
                    changed.model.assets[0].object = crate::ContentRef::for_bytes(b"other weights")
                }
                _ => {
                    let asset = changed.model.assets[0].object;
                    changed.model.assets[0].object =
                        crate::ContentRef::new(asset.id(), asset.bytes() + 1);
                }
            }
            let other = changed
                .manifest(crate::protocol::invocation::compute::EVALUATOR)
                .unwrap();
            let request = prepare(&other, original.input.clone(), retain);
            assert!(restricted.classify_manifest(&other).is_err());
            assert!(restricted.admit(&request, &caller()).is_err());
            // A caller cannot expand the owner policy in its request.
            let mut forged = request;
            forged.application_policy = JsonBytes(policy().canonical_bytes().unwrap());
            assert!(restricted.admit(&forged, &caller()).is_err());
            policy().classify_manifest(&other).unwrap();
        }
    }
}

#[test]
fn compute_program_selection_is_explicit_and_bounded() {
    let mut p = policy();
    let id = ContentId::hash(b"manifest");
    for ids in [
        vec![],
        vec![id, id],
        (0..=policy::MAX_COMPUTE_PROGRAMS * policy::MAX_ADMISSIONS)
            .map(|n| ContentId::hash(&n.to_le_bytes()))
            .collect(),
    ] {
        p.admissions = ids
            .into_iter()
            .map(|id| {
                Admission::Compute(Match {
                    program: Some(id),
                    ..Default::default()
                })
            })
            .collect();
        assert!(p.canonical_bytes().is_err());
    }
    // A full Flux variant inventory with the three real setup permissions fits the signed envelope.
    let app = crate::Application::new(compute::EVALUATOR, compute::ADAPTOR).unwrap();
    p.admissions = (0..policy::MAX_COMPUTE_PROGRAMS)
        .map(|n| {
            let manifest = crate::ProgramManifest::new(
                app.clone(),
                ContentId::hash(&n.to_le_bytes()),
                Some(id),
            );
            Admission::exact(
                &manifest,
                &["flux.setup-text", "flux.setup-denoise", "flux.setup-vae"],
            )
            .unwrap()
        })
        .collect();
    assert!(p.canonical_bytes().is_ok());
    let fetch = Admission::Fetch {
        admission: fetch_admission(),
    };
    p.admissions
        .extend(std::iter::repeat_n(fetch, policy::MAX_ADMISSIONS));
    assert!(
        p.validate()
            .unwrap_err()
            .to_string()
            .contains("bounded application admissions")
    );
    assert!(
        serde_json::from_str::<Admission>(r#"{"kind":"compute","programs":{"mode":"any"}}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<Admission>(r#"{"kind":"compute","rules":[{}]}"#).is_err());
    // Old policy bytes are never silently interpreted as unrestricted compute.
    assert!(
        InvocationPolicy::from_canonical_bytes(
            &encode(&("hellas.invocation.policy.v1", policy())).unwrap()
        )
        .is_err()
    );
}

#[test]
fn application_admission_checks_compute_bounds_without_content_acquisition() {
    let mut p = policy();
    p.limits.max_steps = 2;
    p.limits.max_output_bytes = 16;
    let plan = step_plan();
    let prepared = compute_prepared(&p, &plan);
    p.admit(&prepared, &caller()).unwrap();
    let mut grant = prepared.clone();
    grant.request.retain = false;
    p.admit(&grant, &caller()).unwrap();
    for mutate in [
        (|p: &mut compute::Plan| p.step.as_mut().unwrap().max_steps = 0) as fn(&mut compute::Plan),
        |p| p.step.as_mut().unwrap().max_steps = 3,
        |p| {
            p.outputs.push(compute::Declared {
                slot: "other".into(),
                kind: compute::OutputKind::Scalar(compute::ValueKind::Bool),
            })
        },
        |p| {
            p.outputs.push(compute::Declared {
                slot: "emitted".into(),
                kind: compute::OutputKind::Buffer { max_bytes: 0 },
            })
        },
        |p| {
            p.outputs.push(compute::Declared {
                slot: "other".into(),
                kind: compute::OutputKind::Scalar(compute::ValueKind::MemOwn),
            })
        },
    ] {
        let mut invalid = plan.clone();
        mutate(&mut invalid);
        assert!(p.admit(&compute_prepared(&p, &invalid), &caller()).is_err());
    }
}

#[test]
fn compute_plans_use_one_canonical_tag() {
    let mut without_step = step_plan();
    without_step.step = None;
    for plan in [step_plan(), without_step] {
        let bytes = plan.canonical_bytes().unwrap();
        assert_eq!(bytes, encode(&("hellas.compute.plan.v2", &plan)).unwrap());
        assert_eq!(compute::Plan::from_canonical_bytes(&bytes).unwrap(), plan);
        let old = encode(&("hellas.compute.plan.v1", &plan)).unwrap();
        assert!(compute::Plan::from_canonical_bytes(&old).is_err());
    }
}

#[test]
fn compute_chunk_bounds_cover_all_streams() {
    let mut p = policy();
    p.limits.max_output_bytes = 48;
    let mut plan = step_plan();
    let facts = p.admit(&compute_prepared(&p, &plan), &caller()).unwrap();
    let framing = 1 + MAX_ARTIFACTS as u64 + 1;
    assert_eq!(facts.max_output_events, 2 + framing);

    let step = plan.step.as_mut().unwrap();
    step.chunks.push(compute::Chunk {
        slot: "buffer".into(),
        len: Some("count".into()),
        name: "audio".into(),
        format: "audio.pcm_s16le.24k".into(),
        max_bytes: 16,
    });
    assert_eq!(plan.validate_bounds(&p.limits).unwrap(), 48);
    let facts = p.admit(&compute_prepared(&p, &plan), &caller()).unwrap();
    assert_eq!(facts.max_output_events, 2 * 2 + framing);
    p.limits.max_output_bytes -= 1;
    assert!(plan.validate_bounds(&p.limits).is_err());

    let mutations: &[fn(&mut compute::Step)] = &[
        |s| s.chunks[1].name = "emitted".into(),
        |s| s.chunks[1].name = "x".repeat(MAX_LABEL_BYTES + 1),
        |s| s.chunks[1].format.clear(),
        |s| s.chunks[1].max_bytes = 0,
        |s| s.chunks[1].max_bytes = output::MAX_CHUNK_BYTES as u64 + 1,
        |s| s.stop.as_mut().unwrap().slot = "other".into(),
        |s| s.chunks[0].format = "catena.bytes.v1".into(),
        |s| s.chunks[0].max_bytes = 7,
        |s| s.chunks[0].len = Some("count".into()),
    ];
    for mutate in mutations {
        let mut bad = plan.clone();
        mutate(bad.step.as_mut().unwrap());
        assert!(bad.validate_bounds(&policy().limits).is_err(), "{bad:?}");
    }
}

#[test]
fn compute_verifies_chunk_totals_against_the_observed_stop() {
    let mut plan = step_plan();
    let step = plan.step.as_mut().unwrap();
    step.chunks[0].name = "control".into();
    step.chunks.push(compute::Chunk {
        slot: "samples".into(),
        len: Some("n".into()),
        name: "pcm".into(),
        format: "audio".into(),
        max_bytes: 4,
    });
    let mut result = compute_result(&[9], compute::StopReason::Matched(9));
    result.artifacts[0].name = "control".into();
    // The data slot may be empty throughout the run.
    compute::validate_output(&plan, &result).unwrap();
    result
        .artifacts
        .push(Artifact::new("pcm", "audio", vec![0; 4]));
    compute::validate_output(&plan, &result).unwrap();
    for wrong in [
        Artifact::new("pcm", "audio", vec![0; 5]),
        Artifact::new("pcm", "audio", vec![]),
        Artifact::new("pcm", "wrong", vec![0]),
        Artifact::new("unknown", "audio", vec![0]),
    ] {
        result.artifacts[1] = wrong;
        assert!(compute::validate_output(&plan, &result).is_err());
    }
    result.artifacts.clear();
    assert!(compute::validate_output(&plan, &result).is_err());
    plan.step.as_mut().unwrap().stop = None;
    assert!(compute::validate_output(&plan, &result).is_err());
    result.metadata = JsonBytes(
        encode(&compute::RunMetadata {
            steps: 2,
            stop: Some(compute::StopReason::MaxSteps),
        })
        .unwrap(),
    );
    compute::validate_output(&plan, &result).unwrap();
}

#[test]
fn application_result_hook_checks_compute_stop_rule_and_exact_transcript_identity() {
    let p = policy();
    let prepared = compute_prepared(&p, &step_plan());
    let good = compute_result(&[7, 9], compute::StopReason::Matched(9));
    let events = good.sign(&prepared.request, &runner(), 8).unwrap();
    let verified = prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
    assert_eq!(verified.output, good);
    assert!(verified.output.is_success());
    assert_eq!(verified.output_id, good.content_id().unwrap());
    assert_eq!(verified.transcript_bytes, encode(&events).unwrap());
    assert_eq!(
        verified.transcript,
        crate::ContentRef::for_bytes(&verified.transcript_bytes)
    );
    assert_ne!(verified.transcript.id(), verified.output_id);
    for invalid in [
        compute_result(&[9, 7], compute::StopReason::MaxSteps),
        compute_result(&[7], compute::StopReason::MaxSteps),
        compute_result(&[7, 9], compute::StopReason::MaxSteps),
    ] {
        let events = invalid.sign(&prepared.request, &runner(), 8).unwrap();
        // These are authentic provider results; only application checking refuses them.
        output::verify(
            &prepared.request,
            &runner().public_key(),
            &events,
            MAX_INVOCATION_BYTES,
        )
        .unwrap();
        assert!(
            prepared
                .verify_output(&p, &caller(), &runner().public_key(), &events)
                .is_err()
        );
    }
}

#[test]
fn application_result_hook_authenticates_failed_outcomes_without_promoting_them() {
    let p = policy();
    let prepared = compute_prepared(&p, &step_plan());
    let failed = output::InvocationOutput {
        outcome: output::Outcome::Failed(output::FailureReason::Compilation),
        artifacts: vec![],
        metadata: JsonBytes(vec![]),
    };
    let events = failed.sign(&prepared.request, &runner(), 8).unwrap();
    let verified = prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
    assert!(!verified.output.is_success());
    assert_eq!(verified.output.outcome, failed.outcome);
    assert!(compute::validate_output(&step_plan(), &verified.output).is_err());
    assert!(
        prepared
            .verify_output(&p, &caller(), &caller(), &events)
            .is_err()
    );
    let mut other = prepared;
    other.request.nonce[0] ^= 1;
    assert!(
        other
            .verify_output(&p, &caller(), &runner().public_key(), &events)
            .is_err()
    );
}

#[test]
fn application_result_hook_preserves_http_payloads_and_checks_response_shapes() {
    let p = policy();
    let prepared = prepared("https://example.com/", false, Retention::Ephemeral);
    let good = http_result(vec![http_head(), http_body(b"hello")]);
    let events = good.sign(&prepared.request, &runner(), 64).unwrap();
    let verified = prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
    assert!(verified.output.is_success());
    let decoded = fetch::decode_output(&verified.output, &runner().public_key()).unwrap();
    let payloads = decoded.output_event_payloads();
    assert_eq!(
        payloads.0[1],
        crate::fetch::encode_fetch_event_payload(&crate::output::OutputEvent::Adaptor(
            crate::output::AdaptorEvent::Http(http_body(b"hello"))
        ))
        .unwrap()
    );
    for invalid in [
        http_result(vec![hellas_fetch::http::HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![("anthropic-organization-id".into(), "test".into())],
        }]),
        http_result(vec![http_body(b"hello")]),
        http_result(vec![http_head(), http_head()]),
        http_result(vec![http_head(), http_body(&[1; 65])]),
    ] {
        let events = invalid.sign(&prepared.request, &runner(), 64).unwrap();
        output::verify(
            &prepared.request,
            &runner().public_key(),
            &events,
            MAX_INVOCATION_BYTES,
        )
        .unwrap();
        assert!(
            prepared
                .verify_output(&p, &caller(), &runner().public_key(), &events)
                .is_err()
        );
    }
}

/// A request that two Fetch admissions both match is ambiguous and refused;
/// one that matches exactly one is bounded by that one alone.
#[test]
fn a_fetch_result_is_bounded_by_the_one_admission_it_matches() {
    let base = prepared("https://example.com/", false, Retention::Ephemeral);
    let output = http_result(vec![http_head(), http_body(b"hello")]);
    let events = output.sign(&base.request, &runner(), 64).unwrap();
    let mut other = fetch_admission();
    other.limits.max_spool_bytes -= 1;
    let mut p = policy();
    p.admissions = vec![
        Admission::Fetch {
            admission: fetch_admission(),
        },
        Admission::Fetch { admission: other },
    ];
    let mut prepared = base;
    prepared.application_policy = JsonBytes(p.canonical_bytes().unwrap());
    assert!(p.admit(&prepared, &caller()).is_err());
    assert!(
        prepared
            .verify_output(&p, &caller(), &runner().public_key(), &events)
            .is_err()
    );
    let mut wrong_host = fetch_admission();
    wrong_host.route = FetchRoutePolicy::open_fetch(false, vec!["example.net".into()]);
    p.admissions = vec![
        Admission::Fetch {
            admission: wrong_host,
        },
        Admission::Fetch {
            admission: fetch_admission(),
        },
    ];
    prepared.application_policy = JsonBytes(p.canonical_bytes().unwrap());
    p.admit(&prepared, &caller()).unwrap();
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
}

#[test]
fn failed_application_prefixes_still_obey_owner_byte_and_event_bounds() {
    let mut p = policy();
    p.limits.max_output_bytes = 8;
    let mut plan = step_plan();
    plan.step.as_mut().unwrap().max_steps = 1;
    let prepared_compute = compute_prepared(&p, &plan);
    for bytes in [8, 9] {
        let failed = output::InvocationOutput {
            outcome: output::Outcome::Failed(output::FailureReason::Execution),
            artifacts: vec![Artifact::new("emitted", "catena.u64le.v1", vec![1; bytes])],
            metadata: JsonBytes(vec![]),
        };
        let events = failed
            .sign(&prepared_compute.request, &runner(), 64)
            .unwrap();
        assert_eq!(
            prepared_compute
                .verify_output(&p, &caller(), &runner().public_key(), &events)
                .is_ok(),
            bytes == 8
        );
    }
    p.limits.max_output_bytes = 1 << 16;
    let mut prepared = prepared("https://example.com/", false, Retention::Ephemeral);
    prepared.application_policy = JsonBytes(p.canonical_bytes().unwrap());
    let payload =
        crate::fetch::encode_fetch_event_payload(&crate::output::OutputEvent::TextDelta {
            index: 0,
            delta: "x".repeat(p.limits.max_output_bytes as usize),
            channel: crate::output::TextChannel::Output,
        })
        .unwrap();
    let overbudget = output::InvocationOutput {
        outcome: output::Outcome::Failed(output::FailureReason::Execution),
        artifacts: vec![Artifact::new(
            fetch::RESPONSE_EVENTS,
            fetch::RESPONSE_EVENTS_FORMAT,
            fetch::frame_event(&payload).unwrap(),
        )],
        metadata: JsonBytes(vec![]),
    };
    let events = overbudget.sign(&prepared.request, &runner(), 64).unwrap();
    assert!(
        prepared
            .verify_output(&p, &caller(), &runner().public_key(), &events)
            .is_err()
    );
    let good = http_result(vec![http_head(), http_body(b"h"), http_body(b"i")]);
    let decoded = fetch::decode_output(&good, &runner().public_key()).unwrap();
    let prefix_bytes = decoded
        .output_event_payloads()
        .0
        .iter()
        .map(|payload| payload.len() as u64)
        .sum::<u64>();
    let mut failed = good;
    failed.outcome = output::Outcome::Failed(output::FailureReason::Execution);
    failed.metadata = JsonBytes(vec![]);
    let events = failed.sign(&prepared.request, &runner(), 64).unwrap();
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
    let admission = fetch_mut(&mut p);
    fetch::validate_failed_output(&prepared, admission, None, prefix_bytes, &failed).unwrap();
    assert!(
        fetch::validate_failed_output(&prepared, admission, None, prefix_bytes - 1, &failed)
            .is_err()
    );
    admission.limits.max_output_events = 3;
    prepared.application_policy = JsonBytes(p.canonical_bytes().unwrap());
    assert!(
        prepared
            .verify_output(&p, &caller(), &runner().public_key(), &events)
            .is_err()
    );
    // Ending mid-event is a normal failure prefix and remains authentic, bounded data.
    failed.artifacts[0].bytes.0.truncate(5);
    let events = failed.sign(&prepared.request, &runner(), 64).unwrap();
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
}

#[test]
fn signed_framing_and_the_outcome_distinguish_a_complete_body_from_a_cut() {
    use hellas_fetch::http::{HttpBodyEnd, HttpFraming, HttpResponseEvent};
    let policy = policy();
    let input = prepared("https://example.com/", false, Retention::Ephemeral);
    let verify = |output: &output::InvocationOutput| {
        let signed = output.sign(&input.request, &runner(), 64).unwrap();
        input.verify_output(&policy, &caller(), &runner().public_key(), &signed)
    };
    let mut result = http_result(vec![http_head(), http_body(b"hi")]);
    let verified = verify(&result).unwrap();
    assert_eq!(
        fetch::http_body_end(&verified.output).unwrap(),
        HttpBodyEnd::Complete(HttpFraming::Length)
    );
    for field in ["content-length", "transfer-encoding"] {
        let head = HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![(field.into(), "2".into())],
        };
        let mut invalid = http_result(vec![head, http_body(b"hi")]);
        assert!(verify(&invalid).is_err());
        invalid.outcome = output::Outcome::Failed(output::FailureReason::Execution);
        invalid.metadata = JsonBytes(vec![]);
        assert!(verify(&invalid).is_err());
    }
    result.outcome = output::Outcome::Failed(output::FailureReason::CallerLimit);
    result.metadata = JsonBytes(vec![]);
    let cut = verify(&result).unwrap();
    assert_eq!(fetch::http_body_end(&cut.output).unwrap(), HttpBodyEnd::Cut);
    assert!(fetch::decode_output(&cut.output, &runner().public_key()).is_err());
}

#[test]
fn signed_null_body_and_interim_heads_obey_http_semantics() {
    use hellas_fetch::http::HttpResponseEvent;
    let policy = policy();
    let input = prepared("https://example.com/", false, Retention::Ephemeral);
    for status in [101, 103, 204, 205, 304] {
        let head = HttpResponseEvent::Head {
            status,
            headers: vec![],
            dropped_non_ascii: false,
        };
        for (has_body, events) in [
            (false, vec![head.clone()]),
            (true, vec![head, http_body(b"x")]),
        ] {
            let output = http_result(events);
            let signed = output.sign(&input.request, &runner(), 64).unwrap();
            let ok = input
                .verify_output(&policy, &caller(), &runner().public_key(), &signed)
                .is_ok();
            assert_eq!(
                ok,
                status >= 200 && !has_body,
                "status {status}, body {has_body}"
            );
        }
    }
}

#[test]
fn signed_failure_preserves_complete_http_events_at_each_partial_frame_boundary() {
    use hellas_fetch::http::HttpResponseEvent;
    let p = policy();
    let input = prepared("https://example.com/", false, Retention::Ephemeral);
    let head = HttpResponseEvent::Head {
        dropped_non_ascii: false,
        status: 429,
        headers: vec![],
    };
    for tail in [&[0][..], &[0, 0], &[0, 0, 0], &[0, 0, 0, 20, 0x11]] {
        let mut cut = http_result(vec![head.clone()]);
        cut.outcome = output::Outcome::Failed(output::FailureReason::CallerLimit);
        cut.metadata = JsonBytes(vec![]);
        cut.artifacts[0].bytes.0.extend_from_slice(tail);
        let signed = cut.sign(&input.request, &runner(), 64).unwrap();
        let result = input
            .verify_output(&p, &caller(), &runner().public_key(), &signed)
            .unwrap();
        assert_eq!(
            fetch::http_events(&result.output)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&head)
        );
    }
}

#[test]
fn public_application_hooks_enforce_encoded_input_frame_spool_and_event_bounds() {
    let base = prepared("https://example.com/", false, Retention::Ephemeral);
    let result = http_result(vec![http_head(), http_body(b"h"), http_body(b"i")]);
    let events = result.sign(&base.request, &runner(), 64).unwrap();
    for mutate in [
        (|p: &mut InvocationPolicy| fetch_mut(p).limits.max_encoded_result_frame = 1)
            as fn(&mut InvocationPolicy),
        |p| fetch_mut(p).limits.max_spool_bytes = 1,
        |p| fetch_mut(p).limits.max_output_events = 3,
    ] {
        let mut p = policy();
        mutate(&mut p);
        let mut prepared = base.clone();
        prepared.application_policy = JsonBytes(p.canonical_bytes().unwrap());
        p.admit(&prepared, &caller()).unwrap();
        assert!(
            prepared
                .verify_output(&p, &caller(), &runner().public_key(), &events)
                .is_err()
        );
    }
    let mut p = policy();
    fetch_mut(&mut p).limits.max_encoded_prepared_input = 1;
    let mut prepared = base;
    prepared.application_policy = JsonBytes(p.canonical_bytes().unwrap());
    assert!(p.admit(&prepared, &caller()).is_err());
}

#[test]
fn compute_derived_reservation_covers_actual_signed_framing_and_retained_events() {
    let mut p = policy();
    p.admissions.truncate(1);
    p.limits.max_steps = 1;
    for bytes in [1, 23, 24, 255, 256, 65535, 65536, 65537, 1 << 20] {
        p.limits.max_output_bytes = bytes as u64;
        let plan = compute::Plan {
            calls: vec![],
            step: None,
            outputs: vec![compute::Declared {
                slot: "x".repeat(256),
                kind: compute::OutputKind::Buffer {
                    max_bytes: bytes as u64,
                },
            }],
        };
        let mut prepared = compute_prepared(&p, &plan);
        prepared.request.retain = false;
        let facts = p.admit(&prepared, &caller()).unwrap();
        let result = output::InvocationOutput {
            outcome: output::Outcome::Succeeded,
            artifacts: vec![Artifact::new(
                "x".repeat(256),
                "catena.bytes.v1",
                vec![255; bytes],
            )],
            metadata: JsonBytes(
                encode(&compute::RunMetadata {
                    steps: 0,
                    stop: None,
                })
                .unwrap(),
            ),
        };
        let events = result
            .sign(&prepared.request, &runner(), output::MAX_CHUNK_BYTES)
            .unwrap();
        let payload: u64 = events
            .iter()
            .map(|event| event.payload().len() as u64)
            .sum();
        assert!(payload <= facts.max_transcript_payload_bytes);
        assert!(encode(&events).unwrap().len() as u64 <= facts.max_spool_bytes);
        let mut grant_ram = 0u64;
        for event in &events {
            let charge = event.payload().len() as u64 * 2 + 1024;
            grant_ram += charge;
            assert!(charge <= u64::from(facts.max_encoded_result_frame));
            assert!(encode(event).unwrap().len() <= facts.max_encoded_result_frame as usize);
        }
        assert!(grant_ram <= facts.max_spool_bytes);
        let verified = prepared
            .verify_output(&p, &caller(), &runner().public_key(), &events)
            .unwrap();
        assert!(verified.output.is_success());
    }

    // The v1 artifact maximum includes empty outputs and full-length labels.
    p.limits.max_output_bytes = 1;
    let outputs: Vec<_> = (0..MAX_ARTIFACTS)
        .map(|i| compute::Declared {
            slot: format!("{}{:02}", "x".repeat(254), i),
            kind: compute::OutputKind::Buffer { max_bytes: 0 },
        })
        .collect();
    let plan = compute::Plan {
        calls: vec![],
        step: None,
        outputs,
    };
    let prepared = compute_prepared(&p, &plan);
    let mut result = output::InvocationOutput {
        outcome: output::Outcome::Failed(output::FailureReason::Execution),
        artifacts: plan
            .outputs
            .iter()
            .map(|d| Artifact::new(&d.slot, "x".repeat(256), vec![]))
            .collect(),
        metadata: JsonBytes(vec![]),
    };
    let events = result
        .sign(&prepared.request, &runner(), output::MAX_CHUNK_BYTES)
        .unwrap();
    assert_eq!(events.len(), MAX_ARTIFACTS + 1);
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
    result.outcome = output::Outcome::Succeeded;
    result.metadata = JsonBytes(
        encode(&compute::RunMetadata {
            steps: 0,
            stop: None,
        })
        .unwrap(),
    );
    for artifact in &mut result.artifacts {
        artifact.format = "catena.bytes.v1".into();
    }
    let events = result
        .sign(&prepared.request, &runner(), output::MAX_CHUNK_BYTES)
        .unwrap();
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();

    p.limits.max_steps = 1000;
    p.limits.max_output_bytes = 8000;
    let mut plan = step_plan();
    plan.step.as_mut().unwrap().max_steps = 1000;
    let prepared = compute_prepared(&p, &plan);
    let result = compute_result(&vec![7; 1000], compute::StopReason::MaxSteps);
    let events = result.sign(&prepared.request, &runner(), 8).unwrap();
    assert_eq!(events.len(), 1001);
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &events)
        .unwrap();
}

#[test]
fn compute_event_cap_refuses_excessive_fragmentation_within_the_raw_byte_allowance() {
    let mut p = policy();
    p.admissions.truncate(1);
    p.limits.max_steps = 1;
    p.limits.max_output_bytes = 8192;
    let plan = compute::Plan {
        calls: vec![],
        step: None,
        outputs: vec![compute::Declared {
            slot: "buffer".into(),
            kind: compute::OutputKind::Buffer { max_bytes: 8192 },
        }],
    };
    let prepared = compute_prepared(&p, &plan);
    let result = output::InvocationOutput {
        outcome: output::Outcome::Succeeded,
        artifacts: vec![Artifact::new("buffer", "catena.bytes.v1", vec![255; 8000])],
        metadata: JsonBytes(
            encode(&compute::RunMetadata {
                steps: 0,
                stop: None,
            })
            .unwrap(),
        ),
    };
    let facts = p.admit(&prepared, &caller()).unwrap();
    let ordinary = result
        .sign(&prepared.request, &runner(), output::MAX_CHUNK_BYTES)
        .unwrap();
    prepared
        .verify_output(&p, &caller(), &runner().public_key(), &ordinary)
        .unwrap();
    let fragmented = result.sign(&prepared.request, &runner(), 80).unwrap();
    assert!(fragmented.len() as u64 > facts.max_output_events);
    assert!((encode(&fragmented).unwrap().len() as u64) < facts.max_spool_bytes);
    let retained: usize = fragmented
        .iter()
        .map(|e| {
            e.retained_heap_bytes().unwrap() + 4 * std::mem::size_of::<crate::OutputEventEnvelope>()
        })
        .sum();
    assert!((retained as u64) < facts.max_spool_bytes);
    output::verify(
        &prepared.request,
        &runner().public_key(),
        &fragmented,
        facts.max_transcript_payload_bytes as usize,
    )
    .unwrap();
    assert!(
        prepared
            .verify_output(&p, &caller(), &runner().public_key(), &fragmented)
            .is_err()
    );
}

fn closure_manifest(root: &[u8]) -> crate::ProgramManifest {
    crate::ProgramManifest::new(
        crate::Application::new(compute::EVALUATOR, compute::ADAPTOR).unwrap(),
        crate::ContentId::hash(root),
        Some(compute::Model::default().content_id().unwrap()),
    )
}

#[test]
fn content_closure_opens_the_signed_root_and_returns_unique_exact_references() {
    let source = crate::ContentRef::for_bytes(b"program source");
    let weights = crate::ContentRef::new(crate::ContentId::from_bytes([55; 32]), 1 << 30);
    let environment = compute::Environment {
        sources: vec![source, source],
        model: crate::protocol::invocation::compute::Model::new(vec![
            compute::NamedAsset {
                name: "weights".into(),
                object: weights,
            },
            compute::NamedAsset {
                name: "alias".into(),
                object: weights,
            },
            compute::NamedAsset {
                name: "source".into(),
                object: source,
            },
        ])
        .unwrap(),
    };
    let bytes = environment.canonical_bytes().unwrap();
    assert_eq!(
        compute::Environment::from_canonical_bytes(&bytes).unwrap(),
        environment
    );
    let manifest = environment
        .manifest(crate::protocol::invocation::compute::EVALUATOR)
        .unwrap();
    let actual = policy().content_closure(&manifest, &bytes, None).unwrap();
    assert_eq!(actual.len(), 3);
    assert!(actual.contains(&crate::ContentRef::for_bytes(&bytes)));
    assert!(actual.contains(&source));
    assert!(actual.contains(&weights));
    assert!(
        actual
            .windows(2)
            .all(|objects| objects[0].id() < objects[1].id())
    );

    let mut other = environment;
    other.sources.clear();
    assert!(
        policy()
            .content_closure(&manifest, &other.canonical_bytes().unwrap(), None)
            .is_err()
    );
    let mut unapproved = policy();
    unapproved.admissions.remove(0);
    assert!(unapproved.content_closure(&manifest, &bytes, None).is_err());
    let fetch = FetchContract::http().unwrap().manifest();
    assert!(
        policy()
            .content_closure(&fetch, &[], None)
            .unwrap()
            .is_empty()
    );
    assert!(policy().content_closure(&fetch, &bytes, None).is_err());
}

#[test]
fn content_closure_refuses_conflicting_lengths_names_and_impossible_source_sizes() {
    let object = crate::ContentRef::for_bytes(b"source");
    let environment = compute::Environment {
        sources: vec![object],
        model: crate::protocol::invocation::compute::Model::new(vec![compute::NamedAsset {
            name: "asset".into(),
            object,
        }])
        .unwrap(),
    };
    let changes: &[fn(&mut compute::Environment)] = &[
        |e| {
            e.model.assets[0].object =
                crate::ContentRef::new(e.sources[0].id(), e.sources[0].bytes() + 1)
        },
        |e| e.model.assets.push(e.model.assets[0].clone()),
        |e| e.model.assets[0].name.clear(),
        |e| e.model.assets[0].name = "x".repeat(257),
        |e| {
            e.sources[0] = crate::ContentRef::new(e.sources[0].id(), compute::MAX_SOURCE_BYTES + 1);
            e.model.assets.clear();
        },
    ];
    for change in changes {
        let mut changed = environment.clone();
        change(&mut changed);
        let bytes = changed.canonical_bytes().unwrap();
        assert!(
            policy()
                .content_closure(&closure_manifest(&bytes), &bytes, None)
                .is_err()
        );
    }
}

#[test]
fn content_closure_bounds_reference_arrays_before_decoding_their_members() {
    let empty = compute::Environment {
        sources: vec![],
        model: Default::default(),
    }
    .canonical_bytes()
    .unwrap();
    for field in ["model", "sources"] {
        let mut bytes = empty.clone();
        let mut needle = encode(&field).unwrap();
        needle.push(0x80);
        let offset = bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap()
            + needle.len()
            - 1;
        let mut length = crate::DagCborEncoder::new();
        length.array((compute::MAX_ENVIRONMENT_REFERENCES + 1) as u64);
        let mut members = length.into_bytes();
        members.extend(std::iter::repeat_n(
            0,
            compute::MAX_ENVIRONMENT_REFERENCES + 1,
        ));
        bytes.splice(offset..offset + 1, members);
        assert!(bytes.len() <= compute::MAX_ENVIRONMENT_BYTES);
        let error = policy()
            .content_closure(&closure_manifest(&bytes), &bytes, None)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("too many compute content references"),
            "member decoding preceded the array bound: {error}"
        );
    }
    let bytes = vec![0; compute::MAX_ENVIRONMENT_BYTES + 1];
    let error = policy()
        .content_closure(&closure_manifest(&bytes), &bytes, None)
        .unwrap_err();
    assert!(error.to_string().contains("exceeds its byte budget"));
}

#[test]
fn content_closure_refuses_noncanonical_or_trailing_root_bytes_even_with_matching_hashes() {
    let root = compute::Environment {
        sources: vec![],
        model: Default::default(),
    }
    .canonical_bytes()
    .unwrap();
    let mut trailing = root.clone();
    trailing.push(0);
    assert!(
        policy()
            .content_closure(&closure_manifest(&trailing), &trailing, None)
            .is_err()
    );
    let mut noncanonical = vec![0x98, 2];
    noncanonical.extend_from_slice(&root[1..]);
    assert!(
        policy()
            .content_closure(&closure_manifest(&noncanonical), &noncanonical, None)
            .is_err()
    );
    let key = encode(&"model").unwrap();
    let fields = root
        .windows(key.len())
        .position(|bytes| bytes == key)
        .unwrap();
    let mut wrong_count = root.clone();
    assert_eq!(wrong_count[fields - 1], 0xa2);
    wrong_count[fields - 1] = 0xa3;
    assert!(
        policy()
            .content_closure(&closure_manifest(&wrong_count), &wrong_count, None)
            .is_err()
    );
    let mut reordered = root[..fields].to_vec();
    reordered.extend_from_slice(&encode(&"sources").unwrap());
    reordered.push(0x80);
    reordered.extend_from_slice(&key);
    reordered.push(0x80);
    assert!(
        policy()
            .content_closure(&closure_manifest(&reordered), &reordered, None)
            .is_err()
    );
}

#[test]
fn compute_evaluator_matches_locked_catena_revision() {
    let lock = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));
    let mut packages = lock
        .split("\n[[package]]\n")
        .filter(|package| package.lines().any(|line| line == "name = \"catena-lang\""));
    let package = packages.next().expect("catena-lang is locked");
    assert!(packages.next().is_none(), "multiple catena-lang revisions");
    let revision = package
        .lines()
        .find_map(|line| {
            line.strip_prefix(
                "source = \"git+https://github.com/hellas-ai/catena-lang.git?branch=master#",
            )
            .and_then(|source| source.strip_suffix('"'))
        })
        .expect("catena-lang is pinned to upstream master");
    assert_eq!(revision.len(), 40);
    assert!(revision.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        compute::EVALUATOR,
        format!("hellas/catena-{}", &revision[..12]),
        "compute evaluator must identify the locked Catena compiler"
    );
}

/// A requester sizes a text job's token budget to the terms: the step bound
/// is the largest step loop the plan bounds admit, by steps or output bytes.
#[test]
fn the_step_bound_is_the_largest_admitted_step_loop() {
    let mut limits = policy().limits;
    for (max_steps, max_output_bytes, bound) in [(1024, 1 << 20, 1024), (1024, 100, 12)] {
        limits.max_steps = max_steps;
        limits.max_output_bytes = max_output_bytes;
        assert_eq!(limits.step_bound(), bound);
        let mut plan = step_plan();
        plan.step.as_mut().unwrap().max_steps = bound;
        plan.validate_bounds(&limits).unwrap();
        plan.step.as_mut().unwrap().max_steps = bound + 1;
        assert!(plan.validate_bounds(&limits).is_err());
    }
}

#[test]
fn http_bounds_cover_raw_audio_headers_framing_and_retained_envelopes() {
    use crate::http_fetch::response_bounds;
    use crate::output::{AdaptorEvent, OutputEvent};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hellas_fetch::http::{
        HttpResponseEvent, MAX_HTTP_HEADERS_BYTES, MAX_HTTP_RESPONSE_BYTES,
        MAX_HTTP_RESPONSE_HEADERS,
    };
    let (limits, payload_limit) = response_bounds().unwrap();
    assert!(limits.max_spool_bytes <= MAX_INVOCATION_BYTES as u64);
    assert!(limits.max_output_events <= crate::fetch::MAX_FETCH_OUTPUT_EVENTS as u32);
    let mut headers = vec![("x".to_owned(), String::new()); MAX_HTTP_RESPONSE_HEADERS];
    headers[0].1 = "\\".repeat(MAX_HTTP_HEADERS_BYTES - MAX_HTTP_RESPONSE_HEADERS);
    hellas_fetch::http::check_headers(&headers, false).unwrap();
    let encode_event = |event| {
        crate::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(event)))
            .unwrap()
    };
    assert_eq!(
        encode_event(HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 599,
            headers: vec![(String::new(), String::new()); MAX_HTTP_RESPONSE_HEADERS]
        })
        .len() as u64,
        fetch::HTTP_HEAD_BYTES
    );
    assert_eq!(
        encode_event(HttpResponseEvent::Body {
            base64: String::new()
        })
        .len() as u64,
        fetch::HTTP_BODY_BYTES
    );
    assert_eq!(
        limits.http_response_cap(payload_limit),
        MAX_HTTP_RESPONSE_BYTES
    );
    assert!(limits.http_response_cap(payload_limit - 1) < MAX_HTTP_RESPONSE_BYTES);
    let mut payloads = vec![encode_event(HttpResponseEvent::Head {
        dropped_non_ascii: false,
        status: 200,
        headers,
    })];
    let raw = vec![255; MAX_HTTP_RESPONSE_BYTES as usize];
    // Odd boundaries exercise base64 padding and invocation chunk splitting.
    for bytes in raw.chunks(65537) {
        payloads.push(encode_event(HttpResponseEvent::Body {
            base64: STANDARD.encode(bytes),
        }));
    }
    assert!(payloads.iter().map(Vec::len).sum::<usize>() as u64 <= payload_limit);
    let terminal =
        crate::fetch::encode_http_terminal(crate::output::HttpFraming::ChunkedTerminator).unwrap();
    assert_eq!(terminal.len() as u64, fetch::HTTP_TERMINAL_BYTES);
    let output = fetch::output(&payloads, &terminal).unwrap();
    let prepared = prepared("https://example.com/", false, Retention::Ephemeral);
    let runner = runner();
    let mut stream =
        output::OutputStream::new(&prepared.request, &runner, limits.max_spool_bytes as usize)
            .unwrap();
    let mut offset = 0;
    for payload in &payloads {
        for bytes in fetch::frame_event(payload)
            .unwrap()
            .chunks(output::MAX_CHUNK_BYTES)
        {
            stream
                .push(
                    fetch::RESPONSE_EVENTS,
                    fetch::RESPONSE_EVENTS_FORMAT,
                    offset,
                    bytes,
                )
                .unwrap();
            offset += bytes.len() as u64;
        }
    }
    let (result, events) = stream
        .finish_or_fail(output, output::MAX_CHUNK_BYTES)
        .unwrap();
    assert!(result.is_success());
    assert!(encode(&events).unwrap().len() as u64 <= limits.max_spool_bytes);
    let retained: usize = events
        .iter()
        .map(|event| {
            event.retained_heap_bytes().unwrap()
                + 4 * std::mem::size_of::<crate::OutputEventEnvelope>()
        })
        .sum();
    assert!(retained as u64 <= limits.max_spool_bytes);
    for event in events {
        assert!(encode(&event).unwrap().len() <= limits.max_encoded_result_frame as usize);
    }
}

#[test]
fn setup_declarations_bind_exact_admitted_program_and_evaluator() {
    use std::collections::BTreeSet;
    let env = compute::Environment {
        sources: vec![],
        model: Default::default(),
    };
    let manifest = env.manifest(compute::EVALUATOR).unwrap();
    let mut p = policy();
    p.admissions = vec![Admission::exact(&manifest, &["weights.prep"]).unwrap()];
    let entries = BTreeSet::from(["weights.prep".to_owned()]);
    assert_eq!(p.admitted_setup(&manifest), Some(entries));
    assert!(p.admitted_setup(&env.manifest("other").unwrap()).is_none());
    let bytes = p.canonical_bytes().unwrap();
    assert_eq!(InvocationPolicy::from_canonical_bytes(&bytes).unwrap(), p);
    let Admission::Compute(rule) = &mut p.admissions[0] else {
        unreachable!()
    };
    rule.program = None;
    assert!(p.validate().is_err());
}

#[test]
fn repository_policy_is_rejected() {
    let old = serde_json::json!({"repos": ["org/model"]});
    assert!(serde_json::from_value::<Match>(old).is_err());
}

#[test]
fn model_identity_is_order_independent_and_binds_metadata_across_programs() {
    let file = |name: &str, data: &[u8]| compute::NamedAsset {
        name: name.into(),
        object: crate::ContentRef::for_bytes(data),
    };
    let weights = file("model.safetensors", b"weights");
    let config = file("tokenizer.json", b"vocabulary");
    let model = compute::Model::new(vec![config.clone(), weights.clone()]).unwrap();
    let id = model.content_id().unwrap();
    assert_eq!(
        model,
        compute::Model::from_canonical_bytes(&model.canonical_bytes().unwrap()).unwrap()
    );
    assert_eq!(
        id,
        compute::Model::new(vec![weights.clone(), config.clone()])
            .unwrap()
            .content_id()
            .unwrap()
    );
    assert!(compute::Model::new(vec![weights.clone(), weights.clone()]).is_err());
    let make = |source: &[u8], model| compute::Environment {
        sources: vec![crate::ContentRef::for_bytes(source)],
        model,
    };
    let first = make(b"program 1", model.clone());
    let second = make(b"program 2", model);
    let manifest = first.manifest(compute::EVALUATOR).unwrap();
    let variant = second.manifest("other-renderer").unwrap();
    assert_ne!(manifest.content_id(), variant.content_id());
    assert_eq!(manifest.model(), Some(id));
    assert_eq!(manifest.model(), variant.model());
    let changed =
        compute::Model::new(vec![weights, file("tokenizer.json", b"another vocabulary")]).unwrap();
    assert_ne!(changed.content_id().unwrap(), id);
    let forged = ProgramManifest::new(
        manifest.application().clone(),
        manifest.root(),
        Some(changed.content_id().unwrap()),
    );
    assert!(
        policy()
            .content_closure(&forged, &first.canonical_bytes().unwrap(), None)
            .is_err()
    );
}

/// One destination sold three ways: generic egress with no credential, and a
/// signed resource whose operations each replace their own header. Admission
/// matches exactly one operation and carries its authority to dispatch.
mod signed_resource_cutover {
    use super::*;
    use hellas_fetch::http::HttpFetchRequest;
    use hellas_fetch::profile::Profile;
    use hellas_fetch::resource::Operation;

    const ORIGIN: &str = "https://api.vendor.test";

    fn resource() -> hellas_fetch::HttpResource {
        let mut chat = Operation::profiled(
            "/v1/chat/completions",
            Profile::OpenaiChatV1 {
                max_output_tokens: 64,
            },
            4096,
        );
        chat.replace = vec!["authorization".into()];
        chat.models = Some(vec!["small".into()].into());
        let mut messages = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 32,
            },
            4096,
        );
        messages.replace = vec!["x-api-key".into()];
        let mut listing = Operation::profiled("/v1/models", Profile::OpenaiModelsListV1, 0);
        listing.replace = vec!["authorization".into()];
        let mut compat = Operation::plain("POST", "/compat/v1/{segment}", 4096, &["content-type"]);
        compat.replace = vec!["authorization".into()];
        let mut resource = hellas_fetch::HttpResource {
            origin: ORIGIN.into(),
            tls: Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            operations: vec![chat, messages, listing, compat],
        };
        for operation in &mut resource.operations {
            operation.max_response_bytes = 4096;
        }
        resource
    }

    fn credentialed() -> FetchAdmission {
        FetchAdmission {
            route: FetchRoutePolicy::sealed_route("http", "fetch").unwrap(),
            resource: Some(Box::new(fetch::SharedResource {
                resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"vendor")),
                terms: resource(),
            })),
            ..fetch_admission()
        }
    }

    fn generic() -> FetchAdmission {
        FetchAdmission {
            route: FetchRoutePolicy::open_fetch(false, vec!["api.vendor.test".into()]),
            ..fetch_admission()
        }
    }

    fn policy(admissions: Vec<FetchAdmission>) -> InvocationPolicy {
        InvocationPolicy {
            admissions: admissions
                .into_iter()
                .map(|admission| Admission::Fetch { admission })
                .collect(),
            ..super::policy()
        }
    }

    fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> HttpFetchRequest {
        use base64::Engine as _;
        HttpFetchRequest {
            url: format!("{ORIGIN}{path}"),
            method: method.into(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into()))
                .collect(),
            body_base64: base64::engine::general_purpose::STANDARD.encode(body),
            tls: Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            max_response_bytes: 4096,
        }
    }

    type SelectedTerms = (usize, Vec<String>, u64, Option<Profile>);
    fn admit(
        policy: &InvocationPolicy,
        request: &HttpFetchRequest,
    ) -> Result<Option<SelectedTerms>, CanonicalDecodeError> {
        let binding = credentialed().resource.unwrap();
        let operation = binding.terms.route(request).map_or(0, |(index, _)| index);
        let target = crate::fetch::FetchTarget::Resource {
            resource: binding.resource,
            operation,
        };
        admit_target(policy, request, target)
    }
    fn admit_target(
        policy: &InvocationPolicy,
        request: &HttpFetchRequest,
        target: crate::fetch::FetchTarget,
    ) -> Result<Option<SelectedTerms>, CanonicalDecodeError> {
        let key = ProducerSigningKey::from_secret_bytes([9; 32]).unwrap();
        let contract = FetchContract::http().unwrap();
        let events = crate::fetch::build_input_events_with_retention(
            target,
            "http",
            "fetch",
            &serde_json::to_vec(request).unwrap(),
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &key,
            Retention::Ephemeral,
        )
        .unwrap();
        let prepared = fetch::prepare(
            &events,
            &contract,
            runner().public_key(),
            policy.canonical_bytes().unwrap(),
            [7; 32],
        )
        .unwrap();
        let selection = policy.admit(&prepared, &caller())?.fetch.unwrap();
        Ok(match selection.product {
            fetch::FetchProduct::Generic => None,
            fetch::FetchProduct::Resource {
                operation,
                output_cap,
                ..
            } => {
                let (_, op) = selection.resolve(policy)?;
                let op = op.unwrap();
                Some((
                    operation,
                    op.replace.clone(),
                    output_cap,
                    op.profile.clone(),
                ))
            }
        })
    }

    const IDENTITY: (&str, &str) = ("accept-encoding", "identity");
    const JSON: (&str, &str) = ("content-type", "application/json");
    const VERSION: (&str, &str) = (
        "anthropic-version",
        hellas_fetch::profile::ANTHROPIC_VERSION,
    );

    #[test]
    fn each_request_matches_one_operation_and_carries_its_authority() {
        let sold = policy(vec![credentialed()]);
        let chat = request(
            "POST",
            "/v1/chat/completions",
            &[JSON, IDENTITY],
            r#"{"model":"small","max_tokens":16}"#,
        );
        let authority = admit(&sold, &chat).unwrap().unwrap();
        assert_eq!(
            (authority.0, authority.1, authority.2),
            (0, vec!["authorization".to_owned()], 16)
        );
        let messages = request(
            "POST",
            "/v1/messages",
            &[JSON, IDENTITY, VERSION],
            r#"{"model":"any","max_tokens":8}"#,
        );
        let authority = admit(&sold, &messages).unwrap().unwrap();
        assert_eq!(
            (authority.0, authority.1, authority.2),
            (1, vec!["x-api-key".to_owned()], 8)
        );
        // A listing, like a generation, requests an identity body.
        assert!(admit(&sold, &request("GET", "/v1/models", &[], "")).is_err());
        let listing = request("GET", "/v1/models", &[IDENTITY], "");
        let authority = admit(&sold, &listing).unwrap().unwrap();
        assert_eq!((authority.0, authority.2), (2, 0));
        assert_eq!(authority.3, Some(Profile::OpenaiModelsListV1));
        let compat = request("POST", "/compat/v1/embeddings", &[JSON], "{}");
        assert_eq!(admit(&sold, &compat).unwrap().unwrap().0, 3);
        // Outside every operation, or past what an operation allows.
        for refused in [
            request("POST", "/v1/files", &[JSON, IDENTITY], "{}"),
            request("POST", "/compat/v1/a/b", &[JSON, IDENTITY], "{}"),
            request("GET", "/v1/models", &[IDENTITY], "{}"),
            request(
                "POST",
                "/v1/chat/completions",
                &[JSON, IDENTITY],
                r#"{"model":"large","max_tokens":16}"#,
            ),
            request(
                "POST",
                "/v1/chat/completions",
                &[JSON, ("authorization", "Bearer buyer")],
                r#"{"model":"small","max_tokens":16}"#,
            ),
        ] {
            assert!(admit(&sold, &refused).is_err(), "{}", refused.url);
        }
    }

    /// A body asking for a capability that costs the owner more than tokens
    /// is refused before dispatch.
    #[test]
    fn a_fee_bearing_capability_is_refused() {
        let sold = policy(vec![credentialed()]);
        let search = request(
            "POST",
            "/v1/messages",
            &[JSON, IDENTITY, VERSION],
            r#"{"model":"any","max_tokens":8,"tools":[{"type":"web_search_20250305","name":"web_search"}]}"#,
        );
        assert!(admit(&sold, &search).is_err());
    }

    /// Generic egress to the same destination never carries an authority,
    /// so the same policy can sell it alongside the credentialed operation.
    #[test]
    fn generic_egress_is_explicit_and_never_credentialed() {
        let chat = request(
            "POST",
            "/v1/chat/completions",
            &[JSON, IDENTITY],
            r#"{"model":"small","max_tokens":16}"#,
        );
        let both = policy(vec![credentialed(), generic()]);
        assert_eq!(
            admit_target(&both, &chat, crate::fetch::FetchTarget::Generic).unwrap(),
            None
        );
        assert_eq!(admit(&both, &chat).unwrap().unwrap().0, 0);
        let binding = credentialed().resource.unwrap();
        assert!(
            admit_target(
                &both,
                &chat,
                crate::fetch::FetchTarget::Resource {
                    resource: binding.resource,
                    operation: 1
                }
            )
            .is_err()
        );
    }
}
