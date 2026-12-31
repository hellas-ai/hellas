use super::validate;
use catena_lang::{
    codegen::GpuDialect,
    runtime::{GeneratedFunction, RuntimeModule, ValueKind as K},
};
use hellas_rpc::protocol::invocation::{Limits, compute::*};
use std::collections::BTreeMap;

#[cfg(target_os = "linux")]
mod isolated_compile;

fn limits() -> Limits {
    Limits {
        max_upload_bytes: 1024,
        max_output_bytes: 1024,
        max_steps: 64,
        execution_timeout_ms: 1000,
    }
}

// SafeRuntime and the compile child re-execute this test binary.
#[ctor::ctor(unsafe)]
fn catena_child() {
    if super::child_main().unwrap() {
        std::process::exit(0);
    }
}

#[test]
fn only_approved_asset_only_setup_results_are_read_only() {
    use std::collections::BTreeSet;
    let f = |name: &str, input| GeneratedFunction {
        source_name: name.into(),
        symbol: name.into(),
        inputs: vec![input],
        outputs: vec![K::MemOwn],
    };
    let module = RuntimeModule::new(
        GpuDialect::Cuda,
        "",
        [
            f("prep", K::MemRef),
            f("scalar", K::U64),
            f("consume", K::MemOwn),
            f("borrow", K::MemRef),
        ],
    );
    let object = hellas_rpc::ContentRef::for_bytes(b"weight");
    let env = Environment {
        sources: vec![],
        model: hellas_rpc::protocol::invocation::compute::Model::new(vec![NamedAsset {
            name: "w".into(),
            object,
        }])
        .unwrap(),
    };
    let asset = Arg::Asset {
        name: "w".into(),
        offset: 0,
        bytes: object.bytes(),
    };
    let call = |entry: &str, arg: Arg| Call {
        entry: entry.into(),
        args: vec![arg],
        bind: vec![Bind::Name("result".into())],
    };
    let slot = Arg::Slot {
        name: "result".into(),
    };
    let mut plan = Plan {
        calls: vec![call("prep", asset.clone()), call("consume", slot.clone())],
        step: None,
        outputs: vec![],
    };
    let entries = BTreeSet::from(["prep".to_owned(), "scalar".to_owned()]);
    let check = |p: &Plan, e: &BTreeSet<String>| {
        validate::validate_setup(&module, &env, &BTreeMap::new(), p, &limits(), e)
    };
    assert!(
        check(&plan, &entries)
            .unwrap_err()
            .to_string()
            .contains("read-only")
    );
    assert!(check(&plan, &Default::default()).is_ok());
    plan.calls[1] = call("borrow", slot.clone());
    assert!(check(&plan, &entries).is_ok());
    plan.calls[0] = call("scalar", Arg::U64(4));
    plan.calls[1] = call("consume", slot);
    assert!(check(&plan, &entries).is_ok());
}

/// Each refused plan breaks one rule of a plan that is accepted.
#[test]
fn a_plan_cannot_use_a_buffer_it_gave_away_or_a_slot_its_step_does_not_rebind() {
    let f = |name: &str, inputs: &[K], outputs: &[K]| GeneratedFunction {
        source_name: name.into(),
        symbol: name.into(),
        inputs: inputs.into(),
        outputs: outputs.into(),
    };
    let module = RuntimeModule::new(
        GpuDialect::Cuda,
        "",
        [
            f("make", &[], &[K::MemOwn]),
            f("read", &[K::MemRef], &[]),
            f("take", &[K::MemOwn], &[]),
            f("read-and-take", &[K::MemRef, K::MemOwn], &[]),
            f("start", &[], &[K::U64]),
            f("next", &[K::U64], &[K::U64]),
        ],
    );
    let env = Environment {
        sources: vec![],
        model: Default::default(),
    };
    let slot = |name: &str| Arg::Slot { name: name.into() };
    let call = |entry: &str, args: &[&str], bind: &[&str]| Call {
        entry: entry.into(),
        args: args.iter().map(|name| slot(name)).collect(),
        bind: bind.iter().map(|name| Bind::Name((*name).into())).collect(),
    };
    let refusal = |calls: &[Call], step: Option<Step>| {
        let plan = Plan {
            calls: calls.into(),
            step,
            outputs: vec![],
        };
        validate::validate(&module, &env, &BTreeMap::new(), &plan, &limits())
            .err()
            .map(|error| (error.call, error.index))
    };
    let (a, b) = (call("make", &[], &["a"]), call("make", &[], &["b"]));
    let (read, take) = (call("read", &["a"], &[]), call("take", &["a"], &[]));
    assert_eq!(
        refusal(&[a.clone(), read.clone(), take.clone()], None),
        None
    );
    for gone in [read, take.clone()] {
        assert_eq!(
            refusal(&[a.clone(), take.clone(), gone], None),
            Some((2, Some(0)))
        );
    }
    let both = |read, take| call("read-and-take", &[read, take], &[]);
    let made = [a, b];
    let with = |last| [&made[..], &[last]].concat();
    assert_eq!(refusal(&with(both("a", "b")), None), None);
    assert_eq!(refusal(&with(both("a", "a")), None), Some((2, Some(1))));

    let start = [call("start", &[], &["seed"])];
    let step = |then: &str| Step {
        entry: "next".into(),
        args: vec![StepArg::FirstThen {
            first: slot("seed"),
            then: slot(then),
        }],
        bind: vec![Bind::Name("value".into())],
        emit: "value".into(),
        stop: Stop {
            any_of: vec![],
            max_steps: 2,
        },
    };
    assert_eq!(refusal(&start, Some(step("value"))), None);
    assert_eq!(refusal(&start, Some(step("seed"))), Some((1, Some(0))));
}

#[tokio::test]
async fn an_executor_opens_only_programs_signed_for_its_own_evaluator() {
    use hellas_rpc::{
        Assurance, JsonBytes, Retention,
        protocol::invocation::{
            Admission, InvocationInput, InvocationPolicy, InvocationRequest, PreparedInvocation,
        },
    };
    use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};
    let environment = Environment {
        sources: vec![],
        model: Default::default(),
    };
    let plan = Plan {
        calls: vec![],
        step: None,
        outputs: vec![],
    };
    let content = (
        LocalStore::Memory(MemoryStore::new(Reservations::ram(1 << 20))),
        Scope::Owner,
    );
    let refusal = async |signed_for: &str| {
        let manifest = environment.manifest(signed_for).unwrap();
        let input = InvocationInput {
            parameters: JsonBytes(plan.canonical_bytes().unwrap()),
            artifacts: vec![],
        };
        let policy = InvocationPolicy {
            admissions: vec![Admission::evaluator(signed_for.into())],
            limits: limits(),
        };
        let request = InvocationRequest {
            execution_environment: manifest.content_id(),
            input: input.content_id().unwrap(),
            runner_public_key: hellas_auth::ProducerSigningKey::generate().public_key(),
            nonce: [1; 32],
            assurance: Assurance::ProducerSigned,
            retain: content.0.retention() == Retention::Retain,
        };
        let policy = policy.canonical_bytes().unwrap();
        let prepared = PreparedInvocation::new(request, &manifest, input, policy).unwrap();
        super::program::BoundProgram::open(&content, &prepared, &limits(), "hellas/this-gpu")
            .await
            .err()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        refusal("hellas/another-gpu").await,
        "unsupported compute evaluator"
    );
    // Its own program gets past that check, to a store that lacks its root.
    assert_ne!(
        refusal("hellas/this-gpu").await,
        "unsupported compute evaluator"
    );
}
