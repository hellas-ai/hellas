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
