use super::{compile, validate};
use catena_lang::{
    codegen::GpuDialect,
    runtime::{GeneratedFunction, RuntimeModule, ValueKind as K},
};
use hellas_rpc::protocol::invocation::{Limits, compute::*};
use std::{collections::BTreeMap, process::Command};

const SOURCE: &str = r#"(def program initialize : [] -> (u64 val) = const.u64.0x0000000000000000)
(def program advance : {(u64 val) (u64 val)} -> (u64 val)
= ({smolcat.value.named smolcat.value.named stdlib.numeric.numeric.u64} stdlib.numeric.+ :.forget))
"#;
fn complete_sources(source: &str) -> Vec<String> {
    catena_lang::stdlib::core_sources()
        .map(|s| -> &str { s })
        .chain(std::iter::once(source))
        .map(str::to_owned)
        .collect()
}

// The isolated compile child exists only on Linux (`process::isolate_child`).
#[cfg(target_os = "linux")]
#[test]
fn isolated_compile_requires_the_program_to_ship_its_stdlib() {
    let dialect = GpuDialect::Hip;
    let exe = std::env::current_exe().unwrap();
    let compile = |sources: &[String]| {
        compile::compile_cancellable(sources, &exe, &super::Cancellation::default(), dialect)
    };
    assert!(compile(&[SOURCE.to_owned()]).is_err());
    assert!(compile(&complete_sources(SOURCE)).is_ok());
}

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

#[cfg(target_os = "linux")]
#[test]
#[expect(clippy::disallowed_methods, reason = "coordinates a real OS file lock")]
fn compile_env_and_lock_isolation() {
    use compile::*;
    use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};
    let exe = std::env::current_exe().unwrap();
    let (s10, hip) = (Duration::from_secs(10), GpuDialect::Hip);
    let Some(dir) = std::env::var_os("HELLAS_TEST_CATENA_SEC") else {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(&exe);
        cmd.args(["--exact", "catena::tests::compile_env_and_lock_isolation"])
            .env("HELLAS_TEST_CATENA_SEC", dir.path())
            .env("CATENA_GPU_CACHE_DIR", dir.path().join("c"))
            .env("CATENA_GPU_CACHE", "1")
            .env("CATENA_HEX_CACHE", "1")
            .env("OPENAI_API_KEY", "s");
        assert!(cmd.status().unwrap().success());
        return;
    };
    let (dir, idle) = (Path::new(&dir), super::Cancellation::default());
    let (sh, none) = (dir.join("e.sh"), Path::new("/nonexistent"));
    let body = "#!/bin/sh\necho \"$HELLAS_CATENA_COMPILE:${OPENAI_API_KEY-u}\" >&2\nexit 1\n";
    fs::write(&sh, body).unwrap();
    fs::set_permissions(&sh, fs::Permissions::from_mode(0o700)).unwrap();
    let err = compile_cancellable(&["e".into()], &sh, &idle, hip).unwrap_err();
    assert!(err.to_string().contains("hip:u"), "{err}");
    let (src_b, src_a) = (complete_sources(SOURCE), vec!["a".into()]);
    compile_cancellable(&src_a, none, &idle, hip).unwrap_err();
    let mut ls = fs::read_dir(dir.join("c/hex"))
        .unwrap()
        .map(|e| e.unwrap().path());
    let lock_a = ls.find(|p| p.extension() == Some("lock".as_ref())).unwrap();
    let cached_b = compile_cancellable(&src_b, &exe, &idle, hip).unwrap();
    let file_a = fs::File::open(&lock_a).unwrap();
    file_a.lock().unwrap();
    let (entered, ca) = (watch_worker_enter(), super::Cancellation::default());
    let c = ca.clone();
    let ta = std::thread::spawn(move || compile_cancellable(&src_a, none, &c, hip).is_err());
    entered.recv_timeout(s10).unwrap();
    assert_eq!(available_cache_slots(), MAX_CACHE_OPERATIONS - 1);
    ca.time_out();
    assert!(ta.join().unwrap());
    let got = compile_cancellable(&src_b, &exe.with_file_name("missing"), &idle, hip).unwrap();
    assert_eq!(got, cached_b);
    drop(file_a);
    let dl = std::time::Instant::now() + s10;
    while available_cache_slots() != MAX_CACHE_OPERATIONS {
        assert!(std::time::Instant::now() < dl);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!lock_a.with_extension("bin").exists());
}
