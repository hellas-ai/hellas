use super::{
    assets::Assets,
    compile,
    driver::{self, Device},
    validate,
};
use catena_lang::{
    codegen::GpuDialect,
    runtime::{GeneratedFunction, RuntimeModule, Value, ValueKind as K},
};
use hellas_rpc::protocol::invocation::{Limits, compute::*};
use std::{collections::BTreeMap, process::Command, sync::OnceLock};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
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
fn module() -> &'static RuntimeModule {
    static MODULE: OnceLock<RuntimeModule> = OnceLock::new();
    MODULE.get_or_init(|| {
        compile::compile_sources(&complete_sources(SOURCE), GpuDialect::Hip).unwrap()
    })
}

#[test]
fn provider_requires_the_program_to_ship_its_stdlib() {
    let dialect = GpuDialect::Hip;
    let complete = complete_sources(SOURCE);
    let missing = vec![SOURCE.to_owned()];
    assert!(compile::compile_sources(&missing, dialect).is_err());
    assert!(compile::compile_sources(&complete, dialect).is_ok());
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

#[cfg(target_os = "linux")]
#[test]
fn ephemeral_retention_does_not_disable_program_cache() {
    const CHILD: &str = "HELLAS_TEST_PROGRAM_CACHE_BY_DEFAULT";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "catena::tests::ephemeral_retention_does_not_disable_program_cache",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("CATENA_GPU_CACHE_DIR", directory.path())
            .env("CATENA_GPU_CACHE", "1")
            .env("CATENA_HEX_CACHE", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let sources = complete_sources(SOURCE);
    let executable = std::env::current_exe().unwrap();
    let first = compile::compile_cancellable(
        &sources,
        &executable,
        &super::Cancellation::default(),
        GpuDialect::Hip,
    )
    .unwrap();
    let unavailable = executable.with_file_name("no-compiler-executable");
    let second = compile::compile_cancellable(
        &sources,
        &unavailable,
        &super::Cancellation::default(),
        GpuDialect::Hip,
    )
    .expect("an ephemeral job must reuse the compiled program");
    assert_eq!(first, second);
}
fn limits() -> Limits {
    Limits {
        max_upload_bytes: 1024,
        max_output_bytes: 1024,
        max_steps: 64,

        execution_timeout_ms: 1000,
    }
}
fn environment() -> Environment {
    Environment {
        sources: vec![],
        model: Default::default(),
    }
}
fn counter() -> Plan {
    Plan {
        calls: vec![Call {
            entry: "initialize".into(),
            args: vec![],
            bind: vec![Bind::Name("value".into())],
        }],
        step: Some(Step {
            entry: "advance".into(),
            args: vec![
                StepArg::Arg(Arg::Slot {
                    name: "value".into(),
                }),
                StepArg::Arg(Arg::U64(1)),
            ],
            bind: vec![Bind::Name("value".into())],
            stop: Some(Stop {
                slot: "value".into(),
                any_of: vec![5],
            }),
            chunks: vec![Chunk::tokens("value")],
            max_steps: 64,
        }),
        outputs: vec![Declared {
            slot: "value".into(),
            kind: OutputKind::Scalar(ValueKind::U64),
        }],
    }
}

/// Executes the actual Hex-generated scalar C ABI with a host C++ compiler.
/// The header rejects any GPU operation; there is no arithmetic model in Rust.
struct HostScalarDevice {
    _dir: tempfile::TempDir,
    library: Option<libloading::Library>,
    signatures: Vec<GeneratedFunction>,
    cancel: super::Cancellation,
    loads: usize,
    calls: usize,
}
impl HostScalarDevice {
    fn new() -> Self {
        Self {
            _dir: tempfile::tempdir().unwrap(),
            library: None,
            signatures: vec![],
            cancel: super::Cancellation::default(),
            loads: 0,
            calls: 0,
        }
    }
}
impl Device for HostScalarDevice {
    fn load(&mut self, module: &RuntimeModule) -> Result<super::Cancellation> {
        self.loads += 1;
        let dir = self._dir.path();
        std::fs::create_dir_all(dir.join("hip"))?;
        std::fs::write(
            dir.join("hip/hip_runtime.h"),
            "#pragma once\n#include <cstdlib>\n#define __host__\n#define __device__\nusing hipError_t = int;\nconstexpr int hipSuccess = 0;\ninline const char* hipGetErrorString(int) { std::abort(); }\ninline int hipMalloc(void**, size_t) { std::abort(); }\nstruct dim3 { unsigned x,y,z; dim3(unsigned a,unsigned b,unsigned c):x(a),y(b),z(c){} };\n",
        )?;
        std::fs::write(dir.join("module.cpp"), &module.source)?;
        let output = Command::new("c++")
            .args(["-std=c++17", "-shared", "-fPIC", "-O1", "-I"])
            .arg(dir)
            .arg(dir.join("module.cpp"))
            .arg("-o")
            .arg(dir.join("module.so"))
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        self.library = Some(unsafe { libloading::Library::new(dir.join("module.so"))? });
        self.signatures = module.functions.clone();
        Ok(self.cancel.clone())
    }
    fn call(&mut self, entry: &str, args: Vec<Value<'_>>) -> Result<Vec<Value<'static>>> {
        self.calls += 1;
        let signature = self
            .signatures
            .iter()
            .find(|f| f.source_name == entry)
            .ok_or("unknown entry")?;
        assert_eq!(signature.outputs, vec![K::U64]);
        assert!(signature.inputs.iter().all(|k| *k == K::U64));
        let args: Vec<_> = args
            .into_iter()
            .map(|v| match v {
                Value::U64(n) => n,
                _ => panic!("not u64"),
            })
            .collect();
        let lib = self.library.as_ref().unwrap();
        let mut result = 0;
        unsafe {
            match args.as_slice() {
                [] => lib.get::<unsafe extern "C" fn(*mut u64)>(signature.symbol.as_bytes())?(
                    &mut result,
                ),
                [a] => lib
                    .get::<unsafe extern "C" fn(u64, *mut u64)>(signature.symbol.as_bytes())?(
                    *a,
                    &mut result,
                ),
                [a, b] => {
                    lib.get::<unsafe extern "C" fn(u64, u64, *mut u64)>(
                        signature.symbol.as_bytes(),
                    )?(*a, *b, &mut result)
                }
                _ => return Err("unsupported scalar fixture arity".into()),
            }
        }
        Ok(vec![Value::U64(result)])
    }
}

fn run_counter(
    plan: &Plan,
    emit: impl FnMut(&Chunk, &[u8]) -> Result<()>,
) -> Result<driver::Completed> {
    driver::execute(
        &mut HostScalarDevice::new(),
        module(),
        &environment(),
        &BTreeMap::new(),
        plan,
        &limits(),
        &Assets::new(0, catena_lang::codegen::GpuDialect::Hip),
        None,
        &mut BTreeMap::new(),
        emit,
    )
}

#[test]
fn chunk_length_cannot_exceed_the_slot() {
    let mut plan = counter();
    let step = plan.step.as_mut().unwrap();
    step.args[1] = StepArg::Arg(Arg::U64(9));
    step.stop = None;
    step.chunks[0].len = Some("value".into());
    let err = run_counter(&plan, |_, _| panic!("published an invalid chunk")).unwrap_err();
    assert!(matches!(
        err.downcast_ref(),
        Some(driver::ChunkError::Length {
            len: 9,
            size: 8,
            ..
        })
    ));
}

#[test]
fn counter_and_first_then_resolve_by_step_index() {
    let mut plan = counter();
    let step = plan.step.as_mut().unwrap();
    step.args[1] = StepArg::FirstThen {
        first: Arg::U64(2),
        then: Arg::Counter { base: 2 },
    };
    step.stop = None;
    step.max_steps = 3;
    let mut observed = vec![];
    let result = run_counter(&plan, |chunk, bytes| {
        assert_eq!(chunk.name, "emitted");
        observed.push(u64::from_le_bytes(bytes.try_into().unwrap()));
        Ok(())
    })
    .unwrap();
    assert_eq!(observed, vec![2, 5, 9]);
    assert_eq!(result.stop, Some(StopReason::MaxSteps));
}

#[test]
#[cfg(target_os = "linux")]
fn signed_chunks_skip_empty_prefixes_and_finish_the_stop_step() -> Result<()> {
    use hellas_rpc::{
        Assurance, JsonBytes,
        protocol::invocation::{
            Admission, InvocationInput, InvocationPolicy, InvocationRequest, PreparedInvocation,
            output::ArtifactPrefix,
        },
    };
    let mut plan = counter();
    let step = plan.step.as_mut().unwrap();
    step.args[1] = StepArg::FirstThen {
        first: Arg::U64(0),
        then: Arg::U64(1),
    };
    step.stop.as_mut().unwrap().any_of = vec![2];
    step.max_steps = 4;
    // The counter doubles as a byte count: zero, one, then two.
    step.chunks.push(Chunk {
        slot: "value".into(),
        len: Some("value".into()),
        name: "data".into(),
        format: "bytes".into(),
        max_bytes: 8,
    });

    let runner = hellas_auth::ProducerSigningKey::generate();
    let manifest = environment().manifest(EVALUATOR)?;
    let policy = InvocationPolicy {
        admissions: vec![Admission::exact(&manifest, &[])?],
        limits: limits(),
    };
    let input = InvocationInput {
        parameters: JsonBytes(plan.canonical_bytes()?),
        artifacts: vec![],
    };
    let prepared = PreparedInvocation::new(
        InvocationRequest {
            execution_environment: manifest.content_id(),
            input: input.content_id()?,
            runner_public_key: runner.public_key(),
            nonce: [1; 32],
            assurance: Assurance::ProducerSigned,
            retain: true,
        },
        &manifest,
        input,
        policy.canonical_bytes()?,
    )?;
    let program = super::program::BoundProgram::compile_cancellable(
        environment(),
        complete_sources(SOURCE),
        &prepared,
        &limits(),
        &std::env::current_exe()?,
        &super::Cancellation::default(),
        GpuDialect::Hip,
    )?;
    let mut published = vec![];
    let (result, events) = driver::execute_signed(
        &mut HostScalarDevice::new(),
        &program,
        &prepared,
        &limits(),
        &Assets::new(0, GpuDialect::Hip),
        &Default::default(),
        &mut BTreeMap::new(),
        &runner,
        |event| {
            published.push(event);
            Ok(())
        },
    )?;
    assert_eq!(published, events);
    let verified =
        prepared.verify_output(&policy, &runner.public_key(), &runner.public_key(), &events)?;
    assert_eq!(verified.output, result);
    assert!(result.is_success());
    let mut prefix = ArtifactPrefix::default();
    let chunks = events[..events.len() - 1]
        .iter()
        .map(|event| prefix.push(event))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(
        chunks
            .iter()
            .map(|c| (c.name.as_str(), c.offset))
            .collect::<Vec<_>>(),
        [
            ("emitted", 0),
            ("emitted", 8),
            ("data", 0),
            ("emitted", 16),
            ("data", 1),
            ("value", 0)
        ]
    );
    assert_eq!(chunks[2].bytes.as_bytes(), [1]);
    assert_eq!(chunks[4].bytes.as_bytes(), [2, 0]);
    Ok(())
}

#[test]
fn invalid_plan_never_loads_or_calls_a_device() {
    for mode in 0..11 {
        let mut plan = counter();
        let mut limit = limits();
        match mode {
            0 => plan.calls[0].entry = "absent".into(),
            1 => plan.calls[0].args.push(Arg::U64(0)),
            2 => plan.step.as_mut().unwrap().args[1] = StepArg::Arg(Arg::U32(1)),
            3 => {
                plan.step.as_mut().unwrap().args[0] = StepArg::Arg(Arg::Slot {
                    name: "unbound".into(),
                })
            }
            4 => plan.step.as_mut().unwrap().bind.clear(),
            5 => plan.step.as_mut().unwrap().max_steps = 65,
            6 => limit.max_output_bytes = 519,
            7 => plan.outputs[0].kind = OutputKind::Scalar(ValueKind::U32),
            8 => plan.step.as_mut().unwrap().chunks.push(Chunk {
                name: "other".into(),
                ..Chunk::tokens("unbound")
            }),
            9 => plan.step.as_mut().unwrap().chunks.push(Chunk {
                name: "other".into(),
                len: Some("unbound".into()),
                ..Chunk::tokens("value")
            }),
            _ => {
                plan.step.as_mut().unwrap().args[1] = StepArg::Arg(Arg::Counter { base: u64::MAX })
            }
        }
        let mut device = HostScalarDevice::new();
        assert!(
            driver::execute(
                &mut device,
                module(),
                &environment(),
                &BTreeMap::new(),
                &plan,
                &limit,
                &Assets::new(0, catena_lang::codegen::GpuDialect::Hip),
                None,
                &mut BTreeMap::new(),
                |_, _| Ok(())
            )
            .is_err(),
            "mode {mode}"
        );
        assert_eq!((device.loads, device.calls), (0, 0), "mode {mode}");
    }
}

#[test]
fn slot_moves_asset_ownership_and_recurrent_flow_are_checked() {
    let module = RuntimeModule::new(
        GpuDialect::Hip,
        "",
        [
            GeneratedFunction {
                source_name: "init".into(),
                symbol: "".into(),
                inputs: vec![],
                outputs: vec![K::MemOwn],
            },
            GeneratedFunction {
                source_name: "take".into(),
                symbol: "".into(),
                inputs: vec![K::MemOwn],
                outputs: vec![K::MemOwn],
            },
            GeneratedFunction {
                source_name: "borrow-take".into(),
                symbol: "".into(),
                inputs: vec![K::MemRef, K::MemOwn],
                outputs: vec![],
            },
        ],
    );
    let mut plan = Plan {
        calls: vec![
            Call {
                entry: "init".into(),
                args: vec![],
                bind: vec![Bind::Name("s".into())],
            },
            Call {
                entry: "take".into(),
                args: vec![Arg::Slot { name: "s".into() }],
                bind: vec![Bind::Discard],
            },
            Call {
                entry: "take".into(),
                args: vec![Arg::Slot { name: "s".into() }],
                bind: vec![Bind::Discard],
            },
        ],
        step: None,
        outputs: vec![],
    };
    assert_eq!(
        validate::validate(&module, &environment(), &BTreeMap::new(), &plan, &limits(),)
            .unwrap_err()
            .call,
        2
    );
    plan.calls.truncate(1);
    plan.calls.push(Call {
        entry: "borrow-take".into(),
        args: vec![
            Arg::Slot { name: "s".into() },
            Arg::Slot { name: "s".into() },
        ],
        bind: vec![],
    });
    assert!(
        validate::validate(&module, &environment(), &BTreeMap::new(), &plan, &limits(),).is_err()
    );
    plan.calls[1] = Call {
        entry: "take".into(),
        args: vec![Arg::Asset {
            name: "w".into(),
            offset: 0,
            bytes: 8,
        }],
        bind: vec![Bind::Discard],
    };
    let env = Environment {
        sources: vec![],
        model: hellas_rpc::protocol::invocation::compute::Model::new(vec![NamedAsset {
            name: "w".into(),
            object: hellas_rpc::ContentRef::for_bytes(&[0; 8]),
        }])
        .unwrap(),
    };
    assert!(validate::validate(&module, &env, &BTreeMap::new(), &plan, &limits(),).is_err());
    // A step may read a scalar slot it never rebinds: it is copied.
    let mut plan = counter();
    plan.calls.push(Call {
        entry: "initialize".into(),
        args: vec![],
        bind: vec![Bind::Name("increment".into())],
    });
    plan.step.as_mut().unwrap().args[1] = StepArg::Arg(Arg::Slot {
        name: "increment".into(),
    });
    validate::validate(
        super_module(),
        &environment(),
        &BTreeMap::new(),
        &plan,
        &limits(),
    )
    .unwrap();
    // Owned memory it does not rebind is gone after the first step.
    let step = |entry: &str, args: Vec<Arg>| Step {
        entry: entry.into(),
        args: args.into_iter().map(StepArg::Arg).collect(),
        bind: vec![Bind::Name("next".into())],
        stop: None,
        chunks: vec![],
        max_steps: 2,
    };
    let mut plan = Plan {
        calls: vec![Call {
            entry: "init".into(),
            args: vec![],
            bind: vec![Bind::Name("s".into())],
        }],
        step: Some(step("take", vec![Arg::Slot { name: "s".into() }])),
        outputs: vec![],
    };
    let error = validate::validate(&module, &environment(), &BTreeMap::new(), &plan, &limits())
        .unwrap_err();
    assert_eq!(error.call, 1);
    // A borrow leaves it in place: the step that rebinds what it takes
    // and borrows the rest is a fixpoint.
    plan.step = Some(Step {
        bind: vec![],
        ..step(
            "borrow-take",
            vec![Arg::Slot { name: "s".into() }, Arg::Zeroed { bytes: 8 }],
        )
    });
    validate::validate(&module, &environment(), &BTreeMap::new(), &plan, &limits()).unwrap();
}
fn super_module() -> &'static RuntimeModule {
    module()
}

// SafeRuntime and the compile child re-execute this test binary.
#[ctor::ctor(unsafe)]
fn catena_child() {
    if super::child_main().unwrap() {
        std::process::exit(0);
    }
}

const SPIN: &str = r#"(theory type nat {
(arr spin-fold.end : 0 -> 1)
(arr spin-fold.index : 0 -> 1)
})
(theory program type {
(arr meta.spin-fold.end : 1 -> spin-fold.end)
})
(def program spin-add : {(u64 val) (u64 val)} -> (u64 val)
= ({smolcat.value.named smolcat.value.named stdlib.numeric.numeric.u64} stdlib.numeric.+ :.forget))
(def program spin-multiply : {(u64 val) (u64 val)} -> (u64 val)
= ({smolcat.value.named smolcat.value.named stdlib.numeric.numeric.u64} stdlib.numeric.* :.forget))
(def program spin-step : {(u64 val) ({({spin-fold.index u32} :) ({(u64 val) ({(({spin-fold.index spin-fold.end} prop.Less) |-) (prop.Truth |-)} *)} *)} *)} -> ({(u64 val) (prop.Truth |-)} *)
= ([factor pair.]
  ([.pair] *.elim [index rest.])
  ([.rest] *.elim [total proofs.])
  ([.proofs] *.elim [less truth.])
  ([.less] unsafe.discard unit.elim)
  ([.index] stdlib.numeric.to_u64 :.forget [i.])
  ({({[.total] [.factor]} spin-multiply) [.i]} spin-add [next.])
  ({[.next] [.truth]} *.intro)))
(def program spin : {(u64 val) (u32 val)} -> (u64 val)
= ([factor steps.]
  ({[.factor]} partial.spin-step.1 [callback.])
  ({[.steps] (unit.intro meta.spin-fold.end)} smolcat.value.named_at [end.])
  ({[.end] const.u64.0x0000000000000000 [.callback] core.truth} core.fold.bounded [result proof.])
  ([.proof] unsafe.discard unit.elim)
  [.result]))
"#;

/// Manual HIP check: an unseen program compiled by the compile child runs in a
/// SafeRuntime worker (41 → 42); a 2³²-step fold is cancelled, its worker
/// process is gone, and the next job succeeds on a respawned worker. Run on a
/// gfx1151 host from the repo root; the `rocm` shell exports the toolkit paths:
///
/// ```sh
/// nix develop .#rocm -c cargo test -p hellas-executor --features compute --lib catena::tests::hip_unseen_program_and_kill_respawn -- --ignored --nocapture
/// ```
#[test]
#[ignore = "needs a HIP device; run manually on Strix"]
fn hip_unseen_program_and_kill_respawn() {
    use super::{Cancellation, pool::Pool};
    use commonware_runtime::{Clock as _, Spawner as _};
    use std::time::Duration;

    let dialect = GpuDialect::Hip;
    let exe = std::env::current_exe().unwrap();
    let compile = |source: &str| {
        compile::compile_cancellable(
            &complete_sources(source),
            &exe,
            &Cancellation::default(),
            dialect,
        )
        .unwrap()
    };
    let increment = compile(
        "(def program increment : (u64 val) -> (u64 val) = ({_ const.u64.0x0000000000000001} {smolcat.value.named smolcat.value.named stdlib.numeric.numeric.u64} stdlib.numeric.+ :.forget))\n",
    );
    let spin = compile(SPIN);
    let limits = Limits {
        execution_timeout_ms: 60_000,
        ..limits()
    };
    let single = |entry: &str, args: Vec<Arg>| Plan {
        calls: vec![Call {
            entry: entry.into(),
            args,
            bind: vec![Bind::Name("answer".into())],
        }],
        step: None,
        outputs: vec![Declared {
            slot: "answer".into(),
            kind: OutputKind::Scalar(ValueKind::U64),
        }],
    };
    let pool = Pool::new(1, 4, 0).unwrap();
    let run = |module: &RuntimeModule, plan: &Plan, lease: &mut super::pool::Lease| {
        driver::execute(
            lease,
            module,
            &environment(),
            &BTreeMap::new(),
            plan,
            &limits,
            &Assets::new(0, dialect),
            None,
            &mut BTreeMap::new(),
            |_, _| Ok(()),
        )
    };
    let add_one = single("increment", vec![Arg::U64(41)]);

    let mut lease = pool.lease(&increment).unwrap();
    let done = run(&increment, &add_one, &mut lease).unwrap();
    assert_eq!(done.outputs["answer"], 42u64.to_le_bytes());
    let first = lease.pid().unwrap();
    drop(lease);
    println!("increment(41) = 42 on worker pid {first}");

    // Load the spin artifact on the warm worker first, so the cancel below
    // lands inside the running fold rather than in the HIP module load.
    const FACTOR: u64 = 6364136223846793005;
    let mut lease = pool.lease(&spin).unwrap();
    let done = run(
        &spin,
        &single("spin", vec![Arg::U64(FACTOR), Arg::U32(3)]),
        &mut lease,
    )
    .unwrap();
    assert_eq!(done.outputs["answer"], FACTOR.wrapping_add(2).to_le_bytes());
    assert_eq!(lease.pid(), Some(first));
    drop(lease);

    let mut lease = pool.lease(&spin).unwrap();
    let cancel = lease.cancellation();
    let (killed, cancelled) = std::sync::mpsc::channel();
    hellas_channel::test_support::context().spawn(move |context| async move {
        context.sleep(Duration::from_millis(500)).await;
        cancel.cancel();
        killed.send(()).unwrap();
    });
    let spun = run(
        &spin,
        &single("spin", vec![Arg::U64(FACTOR), Arg::U32(u32::MAX)]),
        &mut lease,
    );
    cancelled.recv().unwrap();
    assert_eq!(lease.pid(), Some(first), "spin ran on the warm worker");
    let error = spun.unwrap_err();
    drop(lease);
    assert!(
        !std::path::Path::new(&format!("/proc/{first}")).exists(),
        "cancelled worker {first} survived"
    );
    println!("spin cancelled: {error}; worker {first} gone");

    let mut lease = pool.lease(&increment).unwrap();
    let done = run(&increment, &add_one, &mut lease).unwrap();
    assert_eq!(done.outputs["answer"], 42u64.to_le_bytes());
    let next = lease.pid().unwrap();
    assert_ne!(next, first);
    println!("increment(41) = 42 on respawned worker pid {next}");
}

// Compiling runs in the isolated compile child, which exists only on Linux.
#[cfg(target_os = "linux")]
async fn cached_program_still_opens_current_pin_policy(warm_gpu: bool) {
    use hellas_rpc::{
        Assurance, ContentRef, JsonBytes,
        protocol::invocation::{
            Admission, InvocationInput, InvocationPolicy, InvocationRequest, PreparedInvocation,
        },
    };
    use hellas_store::content::{
        ContentStore, DiskStore, IndexMode, JobContent, JobId, LocalStore, PinName, PinPolicy,
        PinTarget, PinValue, Reservations, Scope,
    };
    let root = tempfile::tempdir().unwrap();
    let node = DiskStore::open(
        hellas_private::StoreLocation::for_test(root.path()),
        vec![],
        IndexMode::Resume,
        None,
        Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES),
        false,
    )
    .await
    .unwrap();
    node.finish_recovery().await.unwrap();
    let asset = ContentRef::for_bytes(b"weights");
    let name = PinName::new("weights".into()).unwrap();
    hellas_channel::content::upload_bytes(
        &node,
        &Scope::Owner,
        b"weights",
        Some(PinTarget {
            name: name.clone(),
            policy: PinPolicy::Jobs,
        }),
    )
    .await
    .unwrap();
    let source_text = complete_sources(SOURCE);
    let environment = Environment {
        sources: source_text
            .iter()
            .map(|source| ContentRef::for_bytes(source.as_bytes()))
            .collect(),
        model: hellas_rpc::protocol::invocation::compute::Model::new(vec![NamedAsset {
            name: "weights".into(),
            object: asset,
        }])
        .unwrap(),
    };
    let manifest = environment.manifest(&hip_evaluator("gfx1151")).unwrap();
    let root_bytes = environment.canonical_bytes().unwrap();
    let root_object = ContentRef::for_bytes(&root_bytes);
    let mut limits = limits();
    limits.max_upload_bytes = hellas_channel::content::DEFAULT_MAX_STAGING_BYTES;
    let policy = InvocationPolicy {
        admissions: vec![Admission::evaluator(hip_evaluator("gfx1151"))],
        limits,
    };
    let input = InvocationInput {
        parameters: JsonBytes(counter().canonical_bytes().unwrap()),
        artifacts: vec![],
    };
    let key = hellas_auth::ProducerSigningKey::generate();
    let prepared = PreparedInvocation::new(
        InvocationRequest {
            execution_environment: manifest.content_id(),
            input: input.content_id().unwrap(),
            runner_public_key: key.public_key(),
            nonce: [1; 32],
            assurance: Assurance::ProducerSigned,
            retain: false,
        },
        &manifest,
        input,
        policy.canonical_bytes().unwrap(),
    )
    .unwrap();
    let job = JobContent::new(
        &node,
        JobId {
            channel: hellas_auth::Digest::hash(b"channel"),
            id: hellas_auth::Digest::hash(b"work"),
        },
        environment
            .sources
            .iter()
            .copied()
            .chain([root_object, asset])
            .collect(),
        limits.max_upload_bytes,
    )
    .await
    .unwrap();
    for source in &source_text {
        hellas_channel::content::upload_bytes(job.store(), job.scope(), source.as_bytes(), None)
            .await
            .unwrap();
    }
    hellas_channel::content::upload_bytes(job.store(), job.scope(), &root_bytes, None)
        .await
        .unwrap();
    let content = (LocalStore::Job(job.clone()), job.scope().clone());
    let (environment, sources, mut readers) =
        super::program::BoundProgram::open(&content, &prepared, &limits, &hip_evaluator("gfx1151"))
            .await
            .unwrap();
    let compiling = prepared.clone();
    let module = tokio::task::spawn_blocking(move || {
        super::program::BoundProgram::compile_cancellable(
            environment,
            sources,
            &compiling,
            &limits,
            &std::env::current_exe().unwrap(),
            &super::Cancellation::default(),
            GpuDialect::Hip,
        )
        .map_err(|error| error.to_string())
    })
    .await
    .unwrap()
    .unwrap();
    assert!(!module.module().functions.is_empty());
    let resident = if warm_gpu {
        let assets = Assets::new(asset.bytes() + asset.bytes() % 2, GpuDialect::Hip);
        let resident = assets
            .pin(readers.remove(&asset.id()).unwrap(), asset)
            .unwrap();
        Some((assets, resident))
    } else {
        None
    };
    drop(readers);
    let old = node
        .pins(&Scope::Owner, "weights", Default::default())
        .await
        .unwrap()
        .pins
        .remove(0)
        .1;
    node.set_pin(
        &Scope::Owner,
        &name,
        Some(&old),
        Some(PinValue {
            policy: PinPolicy::Owner,
            ..old.clone()
        }),
    )
    .await
    .unwrap();
    let failure =
        super::program::BoundProgram::open(&content, &prepared, &limits, &hip_evaluator("gfx1151"))
            .await
            .err()
            .unwrap();
    assert!(
        failure.to_string().contains("missing compute asset"),
        "{failure}"
    );
    drop(resident);
    job.end().await.unwrap();
    node.close().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_warm_program_cache_cannot_bypass_removed_job_pin_policy() {
    cached_program_still_opens_current_pin_policy(false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs a HIP device; verifies a warm GPU asset cache against current pin policy"]
async fn a_warm_gpu_asset_cache_cannot_bypass_removed_job_pin_policy() {
    cached_program_still_opens_current_pin_policy(true).await;
}

/// The executor runs only programs whose evaluator its GPU runtime registered,
/// and refuses others before opening or compiling them.
#[tokio::test]
async fn an_executor_refuses_an_unregistered_evaluator() {
    use hellas_rpc::{
        Assurance, ContentRef, JsonBytes, Retention,
        protocol::invocation::{
            Admission, InvocationInput, InvocationPolicy, InvocationRequest, PreparedInvocation,
        },
    };
    use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};
    let environment = Environment {
        sources: vec![ContentRef::for_bytes(SOURCE.as_bytes())],
        model: Default::default(),
    };
    let content = (
        LocalStore::Memory(MemoryStore::new(Reservations::ram(1 << 20))),
        Scope::Owner,
    );
    let registered = hip_evaluator("gfx1151");
    let open = async |evaluator: &str| {
        let manifest = environment.manifest(evaluator).unwrap();
        let input = InvocationInput {
            parameters: JsonBytes(counter().canonical_bytes().unwrap()),
            artifacts: vec![],
        };
        let policy = InvocationPolicy {
            admissions: vec![Admission::evaluator(evaluator.into())],
            limits: limits(),
        };
        let prepared = PreparedInvocation::new(
            InvocationRequest {
                execution_environment: manifest.content_id(),
                input: input.content_id().unwrap(),
                runner_public_key: hellas_auth::ProducerSigningKey::generate().public_key(),
                nonce: [1; 32],
                assurance: Assurance::ProducerSigned,
                retain: content.0.retention() == Retention::Retain,
            },
            &manifest,
            input,
            policy.canonical_bytes().unwrap(),
        )
        .unwrap();
        super::program::BoundProgram::open(&content, &prepared, &limits(), &registered)
            .await
            .err()
            .unwrap()
            .to_string()
    };
    for unregistered in ["hellas/unregistered", &hip_evaluator("gfx1100")] {
        assert!(
            open(unregistered)
                .await
                .contains("unsupported compute evaluator")
        );
    }
    // The same program for the registered evaluator passes the check and only
    // then misses its root in this empty store.
    assert!(
        !open(&registered)
            .await
            .contains("unsupported compute evaluator")
    );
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

#[test]
#[ignore = "requires CUDA device"]
fn prepared_gpu_buffers_share_the_asset_lru() -> Result<()> {
    use super::assets::SetupKey;
    use catena_lang::runtime::MemOwn;
    use std::{cell::Cell, sync::Arc};
    let assets = Assets::new(8, GpuDialect::Cuda);
    let object = hellas_rpc::ContentRef::for_bytes(b"abcdefgh");
    let key = |offset: u64| SetupKey {
        manifest: object.id(),
        entry: "prepare".into(),
        ranges: vec![(object, offset, 2)],
    };
    let runs = Cell::new(0);
    let cancel = super::Cancellation::default();
    let prepare = |offset| {
        assets.prepare(key(offset), &cancel, || {
            runs.set(runs.get() + 1);
            Ok(vec![MemOwn::from_u16_slice(
                &[0x1122, 0x3344],
                GpuDialect::Cuda,
            )?])
        })
    };
    let first = prepare(0)?;
    let hit = prepare(0)?;
    assert!(Arc::ptr_eq(&first, &hit));
    assert_eq!(runs.get(), 1);
    let second = prepare(2)?;
    drop(second);
    drop(hit);
    drop(first);
    // Touch 0 again before admitting range 4 to evict range 2.
    drop(prepare(0)?);
    drop(prepare(4)?);
    drop(prepare(2)?);
    assert_eq!(runs.get(), 4);
    let reader = hellas_store::content::VerifiedReader::Memory(std::io::Cursor::new(
        b"abcdefgh".to_vec().into(),
    ));
    let asset = assets.pin(reader, object)?;
    assert!(prepare(0).is_err());
    drop(asset);
    let fresh = prepare(0)?;
    assert_eq!(fresh.0[0].try_to_u16_vec()?, [0x1122, 0x3344]);
    Ok(())
}

fn hip_evaluator(arch: &str) -> String {
    super::Gpu {
        dialect: GpuDialect::Hip,
        ordinal: 0,
        arch: arch.into(),
    }
    .evaluator()
}
