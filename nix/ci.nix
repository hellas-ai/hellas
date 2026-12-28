{
  bufLintCommand,
  clippyArgs,
  cargoSelections,
  denyCommand,
  sqlxPrepare,
  cargoVendorDir,
  pkgs,
  lib,
  rustToolchain,
  workspaceNativeBuildInputs,
  extraChecks ? { },
}:
let
  isValidatorHost = pkgs.stdenv.hostPlatform.system == "x86_64-linux";
  s = cargoSelections;

  mk =
    name: cmd: inputs:
    pkgs.writeShellApplication {
      inherit name;
      text = ''
        export PATH="${lib.makeBinPath inputs}"
        ${cmd}
      '';
    };

  # Use the same fixed-output sources as release builds. In particular, Cargo
  # must not try SSH credentials for a private git dependency during linting.
  cargoConfig = "${cargoVendorDir}/config.toml";

  # Audit yanked versions against crates.io; pinned git sources stay vendored.
  cargoAuditConfig =
    pkgs.runCommand "hellas-ci-cargo-audit-config"
      {
        nativeBuildInputs = [ (pkgs.python3.withPackages (p: [ p.tomli-w ])) ];
      }
      ''
        python3 - <<'PYTHON'
        import os
        import tomllib
        import tomli_w
        from pathlib import Path
        config = tomllib.loads(Path("${cargoConfig}").read_text())
        del config["source"]["crates-io"]
        Path(os.environ["out"]).write_text(tomli_w.dumps(config))
        PYTHON
      '';

  mkCargoConfigured =
    config: offline: needsArtifacts: name: cmd: environment:
    (mk name
      ''
        cargo_home=$(mktemp -d)
        trap 'rm -rf "$cargo_home"' EXIT
        cp ${config} "$cargo_home/config.toml"
        export CARGO_HOME="$cargo_home"
        # Native build scripts copy source permissions into OUT_DIR. Keep registry
        # builds and different read-only vendor snapshots in separate caches.
        export CARGO_TARGET_DIR="''${CARGO_TARGET_DIR:-target/check/${builtins.baseNameOf cargoVendorDir}}"
        export CARGO_NET_OFFLINE=${lib.boolToString offline}
        export SQLX_OFFLINE=true
        ${cmd}
      ''
      (
        [
          environment.toolchain
          pkgs.coreutils
        ]
        ++ environment.inputs
      )
    ).overrideAttrs
      {
        # The app and the sandboxed Crane check consume this one command. Crane
        # supplies its own Cargo home and compiled artifacts, not the app wrapper.
        passthru = lib.optionalAttrs offline {
          cargoCheck = {
            command = cmd;
            inherit (environment) toolchain;
            nativeBuildInputs = environment.inputs;
            inherit needsArtifacts;
          };
        };
      };

  mkCargo = mkCargoConfigured cargoConfig true true;
  # Checks that only read Cargo metadata/graphs, build for wasm32, or compile
  # tiny no-alloc crates do not reuse x86_64 cargoDeps; skipping it avoids
  # downloading and unpacking gigabytes of unused native artifacts.
  mkCargoNoDeps = mkCargoConfigured cargoConfig true false;

  # Every test gate runs under nextest, so the one slow-timeout in
  # .config/nextest.toml bounds every test. Nix builds run on a
  # pseudo-terminal, where nextest would draw a progress bar rather than log
  # each test. A gate runs every test and fails at the end, so one build
  # reports all failures rather than the first.
  nextest = "cargo nextest run --show-progress counter --no-fail-fast";

  cargoEnv = toolchain: {
    inherit toolchain;
    inputs = [
      # Unix FIFO-adversary regressions create their fixtures with `mkfifo`.
      # Keep that test dependency explicit: writeShellApplication otherwise
      # gives Cargo a deliberately minimal PATH.
      pkgs.coreutils
      # Release builds export CC=clang through the shared clang stdenv.
      pkgs.clangStdenv.cc
      pkgs.cargo-nextest
    ]
    # Native build scripts run in this deliberately minimal wrapper too.
    # Catena's libffi-sys configure step needs the ordinary stdenv shell and
    # POSIX utilities even though the Rust compiler itself does not.
    ++ pkgs.stdenv.initialPath
    # On Darwin the clang driver runs dsymutil whenever one command compiles
    # and links with -g, as build-script probes do. LLVM ships it, not the
    # cc-wrapper.
    ++ lib.optional pkgs.stdenv.hostPlatform.isDarwin pkgs.llvmPackages.llvm
    ++ workspaceNativeBuildInputs;
  };

  # Inspect each production graph in isolation. Workspace/dev feature
  # unification would include the very fixtures these boundaries exclude.
  graphGuard = ''
    assert_without() {
      local forbidden="$1" dependencies
      shift
      dependencies="$(cargo tree --locked --edges normal,build --prefix none "$@")"
      if grep -E "^($forbidden) v" <<< "$dependencies"; then
        echo "forbidden dependencies in $*" >&2
        exit 1
      fi
    }
  '';

  # CI-gating checks. These surface as `apps.<sys>.check-<name>` for local and
  # external matrix runners.
  baseChecks = {
    actions =
      mk "check-actions"
        ''
          actionlint -config-file /dev/null .github/workflows/*.yml
          shellcheck --shell=sh install.sh
        ''
        [
          pkgs.actionlint
          pkgs.shellcheck
        ];
    # `checks.<system>.unit`. The instrumented run is `checks.x86_64-linux.coverage`.
    unit = mkCargo "check-unit" ''
      ${nextest} --locked --workspace
      # nextest does not run doctests.
      cargo test --locked --workspace --doc --no-fail-fast
    '' (cargoEnv rustToolchain);
    regressions = mkCargo "check-regressions" ''
      ${nextest} --locked ${s.workspace}
    '' (cargoEnv rustToolchain);
    # Resolve the entire locked graph with an empty Cargo home before compiling.
    # This catches source replacement regressions without runner credentials.
    cargo-sources =
      mkCargoNoDeps "check-cargo-sources" "cargo metadata --locked --format-version 1 > /dev/null"
        (cargoEnv rustToolchain);
    sqlx-prepare = mkCargo "check-sqlx-prepare" (lib.getExe sqlxPrepare) (cargoEnv rustToolchain);
    sqruff = mk "check-sqruff" ''
      sqruff lint --dialect sqlite crates/*/{migrations,client_migrations,wallet_migrations,queries}/*.sql
    '' [ pkgs.sqruff ];
    fmt = mk "check-fmt" "cargo fmt --all -- --check" [ rustToolchain ];
    clippy = mkCargo "check-clippy" "cargo clippy ${clippyArgs}" (cargoEnv rustToolchain);
    # The default CLI includes client, gateway and daemon. Check the optional
    # execution, indexing, consensus and telemetry integrations separately.
    clippy-features = mkCargo "check-clippy-features" (lib.concatMapStringsSep "\n"
      (selection: "cargo clippy ${selection} --all-targets -- -D warnings")
      (
        [
          s.cli-only-integration
          s.cli-only-indexer
          s.cli-only-otel
        ]
        ++ lib.optionals isValidatorHost [ s.cli-only-validator ]
      )
    ) (cargoEnv rustToolchain);
    # Compile consumers without validator feature unification masking missing
    # module gates or imports used only by the indexer API.
    # The client-core line lints the light client, proof verifier and
    # finalized-block codec without the execution layer: it fails if the
    # codec grows a dependency back on a database or mempool.
    chain-features = mkCargo "check-chain-features" ''
      cargo clippy ${s.chain-client-core} --all-targets -- -D warnings
      cargo clippy ${s.chain-full-node} --all-targets -- -D warnings
      cargo check ${s.chain-test-support} --lib
      cargo check ${s.sdk-all} --all-targets
    '' (cargoEnv rustToolchain);
    # Run command tests locally as well as in the release package builds.
    cli = mkCargo "check-cli" ''
      ${nextest} ${s.cli-integration}
      cargo build ${s.cli} --bin hellas
      HELLAS_CLI_TEST_BINARY="$(realpath "''${CARGO_TARGET_DIR:-target}/debug/hellas")"
      export HELLAS_CLI_TEST_BINARY
      ${nextest} ${s.sdk-integration} --test native_execution cli_settles_paid_channel_without_provider --run-ignored only
      ${nextest} ${s.sdk-integration} --test native_execution cli_buys_a_paid_job_end_to_end --run-ignored only
      ${nextest} ${s.sdk-integration} --test native_execution cli_gateway_buys_paid_fetch_through_a_model_on_a_paid_backend --run-ignored only
      ${nextest} ${s.cli-otel-integration} --test grant_http metrics_scrape_observes_gateway_and_serve_work
    '' (cargoEnv rustToolchain);
    # The kernel's whole suite, including `tests/itf.rs` — the Quint↔Rust
    # replay that the entire abstract-correspondence story rests on — and
    # the exact-error pins in `tests/channel/`. `--all-features` is load
    # bearing: `secp256k1`, `webauthn`, and `test-support` gate whole test
    # files, and a bare `cargo test -p hellas-kernel` compiles them away
    # to empty binaries.
    kernel = mkCargo "check-kernel" "${nextest} ${s.kernel}" (cargoEnv rustToolchain);
    executor = mkCargo "check-executor" "${nextest} ${s.executor}" (cargoEnv rustToolchain);
    # Money-only consumers keep node authority, attestation and compression out
    # of their production dependency graph. Grant-aware dev fixtures are separate.
    channel-dependencies = mkCargoNoDeps "check-channel-dependencies" ''
      ${graphGuard}
      money='hellas-authority|hellas-attestation|brotli|flate2'
      assert_without "$money|zstd" -p hellas-channel --no-default-features
      assert_without "$money|zstd" -p hellas-client --no-default-features --features work
      # Chain work-watcher already gets zstd through consensus storage.
      assert_without "$money" -p hellas-chain --no-default-features --features work-watcher
    '' ((cargoEnv rustToolchain) // { inputs = (cargoEnv rustToolchain).inputs ++ [ pkgs.gnugrep ]; });
    # Device clients exclude host and model code. Providers run generic
    # Compute, and the provider side of the CLI and SDK never names models.
    provider-dependencies = mkCargoNoDeps "check-provider-dependencies" ''
      ${graphGuard}
      rendering='hellas-adaptors|hellas-presentation|catena-models|tokenizers|hound|png|safetensors'
      host='hellas-cli|hellas-share|hellas-cloud|hellas-chain|hellas-executor|hellas-providers'
      device="$host|hellas-gateway|catena-lang|metacat|$rendering"
      assert_without "$device" ${s.sdk-client}
      assert_without "$device|hellas-sdk" ${s.client-grant}
      assert_without "$device|hellas-sdk|hellas-authority" ${s.client-fetch}
      # Gateway renders models but delegates execution to the host.
      assert_without "$host|hellas-sdk" -p hellas-gateway

      upper="hellas-cli|hellas-share|hellas-sdk|hellas-gateway|hellas-client|$rendering"
      assert_without "$upper|hellas-chain|catena-lang|metacat" -p hellas-providers
      executor="$upper|hellas-chain|hellas-providers"
      assert_without "$executor|catena-lang|metacat" ${s.executor-fetch}
      assert_without "$executor" ${s.executor}
      base="$upper|hellas-providers|hellas-executor"
      assert_without "$base|hellas-chain" ${s.kernel}
      for package in hellas-authority hellas-rpc hellas-channel hellas-admission hellas-store hellas-chain; do
        assert_without "$base" -p "$package"
      done
      provider_paths=(
        crates/cli/src/commands/bootstrap.rs
        crates/cli/src/compute.rs
        crates/cli/src/content_configuration.rs
        crates/sdk/src/gateway_work/provider.rs
        crates/sdk/src/provider
        crates/sdk/src/provider.rs
        crates/sdk/src/paid_provider
        crates/sdk/src/paid_provider.rs
      )
      # grep exits 2 when a listed path is missing; that fails the check too.
      status=0
      grep -rnE 'hellas_client::model|ModelPackage|ModelRequest|catena_models' "''${provider_paths[@]}" || status=$?
      if (( status == 0 )); then
        echo "provider code names client model code" >&2
        exit 1
      elif (( status != 1 )); then
        exit "$status"
      fi
    '' ((cargoEnv rustToolchain) // { inputs = (cargoEnv rustToolchain).inputs ++ [ pkgs.gnugrep ]; });
    # RPC owns the generated Work/WorkSetup interfaces and their wire-id pins;
    # Channel and authority own the canonical records and durable orchestration.
    # Test each complete package so service/method identity pins stay covered.
    rpc-work = mkCargo "check-rpc-work" ''
      cargo check ${s.rpc}
      ${nextest} ${s.rpc-work}
      ${nextest} ${s.channel-authority}
      cargo clippy ${s.rpc-work} --all-targets -- -D warnings
      cargo clippy ${s.channel-authority} --all-targets -- -D warnings
    '' (cargoEnv rustToolchain);
    # The client's paid-work half and the oracle inside it. `work` is off
    # by default on `hellas-client`, so `check-clippy` compiles none of
    # it: not the orchestrator, not its end-to-end test, and not the
    # oracle's own suite — the one that says what a failed independent
    # check does. All three run only here.
    client-work = mkCargo "check-client-work" ''
      ${nextest} ${s.client-work}
      cargo clippy ${s.client-work} --all-targets -- -D warnings
    '' (cargoEnv rustToolchain);
    # HTTP boundaries and the bounded file primitives shared by hosts.
    http-fetch = mkCargo "check-http-fetch" "${nextest} ${s.http}" (cargoEnv rustToolchain);
    # Native host composition has one implementation for both funding modes.
    sdk-paid-work = mkCargo "check-sdk-paid-work" ''
      ${nextest} ${s.sdk-integration}
      cargo clippy ${s.sdk-integration} --all-targets -- -D warnings
    '' (cargoEnv rustToolchain);
    # The chain service's wire-id pins compile only under `chain`, which
    # `work` does not pull in. `check-validator` links hellas-rpc with
    # that feature but runs hellas-chain's tests, not hellas-rpc's, so
    # until this line existed the light-client service and method ids
    # were pinned by a test no gate ran. A rotated chain id would have
    # reached deployed nodes with every check green.
    rpc-chain = mkCargo "check-rpc-chain" ''
      ${nextest} ${s.rpc-chain}
      cargo clippy ${s.rpc-chain} --all-targets -- -D warnings
    '' (cargoEnv rustToolchain);
    validator = mkCargo "check-validator" "${nextest} ${s.chain-validator-integration}" (
      cargoEnv rustToolchain
    );
    # `check-validator` above runs tests, where `dead_code` is only a
    # warning, so the two feature sets a node actually ships in were the
    # only ones never linted. Three items in `execution::owner_tree` and
    # four test-support helpers sat dead in them until 2026-09-22, and the
    # same shape had already shipped once as a broken `cfg` on
    # `kernel::execute_all`. Lint both.
    chain-validator-lint =
      mkCargo "check-chain-validator-lint"
        "cargo clippy ${s.chain-validator} --all-targets -- -D warnings"
        (cargoEnv rustToolchain);
    chain-indexer-lint = mkCargo "check-chain-indexer-lint" ''
      cargo clippy ${s.chain-indexer} --all-targets -- -D warnings
      cargo clippy ${s.chain-indexer-api} --all-targets -- -D warnings
    '' (cargoEnv rustToolchain);
    # The settlement watcher's block source: the finalized-block codec plus the
    # paid endpoint's journal. It is the only dimension that compiles
    # `hellas-chain` and `hellas-channel` together, so it is the only
    # one that fails when the two disagree about what a finalized block
    # hands a watcher.
    chain-work-watcher =
      mkCargo "check-chain-work-watcher"
        "cargo clippy ${s.chain-work-watcher} --all-targets -- -D warnings"
        (cargoEnv rustToolchain);
    # The setup driver end to end. It needs both halves at once —
    # `validator` for the database, the kernel, and the indexer, and
    # `work-watcher` for the journal and the driver — and neither of the
    # two dimensions above runs a test with the other's code compiled
    # in. This is the only line that runs a paid channel being opened
    # against real finalized blocks.
    chain-setup = mkCargo "check-chain-setup" "${nextest} ${s.chain-setup}" (cargoEnv rustToolchain);
    sort = mk "check-sort" "cargo-sort --workspace --check --no-format" [ pkgs.cargo-sort ];
    taplo =
      mk "check-taplo" "taplo fmt --option 'indent_string=    ' --check '*.toml' 'crates/**/Cargo.toml'"
        [
          pkgs.taplo
        ];
    buf = mk "check-buf" bufLintCommand [ pkgs.buf ];
    # cargo deny reads `cargo metadata` and compiles nothing.
    deny = mkCargoConfigured cargoAuditConfig false false "check-deny" denyCommand {
      toolchain = rustToolchain;
      inputs = [
        pkgs.cargo-deny
        pkgs.git
      ];
    };
    deadnix = mk "check-deadnix" ''
      shopt -s globstar
      deadnix --fail flake.nix nix/**/*.nix
    '' [ pkgs.deadnix ];
    statix = mk "check-statix" "statix check ." [ pkgs.statix ];
    nixfmt = mk "check-nixfmt" ''
      shopt -s globstar
      nixfmt --check flake.nix nix/**/*.nix
    '' [ pkgs.nixfmt ];
    wasm-rpc =
      mkCargoNoDeps "check-wasm-rpc"
        "cargo check -p hellas-rpc --no-default-features --target wasm32-unknown-unknown"
        (cargoEnv (rustToolchain.override { targets = [ "wasm32-unknown-unknown" ]; }));
    wasm-chain = mkCargoNoDeps "check-wasm-chain" ''
      export CC_wasm32_unknown_unknown=${lib.getExe' pkgs.llvmPackages.clang-unwrapped "clang"}
      export AR_wasm32_unknown_unknown=${lib.getExe' pkgs.llvmPackages.llvm "llvm-ar"}
      cargo check -p hellas-chain --no-default-features --features wasm-client --target wasm32-unknown-unknown
    '' (cargoEnv (rustToolchain.override { targets = [ "wasm32-unknown-unknown" ]; }));
    wasm-xet =
      mkCargoNoDeps "check-wasm-xet" "cargo check -p hellas-xet --target wasm32-unknown-unknown"
        (cargoEnv (rustToolchain.override { targets = [ "wasm32-unknown-unknown" ]; }));
    # `hellas-xet` sits inside the `#![no_std]` kernel's dependency
    # closure, which must be allocation-free. With default features off
    # the crate takes the `alloc` name for an empty module of its own, so
    # this build is what fails — loudly, at compile time — the moment
    # someone reaches for a `Vec` there again. It cannot ride along with
    # `check-clippy`: a workspace build unifies `chunking` back on.
    xet-no-alloc =
      mkCargoNoDeps "check-xet-no-alloc" "cargo build -p hellas-xet --no-default-features"
        (cargoEnv rustToolchain);
  };

  checks =
    (
      if isValidatorHost then
        baseChecks
      else
        builtins.removeAttrs baseChecks [
          "validator"
          "regressions"
          "chain-setup"
          # Same reason as `validator` above: validators are deployed on x86
          # only, so the feature set is not built on other hosts. Linting it
          # there would widen what non-x86 runners compile without widening
          # what they ship.
          "chain-validator-lint"
        ]
    )
    // extraChecks;

  lintNames = [
    "actions"
    "cargo-sources"
    "fmt"
    "clippy"
    "sort"
    "sqlx-prepare"
    "sqruff"
    "taplo"
    "buf"
    "deny"
    "deadnix"
    "statix"
    "nixfmt"
    "channel-dependencies"
    "provider-dependencies"
    "xet-no-alloc"
  ];
  lintChecks = lib.filterAttrs (name: _: builtins.elem name lintNames) checks;
  mergeChecks =
    lintChecks
    // {
      inherit (checks) unit;
    }
    // lib.optionalAttrs isValidatorHost { inherit (checks) regressions; };

  # Auto-fix variants. Not all checks have one (e.g. test, wasm-rpc).
  fixes = {
    fmt = mk "fix-fmt" "cargo fmt --all" [ rustToolchain ];
    clippy =
      mkCargo "fix-clippy" "cargo clippy ${s.workspace} --all-targets --fix --allow-dirty --allow-staged"
        (cargoEnv rustToolchain);
    sort = mk "fix-sort" "cargo-sort --workspace --no-format" [ pkgs.cargo-sort ];
  };

  # Merge checks and release checks share the same individual commands.
  # `nix run .#fix`   runs the auto-fix variants.
  mkAggregate =
    name: pkgList:
    pkgs.writeShellApplication {
      inherit name;
      text = lib.concatMapStringsSep "\n" lib.getExe pkgList;
    };

in
{
  inherit checks fixes;
  checkAll = mkAggregate "check-all" (lib.attrValues mergeChecks);
  fixAll = mkAggregate "fix-all" (lib.attrValues fixes);
}
