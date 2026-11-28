{
  pkgs,
  lib,
  rustToolchain,
  cargoToolPackages,
  commonToolPackages,
}:
let
  modelTestModules = [
    "l1.qnt"
    "l1_fees.qnt"
    "delegation.qnt"
    "work_payment.qnt"
  ];

  inductionModel = "work_payment_induction.qnt";

  workPaymentInvariants = [
    "valueConserved"
    "leaseExclusive"
    "stakeConsumedOnce"
    "slashHasProof"
    "honestNeverSlashed"
    "unbondedCannotBeSlashed"
    "oneContestAndResponse"
    "scalarMonotone"
    "preservesAnsweredEarnings"
    "omissionByUnderstater"
    "committedWindow"
    "committedJobTiming"
    "stakeDispositionPreservesPayments"
    "paymentClosePreservesBond"
  ];

  runSpecs = [
    {
      model = "work_payment.qnt";
      maxSamples = 50000;
      maxSteps = 16;
      invariants = workPaymentInvariants;
    }
    {
      model = "delegation.qnt";
      maxSamples = 500;
      maxSteps = 8;
      invariants = [
        "valueConserved"
        "nodeNeverOwns"
        "reshapeConsumesItsInput"
        "basicIsOwnerOpened"
        "signerReachIsItsDelegation"
        "payoutsAtCommittedDestinations"
        "heightAtLeastGenesis"
      ];
    }

    {
      model = "l1.qnt";
      maxSamples = 500;
      maxSteps = 8;
      invariants = [
        "valueConserved"
        "atMostOneLiveEdge"
        "noNegativeValue"
        "liveEdgesAreKnown"
        "liveCoinsAreKnown"
        "wiringIsExpected"
        "liveCoinsHaveCanonicalValue"
        "payoutsHonorBindings"
        "payoutOutputsPaired"
        "deadSlotsAreZero"
        "liveEdgesHaveCanonicalValue"
        "fundingInputsConsumed"
        "heightAtLeastGenesis"
        "fundingAuthorized"
      ];
    }
    {
      model = "l1_fees.qnt";
      maxSamples = 500;
      maxSteps = 8;
      invariants = [
        "valueAccounted"
        "partyValueAccounted"
        "constantsBalanced"
        "noNegativeBucket"
        "reserveAtLeastCommittedFee"
        "paidIsLifecycleAmount"
        "currentCloseFeeKnown"
        "heightAtLeastGenesis"
        "atMostOneLiveEdge"
        "liveCoinsAreKnown"
        "liveEdgesAreKnown"
        "deadSlotsAreZero"
        "liveEdgesCarryPrincipalAndReserve"
        "reserveLivesWithEdge"
        "closeFeeLivesWithEdge"
        "termsCoherentForClose"
        "escapeHatchBoundsNonNegative"
        "escapeHatchTotalMatchesRecoverableValue"
        "fundingShapeDecisionsCoherent"
        "fundingAuthorized"
        "expiredLiveHasTimeoutPath"
        "nonTimeoutProofsExpire"
      ];
    }
  ];

  verifySpecs = [
    {
      model = "work_payment.qnt";
      maxSteps = 5;
      invariants = workPaymentInvariants;
    }
    {
      model = "delegation.qnt";
      maxSteps = 5;
      invariants = [
        "valueConserved"
        "nodeNeverOwns"
        "reshapeConsumesItsInput"
        "basicIsOwnerOpened"
        "signerReachIsItsDelegation"
        "payoutsAtCommittedDestinations"
        "heightAtLeastGenesis"
      ];
    }

    {
      model = "l1.qnt";
      maxSteps = 5;
      invariants = [
        "valueConserved"
        "noNegativeValue"
        "atMostOneLiveEdge"
        "liveCoinsAreKnown"
        "liveEdgesAreKnown"
        "wiringIsExpected"
        "liveCoinsHaveCanonicalValue"
        "payoutsHonorBindings"
        "payoutOutputsPaired"
        "deadSlotsAreZero"
        "liveEdgesHaveCanonicalValue"
        "fundingInputsConsumed"
        "heightAtLeastGenesis"
        "fundingAuthorized"
      ];
    }
    {
      model = "l1_fees.qnt";
      maxSteps = 4;
      invariants = [
        "valueAccounted"
        "partyValueAccounted"
        "constantsBalanced"
        "noNegativeBucket"
        "reserveAtLeastCommittedFee"
        "paidIsLifecycleAmount"
        "currentCloseFeeKnown"
        "heightAtLeastGenesis"
        "atMostOneLiveEdge"
        "liveCoinsAreKnown"
        "liveEdgesAreKnown"
        "deadSlotsAreZero"
        "liveEdgesCarryPrincipalAndReserve"
        "reserveLivesWithEdge"
        "closeFeeLivesWithEdge"
        "termsCoherentForClose"
        "escapeHatchBoundsNonNegative"
        "escapeHatchTotalMatchesRecoverableValue"
        "fundingShapeDecisionsCoherent"
        "fundingAuthorized"
        "expiredLiveHasTimeoutPath"
        "nonTimeoutProofsExpire"
      ];
    }
  ];

  modelPath = model: "models/${model}";
  invariantFlags = invariants: lib.concatMapStringsSep " " (name: "--invariants=${name}") invariants;
  invariantArgs = invariants: lib.concatStringsSep " " invariants;

  testCommand =
    lib.concatMapStringsSep "\n" (model: ''
      quint typecheck ${modelPath model}
      quint test ${modelPath model} --verbosity=2
    '') modelTestModules
    + ''
      quint typecheck ${modelPath inductionModel}
    '';

  simulationCommand = lib.concatMapStringsSep "\n" (spec: ''
    quint run ${modelPath spec.model} --max-samples=${toString spec.maxSamples} --max-steps=${toString spec.maxSteps} ${invariantFlags spec.invariants} --verbosity=1
  '') runSpecs;

  verificationCommand = lib.concatMapStringsSep "\n" (spec: ''
    quint verify ${modelPath spec.model} ${
      lib.optionalString (spec ? maxSteps) "--max-steps=${toString spec.maxSteps}"
    } --invariants ${invariantArgs spec.invariants} --verbosity=1
  '') verifySpecs;

  exportWorkPaymentFixtures = target: ''
    mkdir -p "${target}/work_payment"
    quint test models/work_payment_traces.qnt --match 'ReplayTest$' --out-itf "${target}/work_payment/{test}.itf.json" --verbosity=0
  '';

  fixtureCommand = ''
    rm -f models/traces/*.itf.json
    if [ -d models/traces/work_payment ]; then
      rm -f models/traces/work_payment/*.itf.json
    fi
    mkdir -p models/traces
    quint test models/l1.qnt --out-itf 'models/traces/l1_{test}.itf.json' --verbosity=0
    quint test models/l1_fees.qnt --out-itf 'models/traces/l1_fees_{test}.itf.json' --verbosity=0
    quint test models/delegation.qnt --out-itf 'models/traces/delegation_{test}.itf.json' --verbosity=0
  ''
  + exportWorkPaymentFixtures "models/traces";

  modelRuntimePackages = with pkgs; [
    quint
    temurin-bin
    stdenv.cc.cc.lib
  ];

  devShellPackages = [
    rustToolchain
    pkgs.rust-analyzer
    pkgs.llvmPackages.lld
    pkgs.pkg-config
    pkgs.git
  ]
  ++ modelRuntimePackages
  ++ cargoToolPackages
  ++ commonToolPackages;

  mkModelApp =
    {
      name,
      command,
      needsJvm ? false,
    }:
    pkgs.writeShellApplication {
      inherit name;
      runtimeInputs = [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.git
        pkgs.jq
        pkgs.quint
      ]
      ++ lib.optionals needsJvm [ pkgs.temurin-bin ];
      text = ''
        # Hydra unpacks a source archive without .git and invokes from its root.
        repo_root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
        cd "$repo_root/crates/kernel"
        ${lib.optionalString needsJvm ''
          export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib''${LD_LIBRARY_PATH:+:''${LD_LIBRARY_PATH}}"
        ''}
        ${command}
      '';
    };

  modelTest = mkModelApp {
    name = "hellas-kernel-model-test";
    command = testCommand;
  };

  modelRun = mkModelApp {
    name = "hellas-kernel-model-run";
    command = simulationCommand;
  };

  modelVerifyLocal = mkModelApp {
    name = "hellas-kernel-model-verify";
    command = verificationCommand;
    needsJvm = true;
  };

  # Quint reuses an Apalache server on localhost:8822 and terminates a server
  # it started when it exits. Concurrent Linux CI jobs must therefore verify
  # in separate Nix build sandboxes, each with its own loopback and processes.
  # Track all Quint imports, but do not invalidate verification for docs/traces.
  modelSource = lib.fileset.toSource {
    root = ../crates/kernel;
    fileset = lib.fileset.fileFilter (file: file.hasExt "qnt") ../crates/kernel/models;
  };

  verifyModels =
    name: command:
    pkgs.runCommand name
      {
        src = modelSource;
        nativeBuildInputs = modelRuntimePackages;
      }
      ''
        set -o pipefail
        cp -r "$src/models" ./models
        chmod -R u+w ./models
        export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib''${LD_LIBRARY_PATH:+:''${LD_LIBRARY_PATH}}"
        mkdir -p "$out"
        {
          set -e
          ${command}
        } 2>&1 | tee "$out/verification.log"
      '';

  modelVerifyResult = verifyModels "hellas-kernel-model-verification" verificationCommand;

  nightlyInvariants = lib.genAttrs workPaymentInvariants (
    invariant:
    verifyModels "hellas-work-payment-depth8-${invariant}" ''
      quint verify ${modelPath "work_payment.qnt"} --max-steps=8 --invariants ${invariant} --verbosity=1
    ''
  );

  # The standalone Quint flag cannot assign the symbolic State record before
  # evaluating the invariant. Check the same base and closure obligations
  # with an explicit symbolic initializer.
  modelInduction = verifyModels "hellas-work-payment-induction" ''
    quint verify ${modelPath inductionModel} --max-steps=0 --invariants inductionCandidate --verbosity=1
    quint verify ${modelPath inductionModel} --init=inductionInit --max-steps=1 --invariants inductionCandidate --verbosity=1
  '';

  collectVerification =
    name: proofs:
    pkgs.runCommand name { } ''
      mkdir -p "$out"
      ${lib.concatStringsSep "\n" (
        lib.mapAttrsToList (
          invariant: proof: "cp ${proof}/verification.log \"$out/${invariant}.log\""
        ) proofs
      )}
    '';

  # Referencing the result forces the actual verification build, rather than
  # merely building an executable that would still share the runner's port.
  # Darwin has no private network namespace: retain its existing local command
  # and make no claim that simultaneous Darwin invocations are isolated.
  modelVerify =
    if pkgs.stdenv.hostPlatform.isLinux then
      pkgs.writeShellApplication {
        name = "hellas-kernel-model-verify";
        runtimeInputs = [ pkgs.coreutils ];
        text = ''
          cat ${modelVerifyResult}/verification.log
        '';
      }
    else
      modelVerifyLocal;

  # Committed ITF traces are what the Rust replays read. If a model
  # changes and the traces are not regenerated, the replay keeps
  # asserting the OLD abstract behaviour and CI stays green — the
  # correspondence silently becomes fiction. This regenerates into a
  # scratch tree and fails on any drift.
  #
  # Compares semantic content only: quint stamps a wall-clock time into
  # `#meta`, so a byte-wise diff could never pass.
  freshnessCommand = crate: models: ''
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    committed="$repo_root/crates/${crate}/models/traces"
    regenerated="$scratch/traces"
    mkdir -p "$regenerated"
    canon() {
      find "$1" -type f -name '*.itf.json' -printf '%P\n' | sort | while IFS= read -r f; do
        printf '== %s\n' "$f"
        jq -S 'del(."#meta")' "$1/$f"
      done
    }
    canon "$committed" > "$scratch/committed.txt"
    ${lib.concatMapStringsSep "\n" (m: ''
      quint test models/${m}.qnt --out-itf "$regenerated/${m}_{test}.itf.json" --verbosity=0
    '') models}
    ${lib.optionalString (crate == "kernel") (exportWorkPaymentFixtures "$regenerated")}
    canon "$regenerated" > "$scratch/regenerated.txt"
    if ! diff -u "$scratch/committed.txt" "$scratch/regenerated.txt"; then
      echo "ITF traces are stale: regenerate with 'nix run .#update-${crate}-model-fixtures'" >&2
      exit 1
    fi
  '';

  kernelFixtureFreshness = mkModelApp {
    name = "hellas-kernel-fixture-freshness";
    command = freshnessCommand "kernel" [
      "l1"
      "l1_fees"
      "delegation"
    ];
  };

  modelFixtures = mkModelApp {
    name = "hellas-kernel-model-fixtures";
    command = fixtureCommand;
  };
in
{
  buildChecks =
    lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
      kernel-model-verify = modelVerifyResult;
      kernel-model-verify-nightly = collectVerification "hellas-work-payment-depth8" nightlyInvariants;
      kernel-model-induction = modelInduction;
    }
    // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
      lib.mapAttrs' (invariant: lib.nameValuePair "kernel-model-depth8-${invariant}") nightlyInvariants
    );

  devShell = pkgs.mkShell {
    packages = devShellPackages;
    RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
    LD_LIBRARY_PATH = "${pkgs.stdenv.cc.cc.lib}/lib";
  };

  checks = {
    kernel-models = modelTest;
    kernel-model-run = modelRun;
    kernel-model-verify = modelVerify;
    kernel-fixture-freshness = kernelFixtureFreshness;
  };

  apps = {
    "check-kernel-models" = {
      type = "app";
      program = lib.getExe modelTest;
      meta.description = "Run hellas-kernel Quint model tests";
    };
    "check-kernel-model-run" = {
      type = "app";
      program = lib.getExe modelRun;
      meta.description = "Run hellas-kernel Quint model simulations";
    };
    "check-kernel-model-verify" = {
      type = "app";
      program = lib.getExe modelVerify;
      meta.description = "Run hellas-kernel Quint model verification";
    };
    "update-kernel-model-fixtures" = {
      type = "app";
      program = lib.getExe modelFixtures;
      meta.description = "Regenerate hellas-kernel Quint ITF fixtures";
    };
  };
}
