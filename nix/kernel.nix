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
    "channel_tests.qnt"
  ];

  inductionModel = "channel_induction.qnt";

  channelInvariantGroups = [
    [
      "valueConserved"
      "potsSolvent"
      "forfeitExact"
      "provenExact"
      "attributionExact"
      "routeExact"
    ]
    [
      "potsDoNotMix"
      "oneDisposition"
    ]
    [
      "slashHasProof"
      "lanesMonotone"
      "oneContestOneStatement"
      "statementPreserved"
      "honestNotPenalisedForCheating"
      "timelyNotDefaulted"
    ]
    [
      "coverage"
      "windows"
      "delegationBounded"
      "expiryConditional"
      "jobTiming"
      "coveredExact"
    ]
    [ "mirror" ]
    [ "uncoveredExact" ]
    [ "haltFreezes" ]
  ];

  turnPropertyGroups = [
    [ "deadlinePartition" ]
    [ "concessionPayoff" ]
    [ "fullOpportunity" ]
    [ "independentTurns" ]
    [
      "unilateralEligibility"
      "zeroDeposit"
    ]
  ];

  channelInvariants = lib.concatLists channelInvariantGroups;
  turnProperties = lib.concatLists turnPropertyGroups;

  runSpecs = [
    {
      model = "channel.qnt";
      maxSamples = 50000;
      maxSteps = 16;
      invariants = channelInvariants ++ turnProperties;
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
        "paidScopeFunded"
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
      model = "channel.qnt";
      maxSteps = 5;
      invariants = channelInvariants ++ turnProperties;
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
        "paidScopeFunded"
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
      quint typecheck models/channel_bounded.qnt
    '';

  simulationCommand = lib.concatMapStringsSep "\n" (spec: ''
    quint run ${modelPath spec.model} --max-samples=${toString spec.maxSamples} --max-steps=${toString spec.maxSteps} ${invariantFlags spec.invariants} --verbosity=1
  '') runSpecs;

  # For a total dispatcher, rejecting a message preserves its input state.
  # Apalache need not query the solver for deadlocks or disabled branches.
  channelCheckerConfig = pkgs.writeText "channel-checker.json" (
    builtins.toJSON {
      checker = {
        discard-disabled = false;
        no-deadlock = true;
      };
    }
  );

  boundedCommand =
    depth: invariants:
    let
      edgeChecks = lib.intersectLists [ "mirror" "haltFreezes" ] invariants;
      stateChecks = lib.subtractLists edgeChecks invariants;
      checks =
        edgeChecks
        ++ lib.optional (
          stateChecks != [ ]
        ) "(observe implies all { ${lib.concatStringsSep ", " stateChecks} })";
    in
    ''
      cat > models/channel_check.qnt <<'QNT'
      module channel_check {
        import channel.* from "./channel"
        import channel_bounded.* from "./channel_bounded"
        val checked = ${lib.concatStringsSep " and " checks}
          // A first violation is checked before its outgoing steps are excluded.
          action safePrefix = all { checked, boundedStep }
      }
      QNT
      quint verify models/channel_check.qnt --init=boundedInit --step=safePrefix \
        --max-steps=${toString depth} --invariants checked --apalache-config=${channelCheckerConfig} --verbosity=1
    '';

  # The turn-order property ranges over pairs of signed amounts. Universally
  # choose one pair for the bounded trace so the solver compares the two
  # complete result states once, instead of expanding both certificate sets.
  independentTurnsWalk = ''
    cat > models/channel_turn_order.qnt <<'QNT'
    module channel_turn_order {
      import channel.* from "./channel"
      import channel_bounded.* from "./channel_bounded"
      var a: int
      var b: int
      action startCheck = {
        nondet ma: int = apalache::generate(1)
        nondet mb: int = apalache::generate(1)
        all { boundedInit, a' = ma, b' = mb }
      }
      val checked = (observe and s.life == Live and timely(s,s.a) and timely(s,s.b)
        and s.b.signed.union(Set(0)).contains(a) and s.a.signed.union(Set(0)).contains(b))
        implies commutes(s,a,b)
      action checkStep = all { checked, boundedStep, a' = a, b' = b }
    }
    QNT
    quint verify models/channel_turn_order.qnt --init=startCheck --step=checkStep \
      --max-steps=5 --invariants checked --apalache-config=${channelCheckerConfig} --verbosity=1
  '';

  inductionCommand = ''
    quint verify ${modelPath inductionModel} --max-steps=0 --invariants inductionCandidate --verbosity=1
    quint verify ${modelPath inductionModel} --init=inductionInit --max-steps=1 --invariants inductionCandidate --verbosity=1
  '';

  # Keep the large counterfactual settlement and response-order checks in
  # separate solver processes with the ordinary JVM heap.
  prProofs = lib.concatMap (
    spec:
    if spec.model == "channel.qnt" then
      lib.concatMap (
        group:
        if group == [ "concessionPayoff" ] then
          # concessionPayoff is payoff(s) and payoff(swap(s)). Check each
          # orientation on the same depth-five trace in its own solver.
          lib.mapAttrsToList
            (side: state: {
              name = "channel-depth5-concessionPayoff-${side}";
              command = boundedCommand spec.maxSteps [ "payoff(${state})" ];
            })
            {
              a = "s";
              b = "swap(s)";
            }
        else
          [
            {
              name =
                if group == [ "independentTurns" ] then
                  "channel-independentTurns"
                else
                  "channel-depth5-${builtins.head group}";
              command =
                if group == [ "independentTurns" ] then
                  ''
                    quint verify ${modelPath inductionModel} --init=inductionInit --max-steps=0 --invariants independentTurns --verbosity=1
                  ''
                else
                  boundedCommand spec.maxSteps group;
            }
          ]
      ) (channelInvariantGroups ++ turnPropertyGroups)
    else
      [
        {
          name = lib.removeSuffix ".qnt" spec.model;
          command = ''
            quint verify ${modelPath spec.model} ${
              lib.optionalString (spec ? maxSteps) "--max-steps=${toString spec.maxSteps}"
            } \
              --invariants ${invariantArgs spec.invariants} --verbosity=1
          '';
        }
      ]
  ) verifySpecs;

  verificationCommand = lib.concatMapStringsSep "\n" (proof: proof.command) prProofs;

  channelFixtures = target: ''
    mkdir -p "${target}/channel"
    quint test models/channel_traces.qnt --match 'ReplayTest$' --out-itf "${target}/channel/{test}.itf.json" --verbosity=0
  '';

  fixtureCommand = ''
    rm -f models/traces/*.itf.json models/traces/channel/*.itf.json
    quint test models/l1.qnt --out-itf 'models/traces/l1_{test}.itf.json' --verbosity=0
    quint test models/l1_fees.qnt --out-itf 'models/traces/l1_fees_{test}.itf.json' --verbosity=0
    quint test models/delegation.qnt --out-itf 'models/traces/delegation_{test}.itf.json' --verbosity=0
    ${channelFixtures "models/traces"}
  '';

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

  # PR checks properties of candidate observers. Induction proves that
  # every reachable state satisfies the candidate used by those checks.
  modelInduction = verifyModels "hellas-channel-induction" inductionCommand;

  certified =
    name: bounded:
    pkgs.runCommand name { } ''
      mkdir -p "$out"
      cat ${bounded}/verification.log ${modelInduction}/verification.log > "$out/verification.log"
    '';

  prResults = map (proof: verifyModels "hellas-verify-${proof.name}" proof.command) prProofs;
  modelVerifyResult = pkgs.runCommand "hellas-kernel-bounded-verification" { } ''
    mkdir -p "$out"
    cat ${
      lib.concatMapStringsSep " " (proof: "${proof}/verification.log") prResults
    } > "$out/verification.log"
  '';

  deepInvariants = lib.genAttrs channelInvariants (
    invariant:
    certified "hellas-channel-depth8-${invariant}" (
      verifyModels "hellas-channel-bounded-depth8-${invariant}" (boundedCommand 8 [ invariant ])
    )
  );

  deepTurnOrder = certified "hellas-channel-depth5-independentTurns" (
    verifyModels "hellas-channel-bounded-depth5-independentTurns" independentTurnsWalk
  );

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
    ${lib.optionalString (crate == "kernel") (channelFixtures "$regenerated")}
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
      kernel-model-verify-deep = collectVerification "hellas-channel-deep" (
        deepInvariants
        // {
          independentTurns = deepTurnOrder;
          pr = modelVerifyResult;
        }
      );
      kernel-model-depth5-independentTurns = deepTurnOrder;
      kernel-model-induction = modelInduction;
    }
    // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
      lib.mapAttrs' (invariant: lib.nameValuePair "kernel-model-depth8-${invariant}") deepInvariants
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
