{
  self,
  pkgs,
  lib,
  package,
}:
let
  plainPkgs = import pkgs.path { system = pkgs.stdenv.hostPlatform.system; };
  hellasModule = import ../modules/hellas.nix { inherit self; };
  runtimeEnvironmentWrapper = hellasModule.mkRuntimeEnvironmentWrapper pkgs;
  runtimeEnvironmentStoreFile = pkgs.writeText "hellas-runtime-environment-store-fixture" "TOKEN=store-secret";
  eval =
    settings:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = pkgs.stdenv.hostPlatform.system;
      modules = [
        self.nixosModules.default
        {
          nixpkgs.pkgs = plainPkgs;
          system.stateVersion = "26.05";
          services.hellas = {
            inherit package;
          }
          // settings;
        }
      ];
    };
  evalProvider = settings: eval ({ enable = true; } // settings);
  gatewaySettings = {
    models = [
      "/srv/models/qwen.gguf"
      "flux@friend"
      "gpt-5@upstream"
    ];
    upstreams.upstream = {
      url = "https://api.example.com/v1";
      key_file = "/run/secrets/upstream.key";
    };
    listeners.api = {
      kind = "http";
      bind = "127.0.0.1:8080";
      zdr = true;
    };
  };
  evalGateway =
    settings:
    eval {
      gateway = {
        enable = true;
        settings = gatewaySettings;
      }
      // settings;
    };
  assertion =
    text: evaluation:
    (lib.findFirst (
      item: lib.hasInfix text item.message
    ) (throw "missing module assertion: ${text}") evaluation.config.assertions).assertion;
  defaultProviderService = (evalProvider { }).config.systemd.services.hellas;
  gateway = (evalGateway { }).config.systemd.services.hellas-gateway;
  remote =
    (evalGateway {
      settings = gatewaySettings // {
        models = [ "gpt-5@upstream" ];
      };
    }).config.systemd.services.hellas-gateway;
  custom = (evalGateway { home = "/srv/gateway-state"; }).config.systemd.services.hellas-gateway;
  metrics =
    (eval {
      otel.enable = true;
      gateway = {
        enable = true;
        settings = gatewaySettings // {
          models = [ "gpt-5@upstream" ];
        };
        metricsPort = 9401;
      };
    }).config.systemd.services.hellas-gateway;
  validatorPackageFixture =
    (pkgs.writeShellScriptBin "hellas" ''
      set -eu

      if [ "$1" = --home ]; then
        shift 2
      fi
      test "$1" = chain
      test "$2" = validator
      action="$3"
      shift 3

      case "$action" in
        config)
          while [ "$#" -gt 0 ]; do
            flag="$1"
            value="$2"
            shift 2
            printf '%s=%s\n' "$flag" "$value"
          done
          ;;
        check-config)
          test "$1" = --config
          test -s "$2"
          ;;
        state-key)
          printf '%s\n' "''${TEST_STATE_KEY-${lib.concatStrings (lib.genList (_: "a") 64)}}"
          ;;
        *)
          exit 64
          ;;
      esac
    '').overrideAttrs
      (_: {
        meta.mainProgram = "hellas";
      });
  evalValidators =
    validator:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = pkgs.stdenv.hostPlatform.system;
      modules = [
        self.nixosModules.validators
        {
          nixpkgs.pkgs = plainPkgs;
          system.stateVersion = "26.05";
          services.hellas-chain-validators.devnet = {
            enable = true;
            package = validatorPackageFixture;
            allowInsecureStoreConfigs = true;
          }
          // validator;
        }
      ];
    };
  paidWorkValidators = evalValidators {
    nodes = 3;
    totalValidators = 6;
    nodeOffset = 2;
    startPort = 31900;
    metricsBasePort = 9090;
    metricsBindAddress = "10.100.0.10";
    seed = 7;
    lightClientRpc = {
      enable = true;
      bindAddress = "0.0.0.0";
      basePort = 31246;
      openFirewall = true;
    };
    chainSync = {
      enable = true;
      bindAddress = "10.100.0.10";
      basePort = 31346;
      openFirewall = true;
    };
    archiveBlocks = 1500000;
  };
  loopbackValidators = evalValidators {
    nodes = 1;
    seed = 7;
    lightClientRpc.enable = true;
  };
  validatorsWithoutRpc = evalValidators {
    nodes = 1;
    seed = 7;
  };
  overflowingValidatorRpc = evalValidators {
    nodes = 2;
    nodeOffset = 1;
    seed = 7;
    lightClientRpc = {
      enable = true;
      basePort = 65535;
    };
  };
  collidingValidatorRpc = evalValidators {
    nodes = 2;
    seed = 7;
    startPort = 31900;
    lightClientRpc = {
      enable = true;
      basePort = 31900;
    };
  };
  runtimeValidators =
    runtimeConfigFiles:
    evalValidators {
      nodes = 1;
      inherit runtimeConfigFiles;
      allowInsecureStoreConfigs = false;
    };
  runtimeValidator = runtimeValidators [ "/run/hellas/validator.toml" ];
  unconfiguredRuntimeRpc = evalValidators {
    nodes = 1;
    runtimeConfigFiles = [ "/run/hellas/validator.toml" ];
    lightClientRpc.enable = true;
  };
  unopenedValidatorRpc = evalValidators {
    nodes = 1;
    seed = 7;
    lightClientRpc.openFirewall = true;
  };
  overflowingChainSync = evalValidators {
    nodes = 2;
    nodeOffset = 1;
    seed = 7;
    chainSync = {
      enable = true;
      basePort = 65535;
    };
  };
  unopenedChainSync = evalValidators {
    nodes = 1;
    seed = 7;
    chainSync.openFirewall = true;
  };
  validatorAssertion =
    message: evaluation:
    lib.findFirst (
      assertion: lib.hasInfix message assertion.message
    ) (throw "missing validator assertion containing: ${message}") evaluation.config.assertions;
  failedValidatorAssertions =
    evaluation:
    map (assertion: assertion.message) (
      lib.filter (
        assertion: !assertion.assertion && lib.hasInfix "hellas-chain-validators" assertion.message
      ) evaluation.config.assertions
    );
  validatorConfigPath =
    service:
    let
      matched = builtins.match ".* --config (.*)" service.serviceConfig.ExecStart;
    in
    if matched == null then throw "validator ExecStart has no config" else builtins.head matched;
  nestedGateway = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      self.nixosModules.default
      {
        nixpkgs.pkgs = plainPkgs;
        system.stateVersion = "26.05";
        services.hellas.gateway = {
          enable = true;
          inherit package;
          settings.listeners.frontend = {
            kind = "http";
          };
        };
      }
      { services.hellas.gateway.settings.listeners.frontend.bind = "127.0.0.1:8080"; }
    ];
  };
  credentialProvider = evalProvider {
    configFile = "/run/secrets/provider.toml";
    passkey = "/run/secrets/owner";
    credentials.api = "/run/secrets/api";
  };
  workerProvider = evalProvider {
    passkey = "/var/lib/hellas-secrets/owner.cred";
    identityFile = "/var/lib/hellas-secrets/identity.cred";
    encryptCredentials = true;
    gpuRenderNodes = [ "/dev/dri/renderD129" ];
    scratchDir = "/var/tmp/hellas";
  };
  workerService = workerProvider.config.systemd.services.hellas;
  dockerConfig =
    backend:
    (import ../docker.nix {
      pkgs = pkgs // {
        dockerTools.streamLayeredImage = args: args;
      };
      inherit backend;
      rustToolchain = self.lib.rustToolchain pkgs;
      cli = package;
    }).image.config;
  declarative = evalProvider {
    passkey = "/run/secrets/owner";
    settings = {
      models = [
        "/srv/models/qwen.gguf"
        "/srv/models/flux@revision@alice"
      ];
      listeners.work = {
        kind = "iroh";
        port = 31145;
        backends = [ "local" ];
      };
      execution = {
        queue_capacity = 1;
        session_programs = 1;
        session_asset_bytes = 1516744736;
      };
    };
  };
  declarativeService = declarative.config.systemd.services.hellas;
  paidWorkValidatorServices = paidWorkValidators.config.systemd.services;
  validatorConfig2 = validatorConfigPath paidWorkValidatorServices."hellas-validator-devnet-node2";
in
{
  provider-content-eval =
    assert
      nestedGateway.config.services.hellas.gateway.settings.listeners.frontend == {
        kind = "http";
        bind = "127.0.0.1:8080";
      };
    assert
      credentialProvider.config.systemd.services.hellas.serviceConfig.LoadCredential == [
        "hellas-config:/run/secrets/provider.toml"
        "owner-passkey:/run/secrets/owner"
        "api:/run/secrets/api"
      ];
    assert lib.hasInfix "--passkey %d/owner-passkey"
      credentialProvider.config.systemd.services.hellas.serviceConfig.ExecStart;
    assert
      workerService.serviceConfig.LoadCredentialEncrypted == [
        "owner-passkey:/var/lib/hellas-secrets/owner.cred"
        "identity:/var/lib/hellas-secrets/identity.cred"
      ];
    assert !(workerService.serviceConfig ? LoadCredential);
    assert lib.hasInfix "--durability crash --identity %d/identity serve"
      workerService.serviceConfig.ExecStart;
    assert
      workerService.serviceConfig.DeviceAllow == [
        "/dev/kfd rw"
        "/dev/dri/renderD129 rw"
      ];
    assert builtins.elem "char-drm rw" defaultProviderService.serviceConfig.DeviceAllow;
    assert workerService.environment.TMPDIR == "/var/tmp/hellas";
    assert builtins.elem "/var/tmp/hellas" workerService.serviceConfig.ReadWritePaths;
    assert defaultProviderService.environment.TMPDIR == "/run/hellas";
    assert workerService.serviceConfig.ExecPaths == [ "/var/tmp/hellas" ];
    assert defaultProviderService.serviceConfig.ExecPaths == [ "/run/hellas" ];
    assert
      (evalProvider { scratchDir = "/var/lib/hellas/./scratch/"; })
      .config.systemd.services.hellas.serviceConfig.ExecPaths == [ "/var/lib/hellas/scratch" ];
    assert
      !(assertion "may not override" (evalProvider {
        extraArgs = [ "--identity=/tmp/id" ];
      }));
    assert assertion "cannot embed" (evalProvider {
      settings.backends.secret = {
        kind = "local";
        max_in_flight = 1;
      };
    });
    assert lib.all
      (
        backend:
        let
          config = dockerConfig backend;
        in
        builtins.length config.Entrypoint == 1
        &&
          config.Cmd == [
            "serve"
            "--port"
            "31145"
          ]
      )
      [
        "network"
        "cuda"
      ];
    assert lib.hasInfix "serve --config /nix/store/" declarativeService.serviceConfig.ExecStart;
    assert !(lib.hasInfix "--port" declarativeService.serviceConfig.ExecStart);
    assert lib.elem "/srv/models/flux@revision" declarativeService.unitConfig.RequiresMountsFor;
    assert
      !(lib.elem "/srv/models/flux@revision@alice" declarativeService.unitConfig.RequiresMountsFor);
    assert
      !(assertion "owner passkey" (evalProvider {
        settings.listeners.work = {
          kind = "iroh";
          port = 0;
          backends = [ ];
        };
      }));
    assert
      !(assertion "cannot embed" (evalProvider {
        settings.backends.api = {
          kind = "fetch";
          upstream.secret = "bad";
        };
      }));
    assert
      !(assertion "cannot embed" (evalProvider {
        settings.models = [ "${builtins.storeDir}/model" ];
      }));
    assert
      !(assertion "mutually exclusive" (evalProvider {
        settings.models = [ "/srv/model" ];
        configFile = "/run/config";
      }));
    assert lib.hasInfix "--config %d/hellas-config"
      credentialProvider.config.systemd.services.hellas.serviceConfig.ExecStart;
    assert lib.hasInfix "serve --port" defaultProviderService.serviceConfig.ExecStart;
    assert !(lib.hasInfix "--model" defaultProviderService.serviceConfig.ExecStart);
    assert lib.hasInfix "gateway --config /nix/store/" gateway.serviceConfig.ExecStart;
    assert !(lib.hasInfix "--model" gateway.serviceConfig.ExecStart);
    assert !(lib.hasInfix "--upstream" gateway.serviceConfig.ExecStart);
    assert lib.hasInfix "--bearer-file /run/hellas-gateway/bearer" gateway.serviceConfig.ExecStart;
    assert !(lib.hasInfix "--local" gateway.serviceConfig.ExecStart);
    assert lib.hasInfix "--metrics-port 9401 --metrics-addr 127.0.0.1" metrics.serviceConfig.ExecStart;
    assert gateway.serviceConfig.ReadOnlyPaths == [ "/srv/models/qwen.gguf" ];
    assert lib.elem "/run/secrets/upstream.key" gateway.unitConfig.RequiresMountsFor;
    assert custom.serviceConfig.ReadWritePaths == [ "/srv/gateway-state" ];
    assert gateway.serviceConfig.RuntimeDirectoryMode == "0700";
    assert gateway.serviceConfig.StateDirectoryMode == "0700";
    assert gateway.serviceConfig.UMask == "0077";
    assert gateway.serviceConfig ? LimitMEMLOCK;
    assert !(remote.serviceConfig ? LimitMEMLOCK);
    assert
      !(assertion "requires settings" (evalGateway {
        settings = { };
      }));
    assert
      !(assertion "absolute runtime paths" (evalGateway {
        settings = gatewaySettings // {
          models = [ "relative.gguf" ];
        };
      }));
    assert
      !(assertion "cannot embed" (evalGateway {
        settings.models = [ "${builtins.storeDir}/model.gguf" ];
      }));
    assert
      !(assertion "cannot embed" (evalGateway {
        settings.upstreams.upstream = {
          url = "https://example.com";
          key_file = "${builtins.storeDir}/key";
        };
      }));
    assert
      !(assertion "gateway writable journal paths" (evalGateway {
        home = "/";
      }));
    assert
      !(assertion "services.hellas.gateway.extraArgs" (evalGateway {
        extraArgs = [ "--model=/run/model" ];
      }));
    assert
      !(assertion "services.hellas.extraArgs" (evalProvider {
        extraArgs = [ "--home=/run/home" ];
      }));
    assert
      !(assertion "metrics ports require" (evalGateway {
        metricsPort = 9401;
      }));
    assert lib.all (path: !(hellasModule.runtimePathIsOutsideStore lib path)) [
      "${builtins.storeDir}/secret"
      "/.${builtins.storeDir}/secret"
      "/run/../..${builtins.storeDir}/secret"
      (builtins.appendContext "/run/secrets/key" (builtins.getContext (toString package)))
    ];
    assert lib.all (value: !(hellasModule.runtimeStringIsOutsideStore lib value)) [
      "file:/run/key"
      " FILE:/run/key"
      "fi\tle:/run/key"
      "${builtins.storeDir}/secret"
    ];
    pkgs.runCommand "hellas-daemon-module-eval" { } ''
      umask 077
      environment_file="$PWD/provider.env"
      printf '%s\n' \
        '# literal runtime environment' \
        'TOKEN=runtime-secret-not-in-wrapper' \
        'COMPLEX=value with spaces=#literal=tail' \
        'LITERAL=$(touch should-not-exist)' \
        'EMPTY=' > "$environment_file"

      actual="$(${runtimeEnvironmentWrapper} "$environment_file" \
        ${pkgs.bash}/bin/bash -c 'printf "%s|%s|%s|%s" "$TOKEN" "$COMPLEX" "$LITERAL" "$EMPTY"')"
      test "$actual" = 'runtime-secret-not-in-wrapper|value with spaces=#literal=tail|$(touch should-not-exist)|'
      test ! -e "$PWD/should-not-exist"
      ! ${pkgs.gnugrep}/bin/grep -F 'runtime-secret-not-in-wrapper' ${runtimeEnvironmentWrapper}
      ! ${pkgs.gnugrep}/bin/grep -F '/Users/hellas/.config/hellas/provider.env' ${runtimeEnvironmentWrapper}

      printf '%s\n' 'INSECURE=value' > insecure.env
      chmod 0644 insecure.env
      ln -s "$environment_file" symlink.env
      ${pkgs.coreutils}/bin/mkfifo fifo.env
      ln -s ${builtins.dirOf runtimeEnvironmentStoreFile} store-parent
      printf '%s\n' 'MALFORMED' > malformed.env
      printf '%s\n' 'DUPLICATE=one' 'DUPLICATE=two' > duplicate.env
      printf 'CR=value\r\n' > carriage-return.env
      printf 'NUL=value\000suffix\n' > nul.env
      for file in insecure.env symlink.env fifo.env malformed.env duplicate.env \
        carriage-return.env nul.env missing.env \
        store-parent/${builtins.baseNameOf runtimeEnvironmentStoreFile}; do
        status=0
        ${pkgs.coreutils}/bin/timeout 2 ${runtimeEnvironmentWrapper} "$PWD/$file" \
          ${pkgs.coreutils}/bin/true 2>/dev/null || status=$?
        if [ "$status" -eq 0 ] || [ "$status" -eq 124 ]; then
          echo "expected prompt rejection of $file, got $status" >&2
          exit 1
        fi
      done

      touch "$out"
    '';

  validator-module-eval =
    assert lib.hasInfix "--durability crash" defaultProviderService.serviceConfig.ExecStart;
    assert lib.hasInfix "--durability power"
      (evalProvider { durability = "power"; }).config.systemd.services.hellas.serviceConfig.ExecStart;
    assert lib.hasInfix "--durability power"
      paidWorkValidatorServices."hellas-validator-devnet-node2".serviceConfig.ExecStart;
    assert
      paidWorkValidators.config.networking.firewall.interfaces.wg0.allowedTCPPorts == [
        9092
        9093
        9094
        31248
        31249
        31250
        31902
        31903
        31904
      ];
    assert loopbackValidators.config.networking.firewall.interfaces.wg0.allowedTCPPorts == [ 31900 ];
    assert validatorsWithoutRpc.config.networking.firewall.interfaces.wg0.allowedTCPPorts == [ 31900 ];
    assert
      !(validatorAssertion "lightClientRpc port range exceeds 65535" overflowingValidatorRpc).assertion;
    assert !(validatorAssertion "lightClientRpc ports overlap" collidingValidatorRpc).assertion;
    assert
      !(validatorAssertion "requires generated validator configs" unconfiguredRuntimeRpc).assertion;
    assert !(validatorAssertion "openFirewall requires" unopenedValidatorRpc).assertion;
    assert
      paidWorkValidators.config.networking.firewall.interfaces.wg0.allowedUDPPorts == [
        31348
        31349
        31350
      ];
    assert validatorsWithoutRpc.config.networking.firewall.interfaces.wg0.allowedUDPPorts == [ ];
    assert !(validatorAssertion "chainSync port range exceeds 65535" overflowingChainSync).assertion;
    assert !(validatorAssertion "chainSync.openFirewall requires" unopenedChainSync).assertion;
    assert
      !(validatorAssertion "world-readable Nix store" (evalValidators {
        nodes = 1;
        seed = 7;
        allowInsecureStoreConfigs = false;
      })).assertion;
    assert
      !(validatorAssertion "require a seed" (evalValidators {
        nodes = 2;
      })).assertion;
    assert
      !(validatorAssertion "outside the Nix store" (runtimeValidators [ "${builtins.storeDir}/v.toml" ]))
      .assertion;
    assert failedValidatorAssertions runtimeValidator == [ ];
    assert failedValidatorAssertions paidWorkValidators == [ ];
    assert runtimeValidator.config.warnings == [ ];
    assert lib.any (lib.hasInfix "world-readable Nix store") paidWorkValidators.config.warnings;
    assert
      validatorConfigPath runtimeValidator.config.systemd.services."hellas-validator-devnet-node0"
      == "%d/validator-config";
    assert
      runtimeValidator.config.systemd.services."hellas-validator-devnet-node0".serviceConfig.LoadCredential
      == [ "validator-config:/run/hellas/validator.toml" ];
    assert lib.hasSuffix "chain validator run --config ${validatorConfig2}"
      paidWorkValidatorServices."hellas-validator-devnet-node2".serviceConfig.ExecStart;
    pkgs.runCommand "hellas-validator-module-eval" { } ''
      command2=${
        lib.escapeShellArg paidWorkValidatorServices."hellas-validator-devnet-node2".serviceConfig.ExecStart
      }
      command3=${
        lib.escapeShellArg paidWorkValidatorServices."hellas-validator-devnet-node3".serviceConfig.ExecStart
      }
      command4=${
        lib.escapeShellArg paidWorkValidatorServices."hellas-validator-devnet-node4".serviceConfig.ExecStart
      }
      loopback_command=${
        lib.escapeShellArg
          loopbackValidators.config.systemd.services."hellas-validator-devnet-node0".serviceConfig.ExecStart
      }
      disabled_command=${
        lib.escapeShellArg
          validatorsWithoutRpc.config.systemd.services."hellas-validator-devnet-node0".serviceConfig.ExecStart
      }
      config2="''${command2##*--config }"
      config3="''${command3##*--config }"
      config4="''${command4##*--config }"
      loopback_config="''${loopback_command##*--config }"
      disabled_config="''${disabled_command##*--config }"

      ${pkgs.gnugrep}/bin/grep -Fx -- '--validator=2' "$config2"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--metrics-port=9092' "$config2"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--metrics-bind-address=10.100.0.10' "$config2"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--metrics-bind-address=127.0.0.1' "$loopback_config"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--light-client-bind=0.0.0.0:31248' "$config2"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--chain-sync-bind=10.100.0.10:31348' "$config2"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--archive-blocks=1500000' "$config2"

      ${pkgs.gnugrep}/bin/grep -Fx -- '--validator=3' "$config3"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--light-client-bind=0.0.0.0:31249' "$config3"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--chain-sync-bind=10.100.0.10:31349' "$config3"

      ${pkgs.gnugrep}/bin/grep -Fx -- '--validator=4' "$config4"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--light-client-bind=0.0.0.0:31250' "$config4"
      ${pkgs.gnugrep}/bin/grep -Fx -- '--chain-sync-bind=10.100.0.10:31350' "$config4"

      ${pkgs.gnugrep}/bin/grep -Fx -- '--light-client-bind=127.0.0.1:31246' "$loopback_config"
      ! ${pkgs.gnugrep}/bin/grep -F -- '--light-client-bind' "$disabled_config"
      ! ${pkgs.gnugrep}/bin/grep -F -- '--chain-sync-bind' "$disabled_config"
      ! ${pkgs.gnugrep}/bin/grep -F -- '--chain-sync-bind' "$loopback_config"
      ! ${pkgs.gnugrep}/bin/grep -F -- '--archive-blocks' "$disabled_config"

      # The unit's own ExecStartPre script, against scratch homes.
      ${pkgs.runtimeShell} ${./validator-state-generation.sh} ${
        lib.escapeShellArg (
          builtins.head (
            lib.splitString " " (
              builtins.head
                validatorsWithoutRpc.config.systemd.services."hellas-validator-devnet-node0".serviceConfig.ExecStartPre
            )
          )
        )
      }

      touch "$out"
    '';
}
