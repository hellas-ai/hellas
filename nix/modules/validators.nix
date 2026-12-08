{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    concatLists
    concatStringsSep
    escapeShellArg
    filterAttrs
    genList
    getExe
    literalExpression
    mapAttrsToList
    mkDefault
    mkEnableOption
    mkIf
    mkMerge
    mkOption
    optionalAttrs
    optionalString
    types
    ;

  cfg = config.services.hellas-chain-validators;
  hellas = import ./hellas.nix { inherit self; };

  localPorts = validator: basePort: genList (i: basePort + validator.nodeOffset + i) validator.nodes;

  bindFor =
    listener: index:
    let
      address = listener.bindAddress;
      host = if lib.hasInfix ":" address then "[${address}]" else address;
    in
    "${host}:${toString (listener.basePort + index)}";

  mkOtelEnv =
    validator:
    hellas.mkOtelEnv {
      inherit lib;
      inherit (validator) otel;
    };

  mkConfigFile =
    validator: index:
    let
      cli = getExe validator.package;
      addressesFlag = optionalString (
        validator.addresses != [ ]
      ) "--addresses ${escapeShellArg (concatStringsSep "," validator.addresses)}";
      seedFlag = optionalString (validator.seed != null) "--seed ${toString validator.seed}";
      networkIdFlag = optionalString (
        validator.networkId != null
      ) "--network-id ${escapeShellArg validator.networkId}";
      genesisFlag = optionalString (
        validator.genesis != null
      ) "--genesis ${escapeShellArg "${validator.genesis}"}";
      relayFlags = concatStringsSep " " (
        map (url: "--relay-url ${escapeShellArg url}") validator.relayUrls
      );
      allocationFlags = concatStringsSep " " (
        map (
          allocation:
          "--genesis-allocation ${escapeShellArg "${allocation.address}:${toString allocation.balance}"}"
        ) validator.genesisAllocations
      );
      lightClientFlag = optionalString validator.lightClientRpc.enable "--light-client-bind ${escapeShellArg (bindFor validator.lightClientRpc index)}";
      chainSyncFlag = optionalString validator.chainSync.enable "--chain-sync-bind ${escapeShellArg (bindFor validator.chainSync index)}";
      archiveFlag = optionalString (
        validator.archiveBlocks != null
      ) "--archive-blocks ${toString validator.archiveBlocks}";
    in
    pkgs.runCommand "hellas-validator-${toString index}.toml" { } ''
      ${cli} chain validator config \
        --validators ${toString validator.totalValidators} \
        --validator ${toString index} \
        --start-port ${toString validator.startPort} \
        ${seedFlag} \
        ${networkIdFlag} \
        ${addressesFlag} \
        ${relayFlags} \
        --metrics-port ${toString (validator.metricsBasePort + index)} \
        --metrics-bind-address ${escapeShellArg validator.metricsBindAddress} \
        ${lightClientFlag} \
        ${chainSyncFlag} \
        ${archiveFlag} \
        ${genesisFlag} \
        ${allocationFlags} \
        > "$out"
      ${cli} chain validator check-config --config "$out"
    '';

  validatorOptions =
    { config, ... }:
    {
      options = {
        enable = mkEnableOption "Hellas validator cluster";
        package = mkOption {
          type = types.package;
          default = self.packages.${pkgs.stdenv.hostPlatform.system}.cli-validator.override {
            otel = config.otel.enable;
          };
          defaultText = literalExpression "self.packages.\${system}.cli-validator";
          description = "Hellas CLI package built with the validator feature.";
        };
        nodes = mkOption {
          type = types.ints.positive;
          default = 6;
          description = "Number of validator processes on this machine.";
        };
        totalValidators = mkOption {
          type = types.ints.positive;
          description = "Total validators in the network; defaults to nodes.";
        };
        nodeOffset = mkOption {
          type = types.ints.unsigned;
          default = 0;
          description = "First validator index assigned to this machine.";
        };
        startPort = mkOption {
          type = types.port;
          default = 31900;
          description = "Base consensus P2P port.";
        };
        metricsBasePort = mkOption {
          type = types.port;
          default = 9090;
          description = "Base Prometheus metrics port.";
        };
        metricsBindAddress = mkOption {
          type = types.strMatching "[0-9A-Fa-f:.]+";
          default = "127.0.0.1";
          example = "10.100.0.10";
          description = "Metrics listener IP. Set the WireGuard IP explicitly for remote scrapers.";
        };
        lightClientRpc = {
          enable = mkEnableOption "a direct light-client RPC listener for every validator";
          bindAddress = mkOption {
            type = types.strMatching "[0-9A-Fa-f:.]+";
            default = "127.0.0.1";
            example = "0.0.0.0";
            description = ''
              Numeric IPv4 or IPv6 address, without brackets, on which each
              validator listens for direct light-client RPC connections.
              Loopback is the safe default; use a private interface address
              explicitly when workers run on another machine.
            '';
          };
          basePort = mkOption {
            type = types.port;
            default = 31246;
            description = ''
              Base light-client RPC port. Validator index N listens on
              basePort + N, so nodeOffset remains stable across machines.
            '';
          };
          openFirewall = mkOption {
            type = types.bool;
            default = false;
            description = ''
              Open the generated light-client RPC ports on the wg0 firewall
              interface. This is deliberately independent from enable and
              defaults off; enable it only for validators serving workers
              over the private deployment network.
            '';
          };
        };
        chainSync = {
          enable = mkEnableOption "a fixed ChainSync (Iroh) listener for every validator";
          bindAddress = mkOption {
            type = types.strMatching "[0-9A-Fa-f:.]+";
            default = "127.0.0.1";
            example = "10.100.0.10";
            description = ''
              Numeric IPv4 or IPv6 address, without brackets, on which each
              validator serves ChainSync to full nodes and indexers. Peers
              dial it as validator-public-key@address:port.
            '';
          };
          basePort = mkOption {
            type = types.port;
            default = 31346;
            description = ''
              Base ChainSync UDP port. Validator index N listens on
              basePort + N, so nodeOffset remains stable across machines.
            '';
          };
          openFirewall = mkOption {
            type = types.bool;
            default = false;
            description = "Open the generated ChainSync UDP ports on the wg0 firewall interface.";
          };
        };
        archiveBlocks = mkOption {
          type = types.nullOr types.ints.positive;
          default = null;
          example = 1500000;
          description = ''
            Finalized blocks each validator's block and certificate archives
            retain. Null keeps the complete archive, whose memory, open files
            and disk grow with every block; full history then has to come
            from an indexer that keeps its own archive.
          '';
        };
        seed = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "Deterministic development validator seed.";
        };
        genesis = mkOption {
          type = types.nullOr types.path;
          default = null;
          description = "Canonical genesis JSON embedded in every validator config.";
        };
        networkId = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Network ID for generated genesis when genesis is not supplied.";
        };
        addresses = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Validator host addresses in canonical genesis order.";
        };
        relayUrls = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Relay or indexer WebSocket origins served by each validator.";
        };
        genesisAllocations = mkOption {
          type = types.listOf (
            types.submodule {
              options = {
                address = mkOption { type = types.str; };
                balance = mkOption { type = types.ints.unsigned; };
              };
            }
          );
          default = [ ];
          description = "Inline allocations for ad-hoc networks without a genesis file.";
        };
        runtimeConfigFiles = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = ''
            Complete validator TOML files supplied at runtime, one per local
            node, normally from sops-nix. Each file is copied into the
            service's private systemd credential directory and never enters
            the Nix store.
          '';
        };
        logLevel = mkOption {
          type = types.str;
          default = "info";
          description = "RUST_LOG directive.";
        };
        environment = mkOption {
          type = types.attrsOf types.str;
          default = { };
          description = "Additional environment variables.";
        };
        stateGeneration = mkOption {
          type = types.int;
          default = 0;
          description = ''
            Idempotent state reset generation. A positive generation deletes
            this validator's chain state once when it changes.
          '';
        };
        durability = mkOption {
          type = types.enum [
            "crash"
            "power"
          ];
          default = "power";
          description = "Passed as --durability. Power flushes consensus and execution storage to the device, so a host crash or power loss cannot roll back a vote this validator already sent. Crash survives only process crashes.";
        };
        home = mkOption {
          type = types.nullOr (types.strMatching "/.*");
          default = null;
          description = "Optional home base for this cluster. Each validator uses a distinct nodeN subdirectory; null uses its systemd StateDirectory.";
        };
        chain = mkOption {
          type = types.nullOr (types.enum [ "devnet" ]);
          default = null;
          description = "Compiled chain; null uses the binary default.";
        };
        chainConfig = mkOption {
          type = types.nullOr (types.strMatching "/.*");
          default = null;
          description = "Authenticated custom chain profile outside the Nix store.";
        };
        memoryMax = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "2G";
          description = "Optional systemd MemoryMax for each validator.";
        };
        otel = hellas.otelOptions {
          inherit lib;
          cfg = config.otel;
          serviceName = "hellas-validator";
        };
      };

      config.totalValidators = mkDefault config.nodes;
    };

  enabledValidators = filterAttrs (_: validator: validator.enable) cfg;
in
{
  options.services.hellas-chain-validators = mkOption {
    type = types.attrsOf (types.submodule validatorOptions);
    default = { };
    description = "Hellas validator clusters keyed by deployment name.";
  };

  config = mkIf (enabledValidators != { }) {
    assertions = concatLists (
      mapAttrsToList (name: validator: [
        {
          assertion =
            validator.addresses == [ ] || builtins.length validator.addresses == validator.totalValidators;
          message = "services.hellas-chain-validators.${name}.addresses must contain one entry per validator.";
        }
        {
          assertion = validator.genesis == null || validator.seed != null;
          message = "services.hellas-chain-validators.${name}.genesis requires a deterministic seed.";
        }
        {
          assertion = validator.genesis == null || validator.networkId == null;
          message = "services.hellas-chain-validators.${name}.networkId cannot be combined with genesis.";
        }
        {
          assertion = validator.chain == null || validator.chainConfig == null;
          message = "services.hellas-chain-validators.${name}.chain and chainConfig are mutually exclusive.";
        }
        {
          assertion =
            validator.chainConfig == null || hellas.runtimePathIsOutsideStore lib validator.chainConfig;
          message = "services.hellas-chain-validators.${name}.chainConfig must be runtime data outside the Nix store.";
        }
        {
          assertion = validator.home == null || hellas.runtimePathIsOutsideStore lib validator.home;
          message = "services.hellas-chain-validators.${name}.home must be runtime data outside the Nix store.";
        }
        {
          assertion = validator.genesis == null || validator.genesisAllocations == [ ];
          message = "services.hellas-chain-validators.${name} cannot combine genesis with genesisAllocations.";
        }
        {
          assertion =
            validator.runtimeConfigFiles == [ ]
            || builtins.length validator.runtimeConfigFiles == validator.nodes;
          message = "services.hellas-chain-validators.${name}.runtimeConfigFiles must contain one file per local node.";
        }
        {
          assertion =
            validator.runtimeConfigFiles == [ ]
            || (
              validator.seed == null
              && validator.genesis == null
              && validator.genesisAllocations == [ ]
              && validator.addresses == [ ]
              && validator.relayUrls == [ ]
            );
          message = "services.hellas-chain-validators.${name}.runtimeConfigFiles cannot be combined with generated-config options.";
        }
        {
          assertion = validator.runtimeConfigFiles == [ ] || !validator.lightClientRpc.enable;
          message = "services.hellas-chain-validators.${name}.lightClientRpc.enable requires generated validator configs.";
        }
        {
          assertion =
            !validator.lightClientRpc.enable
            || validator.lightClientRpc.basePort + validator.nodeOffset + validator.nodes - 1 <= 65535;
          message = "services.hellas-chain-validators.${name}.lightClientRpc port range exceeds 65535.";
        }
        {
          assertion =
            !validator.lightClientRpc.enable
            ||
              lib.intersectLists (localPorts validator validator.lightClientRpc.basePort) (
                localPorts validator validator.startPort ++ localPorts validator validator.metricsBasePort
              ) == [ ];
          message = "services.hellas-chain-validators.${name}.lightClientRpc ports overlap consensus or metrics ports.";
        }
        {
          assertion = validator.lightClientRpc.enable || !validator.lightClientRpc.openFirewall;
          message = "services.hellas-chain-validators.${name}.lightClientRpc.openFirewall requires lightClientRpc.enable.";
        }
        {
          assertion = validator.runtimeConfigFiles == [ ] || !validator.chainSync.enable;
          message = "services.hellas-chain-validators.${name}.chainSync.enable requires generated validator configs.";
        }
        {
          assertion =
            !validator.chainSync.enable
            || validator.chainSync.basePort + validator.nodeOffset + validator.nodes - 1 <= 65535;
          message = "services.hellas-chain-validators.${name}.chainSync port range exceeds 65535.";
        }
        {
          assertion = validator.chainSync.enable || !validator.chainSync.openFirewall;
          message = "services.hellas-chain-validators.${name}.chainSync.openFirewall requires chainSync.enable.";
        }
      ]) enabledValidators
    );

    networking.firewall.interfaces.wg0.allowedUDPPorts = concatLists (
      mapAttrsToList (
        _: validator:
        lib.optionals (validator.chainSync.enable && validator.chainSync.openFirewall) (
          localPorts validator validator.chainSync.basePort
        )
      ) enabledValidators
    );

    networking.firewall.interfaces.wg0.allowedTCPPorts = concatLists (
      mapAttrsToList (
        _: validator:
        lib.optionals (
          !(builtins.elem validator.metricsBindAddress [
            "127.0.0.1"
            "::1"
          ])
        ) (localPorts validator validator.metricsBasePort)
        ++ localPorts validator validator.startPort
        ++ lib.optionals (validator.lightClientRpc.enable && validator.lightClientRpc.openFirewall) (
          localPorts validator validator.lightClientRpc.basePort
        )
      ) enabledValidators
    );

    systemd.services = mkMerge (
      mapAttrsToList (
        name: validator:
        builtins.listToAttrs (
          genList (
            localIndex:
            let
              index = validator.nodeOffset + localIndex;
              serviceName = "hellas-validator-${name}-node${toString index}";
              stateDirectory = "hellas-validator-${name}/node${toString index}";
              home =
                if validator.home == null then
                  "/var/lib/${stateDirectory}"
                else
                  "${validator.home}/node${toString index}";
              usesRuntimeConfig = validator.runtimeConfigFiles != [ ];
              configFile = if usesRuntimeConfig then "%d/validator-config" else mkConfigFile validator index;
              chainArgs =
                optionalString (validator.chain != null) " --chain ${escapeShellArg validator.chain}"
                + optionalString (
                  validator.chainConfig != null
                ) " --chain-config ${escapeShellArg validator.chainConfig}";
            in
            {
              name = serviceName;
              value = {
                description = "Hellas Validator ${name} Node ${toString index}";
                unitConfig.RequiresMountsFor = [
                  home
                ]
                ++ lib.optional (validator.chainConfig != null) validator.chainConfig;
                wantedBy = [ "multi-user.target" ];
                after = [ "network-online.target" ];
                wants = [ "network-online.target" ];
                environment = mkOtelEnv validator // validator.environment // { RUST_LOG = validator.logLevel; };
                startLimitBurst = 5;
                startLimitIntervalSec = 60;
                serviceConfig = {
                  ExecStart = "${getExe validator.package} --home ${escapeShellArg home} --durability ${validator.durability} chain validator run --config ${configFile}${chainArgs}";
                  Type = "simple";
                  Restart = "on-failure";
                  RestartSec = 5;
                  DynamicUser = true;
                  StateDirectory = stateDirectory;
                  ReadWritePaths = lib.optional (validator.home != null) home;
                  CapabilityBoundingSet = [ "" ];
                  AmbientCapabilities = [ "" ];
                  NoNewPrivileges = true;
                  LockPersonality = true;
                  MemoryDenyWriteExecute = true;
                  RestrictRealtime = true;
                  RestrictSUIDSGID = true;
                  RestrictNamespaces = true;
                  RestrictAddressFamilies = [
                    "AF_INET"
                    "AF_INET6"
                    "AF_UNIX"
                  ];
                  RemoveIPC = true;
                  PrivateTmp = true;
                  PrivateDevices = true;
                  PrivateUsers = true;
                  PrivateMounts = true;
                  ProtectSystem = "strict";
                  ProtectHome = true;
                  ProtectHostname = true;
                  ProtectClock = true;
                  ProtectKernelLogs = true;
                  ProtectKernelModules = true;
                  ProtectKernelTunables = true;
                  ProtectControlGroups = true;
                  ProtectProc = "invisible";
                  ProcSubset = "pid";
                  DeviceAllow = "";
                  DevicePolicy = "closed";
                  SystemCallArchitectures = "native";
                  SystemCallFilter = [
                    "@system-service"
                    "~@privileged"
                    "~@resources"
                  ];
                  UMask = "0077";
                }
                // optionalAttrs usesRuntimeConfig {
                  LoadCredential = [
                    "validator-config:${builtins.elemAt validator.runtimeConfigFiles localIndex}"
                  ];
                }
                // optionalAttrs (validator.memoryMax != null) { MemoryMax = validator.memoryMax; }
                // optionalAttrs (validator.stateGeneration > 0) {
                  # Runs as the service user, so the recreated state stays its own.
                  ExecStartPre = pkgs.writeShellScript "${serviceName}-state-generation" ''
                    set -eu
                    home=${escapeShellArg home}
                    generation=${toString validator.stateGeneration}
                    if [ "$(cat "$home/.state-generation" 2>/dev/null)" != "$generation" ]; then
                      rm -rf "$home/chains"
                      echo "$generation" > "$home/.state-generation.new"
                      mv "$home/.state-generation.new" "$home/.state-generation"
                    fi
                  '';
                };
              };
            }
          ) validator.nodes
        )
      ) enabledValidators
    );
  };
}
