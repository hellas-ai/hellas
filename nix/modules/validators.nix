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

  # Deletes the selected chain's validator state when its per-chain generation
  # marker names a different generation. Anything unclear stops without deleting.
  stateGenerationScript =
    validator: chainArgs:
    pkgs.writeShellScript "hellas-validator-state-generation" ''
      set -eu
      LC_ALL=C
      home=$1
      generation=$2
      legacy_marker=$home/.state-generation

      refuse() {
        printf 'state generation: %s\n' "$@" "not starting; no chain state was deleted" >&2
        exit 1
      }
      exists() { [ -e "$1" ] || [ -L "$1" ]; }
      readable_dir() { [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ]; }
      record() {
        printf '%s\n' "$1" > "$marker.new" \
          && sync "$marker.new" \
          && mv -fT "$marker.new" "$marker" \
          && sync "$home"
      }
      read_marker() {
        local file=$1 content
        [ ! -L "$file" ] && [ -f "$file" ] || refuse "$file is not a regular file"
        content=$(tr '\000' '?' < "$file") || refuse "cannot read $file"
        if [[ $content =~ ^[[:space:]]*(0|[1-9][0-9]*)[[:space:]]*$ ]]; then
          current=''${BASH_REMATCH[1]}
        else
          refuse "$file is empty or malformed" \
            "to keep existing state, write $generation to $marker; to reset it, write 0 to $marker"
        fi
      }
      remove_legacy() {
        if ! { rm -f -- "$legacy_marker" && sync "$home"; }; then
          echo "state generation: warning: could not remove legacy $legacy_marker" >&2
        fi
      }
      legacy_unambiguous() {
        local entry name ok=0
        shopt -s nullglob dotglob
        for entry in "$home/chains"/*; do
          [ "''${entry##*/}" = "$key" ] || ok=1
        done
        for entry in "$home/.state-generation-"*; do
          name=''${entry##*/}
          [ "$name" = ".state-generation-$key" ] || [ "$name" = ".state-generation-$key.new" ] || ok=1
        done
        shopt -u nullglob dotglob
        return "$ok"
      }

      # Resolve the selected chain before any marker decision, including generation 0.
      key=$(${getExe validator.package} --home "$home" chain validator state-key${chainArgs}) \
        || refuse "cannot determine the selected chain"
      [[ $key =~ ^[0-9a-f]{64}$ ]] || refuse "unexpected chain state key"
      marker=$home/.state-generation-$key

      if [ "$generation" -le 0 ]; then
        exists "$marker" && exit 0
        if exists "$legacy_marker"; then
          readable_dir "$home" || exit 0
          if exists "$home/chains" && ! readable_dir "$home/chains"; then
            exit 0
          fi
          if legacy_unambiguous; then
            if [ ! -L "$legacy_marker" ] && [ -f "$legacy_marker" ]; then
              content=$(tr '\000' '?' < "$legacy_marker" 2>/dev/null || true)
              if [[ $content =~ ^[[:space:]]*0[[:space:]]*$ ]]; then
                if record 0; then remove_legacy; else
                  echo "state generation: warning: could not migrate generation 0 to $marker" >&2
                fi
              fi
            fi
            exit 0
          fi
          exists "$home/chains/$key" && exit 0
        fi
        record 0 || echo "state generation: warning: could not record generation 0 in $marker" >&2
        exit 0
      fi

      readable_dir "$home" || refuse "cannot read $home"
      for directory in "$home/chains" "$home/chains/$key"; do
        if exists "$directory" && ! { [ -d "$directory" ] && [ -x "$directory" ]; }; then
          refuse "cannot read $directory"
        fi
      done
      state=$home/chains/$key/validator

      current=
      migrating_legacy=0
      if exists "$marker"; then
        read_marker "$marker"
        [ "$current" = "$generation" ] && exit 0
      elif exists "$legacy_marker"; then
        if exists "$home/chains" && ! readable_dir "$home/chains"; then
          refuse "cannot read $home/chains"
        fi
        if legacy_unambiguous; then
          read_marker "$legacy_marker"
          migrating_legacy=1
          if [ "$current" = "$generation" ]; then
            record "$generation"
            remove_legacy
            exit 0
          fi
          if exists "$state"; then
            refuse "legacy $legacy_marker ($current) differs from generation $generation while $state exists" \
              "a legacy marker cannot authorize deleting chain state; to keep that state, write $generation to $marker; to reset it, write 0 to $marker"
          fi
        elif exists "$state"; then
          refuse "$legacy_marker cannot be associated unambiguously with chain $key while $state exists" \
            "to keep that state, write $generation to $marker; to reset it, write 0 to $marker"
        fi
      fi

      if exists "$state"; then
        if [ -z "$current" ]; then
          refuse "$marker is missing but $state exists" \
            "to keep that state, write $generation to $marker; to reset it, write 0"
        fi
        echo "state generation: changed from $current to $generation; deleting $state" >&2
        rm -rf -- "$state"
      fi
      record "$generation"
      if [ "$migrating_legacy" = 1 ]; then
        remove_legacy
      fi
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
          description = ''
            Deterministic seed for the generated configs. Anyone who knows the
            seed can derive every validator key and threshold share, so this is
            for development and test networks only.
          '';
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
            the Nix store. Required unless allowInsecureStoreConfigs is set.

            For an existing committee (such as the compiled devnet), supply that
            committee's validator TOML files. For a new committee,
            `chain validator generate-network` creates the files in one run, and
            `chainConfig` must point to the matching profile built from its
            `genesis.json` and `chain validator export-trust`. Listener and
            relay settings (light_client_bind, chain_sync_bind, relay_urls)
            belong in the TOML files.
          '';
        };
        allowInsecureStoreConfigs = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Generate validator configs at build time when runtimeConfigFiles is
            empty. The configs contain private validator keys and threshold
            shares and land in the Nix store, where every local user can read
            them and from where they can be copied to binary caches. For
            development and test networks only.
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
            this validator's state for the selected chain once when it changes.
            State of other chains in the same home is kept.

            The current generation is recorded per chain in
            `.state-generation-<state-key>` in the validator's home (outside
            `chains/`). A legacy `.state-generation` file is migrated only when
            no other chain exists in the home and it matches the configured
            generation (or no validator state exists yet); a mismatched legacy
            marker never deletes retained state. If the marker is unreadable or
            malformed, is ambiguous across multiple chains, differs from the
            configured generation while only a legacy marker exists, or is
            missing although the selected chain has state, the service refuses
            to start and deletes nothing. To keep existing state under the
            current configuration, write the configured `stateGeneration` to
            the `.state-generation-<state-key>` path printed in the refusal
            message (or resolved with the service's `--chain-config`/`--chain`
            via `hellas chain validator state-key`). To reset it on the next
            start under a positive `stateGeneration`, write `0` to that file.
          '';
        };
        durability = mkOption {
          type = types.enum [
            "crash"
            "power"
          ];
          default = "power";
          description = "Passed as --durability for Hellas journals and content. Commonware flushes consensus and execution storage at durability barriers in both modes.";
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
          assertion = validator.runtimeConfigFiles != [ ] || validator.allowInsecureStoreConfigs;
          message = ''
            services.hellas-chain-validators.${name} has no runtimeConfigFiles, so its private validator keys would be generated into the world-readable Nix store.
            Supply one runtime TOML per local node in runtimeConfigFiles, outside the store. For a development or test network only, set allowInsecureStoreConfigs = true.
          '';
        }
        {
          # Each node's config comes from its own command, which without a seed
          # draws keys for a whole committee that no other node shares.
          assertion =
            validator.runtimeConfigFiles != [ ]
            || !validator.allowInsecureStoreConfigs
            || validator.seed != null;
          message = "services.hellas-chain-validators.${name}: generated configs require a seed; without one every node gets unrelated random keys and the nodes do not form one validator set.";
        }
        {
          assertion = lib.all (hellas.runtimePathIsOutsideStore lib) validator.runtimeConfigFiles;
          message = "services.hellas-chain-validators.${name}.runtimeConfigFiles must be absolute runtime paths outside the Nix store.";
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

    warnings = concatLists (
      mapAttrsToList (
        name: validator:
        lib.optional (validator.runtimeConfigFiles == [ ] && validator.allowInsecureStoreConfigs)
          "services.hellas-chain-validators.${name}: private validator keys are predictable from the seed and stored in the world-readable Nix store. Never use this on a network with real value."
      ) enabledValidators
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
                  # Runs as the service user, so the recreated state stays its own.
                  ExecStartPre = [
                    "${stateGenerationScript validator chainArgs} ${escapeShellArg home} ${toString validator.stateGeneration}"
                  ];
                }
                // optionalAttrs usesRuntimeConfig {
                  LoadCredential = [
                    "validator-config:${builtins.elemAt validator.runtimeConfigFiles localIndex}"
                  ];
                }
                // optionalAttrs (validator.memoryMax != null) { MemoryMax = validator.memoryMax; };
              };
            }
          ) validator.nodes
        )
      ) enabledValidators
    );
  };
}
