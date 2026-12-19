{
  self,
  hellas ? import ./hellas.nix { inherit self; },
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkIf mkOption types;
  cfg = config.services.hellas;
  inherit (cfg) gateway;
  hellasLib = import ../lib { inherit pkgs; };
  normalizeRuntimePath = hellas.lexicallyNormalizeAbsolutePath lib;
  pathWithin =
    root: path:
    let
      normalizedRoot = normalizeRuntimePath root;
      normalizedPath = normalizeRuntimePath path;
    in
    normalizedRoot == "/"
    || normalizedPath == normalizedRoot
    || lib.hasPrefix "${normalizedRoot}/" normalizedPath;
  outsideManagedRoots = roots: path: !(lib.any (root: pathWithin root path) roots);
  precompiled = cfg.precompiled != [ ];
  stores = map toString cfg.precompiled;
  paid = cfg.settings.paid_policy or { };
  # Only provider configuration expands these references. Never import a
  # derivation during evaluation or replace the owner's Fetch admissions.
  providerSettings = lib.recursiveUpdate cfg.settings (
    lib.optionalAttrs precompiled (
      {
        execution.native = {
          inherit stores;
          compile = false;
        };
      }
      // lib.optionalAttrs (cfg.settings ? paid_policy) {
        paid_policy.invocation_policy.admissions =
          builtins.filter (rule: rule.kind != "compute") (paid.invocation_policy.admissions or [ ])
          ++ map (store: {
            kind = "compute";
            precompiled = store;
          }) stores;
      }
    )
  );
  providerConfig = hellas.mkConfiguration {
    inherit pkgs;
    name = "hellas-provider.toml";
    inherit (cfg) configFile;
    settings = providerSettings;
  };
  gatewayConfig = hellas.mkConfiguration {
    inherit pkgs;
    name = "hellas-gateway.toml";
    inherit (gateway) settings configFile;
  };
  settingStrings =
    value:
    if builtins.isString value then
      [ value ]
    else if builtins.isAttrs value then
      lib.concatMap settingStrings (lib.attrValues value)
    else if builtins.isList value then
      lib.concatMap settingStrings value
    else
      [ ];
  settingsSafe =
    settings:
    lib.all outsideStoreString (settingStrings settings)
    && lib.all (
      backend:
      !(backend ? access)
      && !(backend.upstream or { } ? secret)
      && lib.all (credential: !(credential ? secret)) (backend.upstream.credentials or [ ])
    ) (lib.attrValues (settings.backends or { }));
  selectorPackage =
    model:
    let
      parts = lib.splitString "@" model;
    in
    if builtins.length parts > 1 then lib.concatStringsSep "@" (lib.init parts) else model;
  modelPaths =
    settings:
    lib.filter (lib.hasPrefix "/") (map selectorPackage (settings.models or [ ]))
    ++ lib.concatMap (
      backend: lib.optionals ((backend.kind or "") == "local") (backend.content or [ ])
    ) (lib.attrValues (settings.backends or { }))
    ++ lib.concatMap (
      route:
      lib.optional ((route.kind or "") == "model" && !(lib.hasPrefix "hf://" route.package)) route.package
    ) (settings.routes or [ ])
    ++ lib.concatMap (
      resource:
      lib.optional (
        (resource.kind.kind or "") == "model" && !(lib.hasPrefix "hf://" resource.kind.package)
      ) resource.kind.package
    ) (settings.resources or [ ]);
  settingPaths =
    settings:
    modelPaths settings
    ++ lib.filter (path: !(lib.hasPrefix "credential:" path)) (
      lib.mapAttrsToList (_: upstream: upstream.key_file) (settings.upstreams or { })
    );
  # Catena compiles generated shared objects below TMPDIR and dlopens them.
  providerScratch =
    if cfg.scratchDir == null then "/run/hellas" else normalizeRuntimePath cfg.scratchDir;
  providerWritablePaths =
    lib.optional (outsideManagedRoots [ hellasLib.defaultStateDir ] cfg.home) (
      normalizeRuntimePath cfg.home
    )
    ++ lib.optional (cfg.scratchDir != null) (normalizeRuntimePath cfg.scratchDir);
  gatewayContentPaths = modelPaths gateway.settings;
  gatewayWritablePaths = lib.optional (!(pathWithin "/var/lib/hellas-gateway" gateway.home)) (
    normalizeRuntimePath gateway.home
  );
  providerGpuConfigured = hellas.catenaPlatform pkgs && cfg.enable;
  gatewayGpuConfigured =
    hellas.catenaPlatform pkgs
    && (
      gateway.configFile != null
      || lib.any (
        model:
        !(lib.hasInfix "@" model)
        || builtins.match "hf://[^@]+@[[:xdigit:]]{40}(/.*[.][gG][gG][uU][fF])?" model != null
      ) (gateway.settings.models or [ ])
      || lib.any (backend: (backend.kind or "") == "local") (
        lib.attrValues (gateway.settings.backends or { })
      )
    );
  inherit (hellasLib) cudaToolkit;
  rocmToolkit = hellasLib.mkRocmToolkit cfg.rocmPackages;
  nvidiaDriverEnabled = builtins.elem "nvidia" config.services.xserver.videoDrivers;
  useCuda = nvidiaDriverEnabled;
  useHip = !nvidiaDriverEnabled;
  gpuPackages =
    lib.optionals useHip [ rocmToolkit ]
    ++ lib.optionals useCuda [
      cudaToolkit
      pkgs.cudaPackages.backendStdenv.cc
    ];
  # The ROCm toolkit's lib/ carries its own glibc, which would replace the
  # binary's loader-matched libc; HIP is found via ROCM_PATH/HIP_PATH instead.
  gpuLibraryPath =
    lib.optionals useCuda [
      "${cudaToolkit}/lib"
      "/run/opengl-driver/lib"
    ]
    ++ lib.optional (cfg.environment ? LD_LIBRARY_PATH) (toString cfg.environment.LD_LIBRARY_PATH);
  inherit (builtins.head cfg.precompiled) runtime;
  providerEnvironment =
    if !precompiled then
      gpuEnvironment
    else if useHip then
      {
        ROCM_PATH = runtime;
        HIP_PATH = runtime;
      }
    else
      {
        CUDA_PATH = runtime;
        LD_LIBRARY_PATH = lib.concatStringsSep ":" (
          [
            "${runtime}/lib"
            "/run/opengl-driver/lib"
          ]
          ++ lib.optional (cfg.environment ? LD_LIBRARY_PATH) (toString cfg.environment.LD_LIBRARY_PATH)
        );
      };
  gpuEnvironment =
    lib.optionalAttrs useHip rocmEnvironment
    // lib.optionalAttrs useCuda {
      CUDA_PATH = cudaToolkit;
      NVCC_CCBIN = "${pkgs.cudaPackages.backendStdenv.cc}/bin/c++";
    }
    // lib.optionalAttrs (gpuLibraryPath != [ ]) {
      LD_LIBRARY_PATH = lib.concatStringsSep ":" gpuLibraryPath;
    };
  rocmEnvironment = {
    ROCM_PATH = rocmToolkit;
    HIP_PATH = rocmToolkit;
    HIP_CLANG_PATH = "${rocmToolkit}/bin";
    DEVICE_LIB_PATH = "${rocmToolkit}/amdgcn/bitcode";
    HIP_FLAGS = "--rocm-path=${rocmToolkit} --rocm-device-lib-path=${rocmToolkit}/amdgcn/bitcode";
  };
  outsideStorePath = hellas.runtimePathIsOutsideStore lib;
  outsideStoreString = hellas.runtimeStringIsOutsideStore lib;
  userEnvironmentStrings = lib.filter builtins.isString (lib.attrValues cfg.environment);
  runtimePaths =
    service:
    [ service.home ]
    ++ lib.attrValues service.credentials
    ++ lib.filter (path: path != null) [
      service.configFile
      service.chainConfig
      service.passkey
      service.environmentFile
      (service.identityFile or null)
      (service.scratchDir or null)
    ]
    ++ lib.optionals service.enable (settingPaths service.settings);
  providerRuntimePaths = runtimePaths cfg;
  gatewayRuntimePaths = lib.optionals gateway.enable (runtimePaths gateway);
  gpuDeviceAccess = {
    # DynamicUser does not inherit an interactive user's device groups.
    # The cgroup rule covers every DRM render node without baking a
    # device number into the module; /dev/kfd is ROCm's compute device.
    SupplementaryGroups = [
      "render"
      "video"
    ];
    DeviceAllow =
      lib.optionals useHip (
        [ "/dev/kfd rw" ]
        # ROCm needs a GPU's render node to use it, so listing nodes confines
        # the provider to those GPUs even though /dev/kfd lists every one.
        ++ (
          if cfg.gpuRenderNodes == [ ] then [ "char-drm rw" ] else map (node: "${node} rw") cfg.gpuRenderNodes
        )
      )
      ++ lib.optionals useCuda [
        "char-nvidia-frontend rw"
        "char-nvidiactl rw"
        "char-nvidia-uvm rw"
        "char-nvidia-caps rw"
      ];
  };
in
{
  options.services.hellas =
    hellas.commonOptions {
      inherit lib;
      package = (hellas.normalCliPackage pkgs).override { otel = cfg.otel.enable; };
      inherit (cfg) otel;
      packageDescription = ''
        The hellas CLI used to run the serve daemon. Local Catena execution is
        currently available only on x86_64-linux because the packaged provider
        runtime currently targets that platform.
      '';
    }
    // hellas.serveOptions { inherit lib pkgs; }
    // hellas.configurationOptions { inherit lib pkgs; }
    // {
      gateway = hellas.gatewayOptions { inherit lib pkgs; } // {
        package = mkOption {
          type = types.package;
          default = cfg.package;
          defaultText = lib.literalMD ''
            `services.hellas.package`: the platform's default node CLI.
          '';
          description = "The hellas CLI used to run the HTTP gateway.";
        };
      };
      precompiled = mkOption {
        type = types.listOf types.package;
        default = [ ];
        description = ''
          Native program stores built by hellasLib.precompiled for this provider.
          A nonempty list disables compilation, installs only the GPU runtime
          and supplies the Compute admissions for settings.paid_policy.
        '';
      };
      rocmPackages = mkOption {
        type = types.raw;
        default = pkgs.rocmPackages;
        defaultText = lib.literalExpression "pkgs.rocmPackages";
        description = ''
          ROCm package set from which the HIP toolkit is assembled when the
          HIP backend is used. It must provide clang, clr, hip-common, hipcc,
          rocm-core, rocm-device-libs and rocm-runtime.
        '';
      };
      environmentFile = mkOption {
        type = types.nullOr (types.strMatching "/.*");
        default = null;
        example = "/run/secrets/hellas-provider.env";
        description = ''
          Optional systemd EnvironmentFile for provider-only secrets such as
          an OpenAI Fetch API key. Its contents remain outside the Nix store.
          Pass a plain absolute path; never interpolate a Nix path or a
          builtins.readFile result, which would copy or read the secret during
          evaluation before this module can validate the path.
        '';
      };
      identityFile = mkOption {
        type = types.nullOr (types.strMatching "/.*");
        default = null;
        example = "/var/lib/hellas-secrets/identity.cred";
        description = ''
          Provider device identity, delivered as a systemd credential and
          passed as --identity. It must already exist; without it the provider
          creates `identity` in its home on first start. The identity signs
          channel and transcript state kept in the home, so keep or replace
          the two together: never reuse an identity with a lost or restored
          home.
        '';
      };
      encryptCredentials = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Deliver the provider's configFile, passkey, identityFile and named
          credentials with LoadCredentialEncrypted, so each path is a
          `systemd-creds encrypt` blob (for example TPM-sealed) rather than
          plaintext.
        '';
      };
      gpuRenderNodes = mkOption {
        type = types.listOf (types.strMatching "/dev/dri/renderD[0-9]+");
        default = [ ];
        example = [ "/dev/dri/renderD129" ];
        description = ''
          HIP only. DRM render nodes the provider may use. Empty allows every
          DRM node. Pair with HIP_VISIBLE_DEVICES/ROCR_VISIBLE_DEVICES in
          `environment` so the runtime's current device is one of these.
        '';
      };
      scratchDir = mkOption {
        type = types.nullOr (types.strMatching "/.*");
        default = null;
        example = "/var/tmp/hellas";
        description = ''
          Executable on-disk directory for Catena's compiler scratch (TMPDIR),
          which the provider dlopens. Null uses its private RuntimeDirectory,
          a tmpfs charged to the unit's memory. Provision it writable by the
          service, on a filesystem not mounted noexec.
        '';
      };
      memoryMaxBytes = mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        example = 137438953472;
        description = ''
          Optional systemd MemoryMax byte ceiling for the complete provider
          unit. Set settings.execution.session_asset_bytes below this ceiling
          to leave headroom for the runtime, compiler, child workers and
          non-asset allocations. The native default asset bound is 128 GiB. The service
          never uses swap and an OOM kills the whole unit before
          Restart=on-failure restarts it.
        '';
      };
    };

  config = mkIf (cfg.enable || gateway.enable) {
    assertions = [
      {
        assertion = lib.all (
          name:
          builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" name != null
          && !(builtins.elem name [
            "hellas-config"
            "owner-passkey"
          ])
        ) ((lib.attrNames cfg.credentials) ++ (lib.attrNames gateway.credentials));
        message = "services.hellas credential names must be simple names other than reserved hellas-config/owner-passkey.";
      }

      {
        assertion = !precompiled || (cfg.configFile == null && providerGpuConfigured);
        message = "services.hellas.precompiled requires a local Compute provider configured through settings.";
      }
      {
        assertion = lib.all (
          store:
          lib.hasInfix (if useHip then "-hip-" else "-cuda-") store.evaluator && store.runtime == runtime
        ) cfg.precompiled;
        message = "services.hellas.precompiled stores must use the same runtime and match the provider GPU.";
      }
      {
        assertion = cfg.gpuRenderNodes == [ ] || useHip;
        message = "services.hellas.gpuRenderNodes applies to the HIP backend only.";
      }
      {
        assertion = !cfg.enable || cfg.configFile == null || cfg.settings == { };
        message = "services.hellas.settings and configFile are mutually exclusive.";
      }
      {
        assertion = !cfg.enable || providerConfig == null || cfg.passkey != null;
        message = "services.hellas declarative configuration requires the owner passkey.";
      }
      {
        assertion = !gateway.enable || gateway.configFile == null || gateway.settings == { };
        message = "services.hellas.gateway.settings and configFile are mutually exclusive.";
      }
      {
        assertion =
          (!cfg.enable || settingsSafe cfg.settings) && (!gateway.enable || settingsSafe gateway.settings);
        message = "services.hellas settings must use runtime paths outside the Nix store and cannot embed secret/access values; use a private runtime configFile for credentials.";
      }

      {
        assertion = cfg.otel.enable || (cfg.metricsPort == null && gateway.metricsPort == null);
        message = "services.hellas metrics ports require otel.enable and packages built with the otel feature.";
      }
      {
        assertion = pkgs.stdenv.hostPlatform.isLinux;
        message = "services.hellas is only supported on Linux.";
      }
      {
        assertion = lib.all outsideStorePath (providerRuntimePaths ++ gatewayRuntimePaths);
        message = "services.hellas home, identity, key files, environment and model paths must be runtime data outside the Nix store.";
      }
      {
        assertion = lib.all outsideStoreString userEnvironmentStrings;
        message = "services.hellas.environment string values must not use file: URIs or point into the Nix store; use runtime paths or an EnvironmentFile for provider and gateway runtime data.";
      }
      {
        assertion = !cfg.enable || lib.all (path: path != "/") providerWritablePaths;
        message = "services.hellas.home must not expose the filesystem root as writable.";
      }
      {
        assertion = !gateway.enable || lib.all (path: path != "/") gatewayWritablePaths;
        message = "services.hellas.gateway writable journal paths must not expose the filesystem root as writable.";
      }
      {
        assertion = hellas.extraArgsAreSafe lib hellas.protectedServeExtraArgs cfg.extraArgs;
        message = "services.hellas.extraArgs may not override module-managed runtime, content, identity, trust, or configuration flags; use the corresponding option instead.";
      }
      {
        assertion = cfg.chain == null || cfg.chainConfig == null;
        message = "services.hellas.chain and chainConfig are mutually exclusive.";
      }
      {
        assertion = gateway.chain == null || gateway.chainConfig == null;
        message = "services.hellas.gateway.chain and chainConfig are mutually exclusive.";
      }
      {
        assertion = hellas.extraArgsAreSafe lib hellas.protectedGatewayExtraArgs gateway.extraArgs;
        message = "services.hellas.gateway.extraArgs may not override module-managed runtime, content, identity, trust, or configuration flags; use the corresponding option instead.";
      }
      {
        assertion = !gateway.enable || gateway.settings != { } || gateway.configFile != null;
        message = "services.hellas.gateway requires settings or configFile.";
      }
      {
        assertion =
          lib.all (model: lib.hasPrefix "/" model || lib.hasInfix "@" model) (
            (cfg.settings.models or [ ]) ++ (gateway.settings.models or [ ])
          )
          && lib.all (path: lib.hasPrefix "/" path) (
            settingPaths cfg.settings ++ settingPaths gateway.settings
          );
        message = "services.hellas model and credential paths must be absolute runtime paths.";
      }
    ];

    systemd.services.hellas = mkIf cfg.enable {
      description = "Hellas node server";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      unitConfig = lib.optionalAttrs (providerRuntimePaths != [ ]) {
        # Pull in external model/content mounts even when they are declared
        # `nofail`; starting against an empty mountpoint would index the wrong
        # filesystem and make an otherwise satisfiable environment disappear.
        RequiresMountsFor = providerRuntimePaths;
      };
      path = lib.optionals (providerGpuConfigured && !precompiled) gpuPackages;
      environment = hellas.renderEnvironment (
        hellas.mkOtelEnv {
          inherit lib;
          inherit (cfg) otel;
        }
        // cfg.environment
        // {
          HOME = hellasLib.defaultStateDir;
          # CacheDirectory is deliberately mounted noexec for a DynamicUser,
          # so compiler scratch defaults to the private, ephemeral
          # RuntimeDirectory instead.
          TMPDIR = providerScratch;
          XDG_CACHE_HOME = "/var/cache/hellas";
        }
        // lib.optionalAttrs providerGpuConfigured providerEnvironment
      );
      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [ "${cfg.package}/bin/hellas" ]
          ++ hellas.mkServeArgs {
            inherit lib;
            serve = cfg // {
              configFile = providerConfig;
              passkey = if cfg.passkey == null then null else "%d/owner-passkey";
              identity = if cfg.identityFile == null then null else "%d/identity";
            };
            inherit (cfg) otel;
          }
        );
        ${if cfg.encryptCredentials then "LoadCredentialEncrypted" else "LoadCredential"} =
          hellas.loadCredentials lib cfg
          ++ lib.optional (cfg.identityFile != null) "identity:${cfg.identityFile}";
        Restart = "on-failure";
        DynamicUser = true;
        RuntimeDirectory = "hellas";
        RuntimeDirectoryMode = "0700";
        StateDirectory = "hellas";
        StateDirectoryMode = "0700";
        CacheDirectory = "hellas";
        CacheDirectoryMode = "0700";
        WorkingDirectory = hellasLib.defaultStateDir;
        # Under DynamicUser systemd mounts the state and cache directories
        # noexec inside the unit, including a scratchDir placed below them,
        # so mapping a compiled object fails with EPERM there even though
        # the host mount allows exec. Lift noexec for the scratch directory
        # only; state and cache stay noexec.
        ExecPaths = [ providerScratch ];
        UMask = "0077";
        # Keep memory exhaustion inside this unit. OOMPolicy=kill sets
        # memory.oom.group=1, so a child OOM cannot leave a half-alive parent.
        MemorySwapMax = 0;
        OOMPolicy = "kill";
      }
      // lib.optionalAttrs (providerWritablePaths != [ ]) {
        # DynamicUser implies ProtectSystem=strict. Permit only the dedicated
        # external home. These mount-namespace rules do not
        # grant Unix ownership, so operators must provision the external paths
        # as described by the corresponding options.
        ReadWritePaths = providerWritablePaths;
      }
      // lib.optionalAttrs (cfg.memoryMaxBytes != null) {
        MemoryMax = toString cfg.memoryMaxBytes;
      }
      // lib.optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = cfg.environmentFile;
      }
      // lib.optionalAttrs providerGpuConfigured (
        gpuDeviceAccess
        // {
          # The shared VRAM owner uploads weights once; execution workers keep
          # mutable generation state private. GPU runtimes may still lock host
          # pages for upload staging and driver queues. RLIMIT_MEMLOCK permits
          # those operations; asset admission and MemoryMax remain separate.
          LimitMEMLOCK = "infinity";
        }
      );
    };

    systemd.services.hellas-gateway = mkIf gateway.enable {
      description = "Hellas HTTP gateway";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      unitConfig = lib.optionalAttrs (gatewayRuntimePaths != [ ]) {
        RequiresMountsFor = gatewayRuntimePaths;
      };
      path = lib.optionals gatewayGpuConfigured gpuPackages;
      environment = hellas.renderEnvironment (
        hellas.mkOtelEnv {
          inherit lib;
          inherit (cfg) otel;
        }
        // cfg.environment
        // {
          HOME = "/var/lib/hellas-gateway";
          TMPDIR = "/run/hellas-gateway";
          XDG_CACHE_HOME = "/var/cache/hellas-gateway";
        }
        // lib.optionalAttrs cfg.otel.enable {
          # Distinguish gateway spans from the node's in shared trace storage.
          OTEL_SERVICE_NAME = "${cfg.otel.serviceName}-gateway";
        }
        // lib.optionalAttrs gatewayGpuConfigured gpuEnvironment
      );
      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [ "${gateway.package}/bin/hellas" ]
          ++ hellas.mkGatewayArgs {
            inherit lib;
            gateway = gateway // {
              configFile = gatewayConfig;
              passkey = if gateway.passkey == null then null else "%d/owner-passkey";
            };
            bearerFile = "/run/hellas-gateway/bearer";
            inherit (cfg) otel;
          }
        );
        LoadCredential = hellas.loadCredentials lib gateway;
        Restart = "on-failure";
        DynamicUser = true;
        RuntimeDirectory = "hellas-gateway";
        RuntimeDirectoryMode = "0700";
        CacheDirectory = "hellas-gateway";
        CacheDirectoryMode = "0700";
        StateDirectory = "hellas-gateway";
        StateDirectoryMode = "0700";
        WorkingDirectory = "/var/lib/hellas-gateway";
        UMask = "0077";
      }
      // lib.optionalAttrs (gatewayWritablePaths != [ ]) {
        ReadWritePaths = gatewayWritablePaths;
      }
      // lib.optionalAttrs (gatewayContentPaths != [ ]) {
        ReadOnlyPaths = gatewayContentPaths;
      }
      // lib.optionalAttrs (gateway.environmentFile != null) {
        EnvironmentFile = gateway.environmentFile;
      }
      // lib.optionalAttrs gatewayGpuConfigured (
        gpuDeviceAccess
        // {
          # The in-process executor locks host pages for upload staging and
          # driver queues, exactly like the provider's native runtime.
          LimitMEMLOCK = "infinity";
        }
      );
    };

  };
}
