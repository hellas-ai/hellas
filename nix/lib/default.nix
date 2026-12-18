{ pkgs }:
let
  inherit (pkgs) lib;

  # The variables the NixOS provider unit sets for a ROCm toolkit at `root`.
  # The toolkit's smoke compile below runs with exactly these, so it proves
  # what the service can do rather than what a build environment can.
  rocmEnvironment = root: {
    ROCM_PATH = root;
    HIP_PATH = root;
    HIP_CLANG_PATH = "${root}/bin";
    DEVICE_LIB_PATH = "${root}/amdgcn/bitcode";
    HIP_FLAGS = "--rocm-path=${root} --rocm-device-lib-path=${root}/amdgcn/bitcode";
  };

  # A compiler that is not a Nix cc-wrapper, such as the clang in TheRock's
  # binary SDK, has no C++ standard library, C library or C runtime objects on
  # NixOS: there is no /usr, and the provider unit has no stdenv to inject
  # NIX_CFLAGS_COMPILE. Name them from the host's stdenv the way its
  # cc-wrapper does. The RUNPATH entries are for Catena's dlopen of the
  # generated module, from a process that need not have loaded libstdc++.
  gcc = pkgs.stdenv.cc.cc;
  libc = pkgs.stdenv.cc.libc;
  bareClangFlags = lib.concatStringsSep " " [
    "--gcc-toolchain=${gcc}"
    "-idirafter ${lib.getDev libc}/include"
    "-B${lib.getLib libc}/lib"
    "-L${lib.getLib libc}/lib"
    "-L${lib.getLib gcc}/lib"
    "-Wl,-rpath,${lib.getLib gcc}/lib"
    "-Wl,-rpath,${lib.getLib libc}/lib"
  ];

  # One coherent ROCm prefix for hipcc, runtime loading, and device bitcode,
  # assembled from a ROCm package set. Generated Catena sources and shared
  # objects are runtime data elsewhere; this derivation contains only the
  # provider toolchain.
  mkRocmToolkit =
    rocm:
    pkgs.symlinkJoin {
      name = "hellas-rocm-toolkit";
      nativeBuildInputs = [ pkgs.makeWrapper ];
      postBuild = ''
        # nixpkgs' ROCm clang is a cc-wrapper and finds the C and C++
        # libraries itself; wrap any other clang hipcc reaches through
        # HIP_CLANG_PATH. Wrap the unresolved path so clang still sees its
        # own name (clang++ selects C++) and its own resource directory.
        if [ ! -e "${rocm.clang}/nix-support/orig-libc" ]; then
          for program in clang clang++; do
            rm "$out/bin/$program"
            makeWrapper "${rocm.clang}/bin/$program" "$out/bin/$program" \
              --add-flags ${lib.escapeShellArg bareClangFlags}
          done
        fi
        wrapProgram "$out/bin/hipcc" \
          --add-flags "--rocm-path=$out --rocm-device-lib-path=${rocm.rocm-device-libs}/amdgcn/bitcode -I$out/include -L$out/lib" \
          --set-default HIP_PATH "$out" \
          --set-default ROCM_PATH "$out" \
          --set-default HIP_CLANG_PATH "$out/bin"

        # Compile a module shaped like Catena's generated HIP (C and C++
        # standard headers, a kernel, an exported host launcher) with Catena's
        # flags plus an explicit target, using only the provider unit's ROCm
        # variables and the toolkit on PATH. No GPU is needed. Like Catena's
        # BF16 code on non-gfx11 targets, the guard fails a device pass for
        # any target other than the one requested.
        cat > hip-smoke.cpp <<'EOF'
        #include <hip/hip_runtime.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <math.h>
        #include <cmath>
        #include <cstdlib>
        #include <cstring>
        #include <vector>
        #if defined(__HIP_DEVICE_COMPILE__) && !defined(__gfx1151__)
        #error "built for a target other than the requested gfx1151"
        #endif
        __global__ void smoke(float *out, const float *in, uint64_t n) {
          uint64_t i = uint64_t(blockIdx.x) * blockDim.x + threadIdx.x;
          if (i < n) out[i] = sqrtf(fabsf(in[i])) * expf(-in[i]);
        }
        extern "C" void catena_smoke(float *out, const float *in, uint64_t n) {
          std::vector<float> scratch(n);
          std::memset(scratch.data(), 0, n * sizeof(float));
          hipLaunchKernelGGL(smoke, dim3((n + 255) / 256), dim3(256), 0, 0, out, in, n);
          if (hipDeviceSynchronize() != hipSuccess) abort();
        }
        EOF
        env -i \
          PATH="$out/bin" HOME="$TMPDIR" TMPDIR="$TMPDIR" \
          ${
            lib.concatStringsSep " " (
              lib.mapAttrsToList (name: value: ''"${name}=${value}"'') (rocmEnvironment "$out")
            )
          } \
          hipcc -shared -O2 -fPIC --std=c++17 -ffp-contract=off -fno-fast-math \
            --offload-arch=gfx1151 hip-smoke.cpp -o hip-smoke.so
        # The exported launcher and the embedded device code must both be
        # there; the guard above has already pinned that code to gfx1151.
        grep -q catena_smoke hip-smoke.so
        grep -qF .hip_fatbin hip-smoke.so
      '';
      paths = [
        rocm.clang
        rocm.clr
        rocm.hip-common
        rocm.hipcc
        rocm.rocm-core
        rocm.rocm-device-libs
        rocm.rocm-runtime
      ];
    };
in
{
  # Default executor UDP port for the NixOS module and the docker images.
  executorPort = 31145;
  # Default state directory for the Hellas serve daemon. Used by the NixOS
  # module as HOME / WorkingDirectory, and as the base for any documented
  # path examples.
  defaultStateDir = "/var/lib/hellas";

  inherit mkRocmToolkit rocmEnvironment;
  rocmToolkit = mkRocmToolkit pkgs.rocmPackages;
  cudaToolkit = pkgs.symlinkJoin {
    name = "hellas-cuda-toolkit";
    nativeBuildInputs = [ pkgs.makeWrapper ];
    postBuild = ''
      wrapProgram "$out/bin/nvcc" \
        --add-flags "-I$out/include -L$out/lib" \
        --set-default NVCC_CCBIN "${pkgs.cudaPackages.backendStdenv.cc}/bin/c++"
      # CUDA splits its compiler headers into cuda_crt. Exercise the assembled
      # prefix without a GPU so a missing component cannot reach a runtime image.
      cat > cuda-smoke.cu <<'EOF'
      #include <cuda_runtime.h>
      #include <cuda_bf16.h>
      extern "C" __global__ void smoke(__nv_bfloat16 *out) {
        out[0] = __float2bfloat16(42.0f);
      }
      EOF
      "$out/bin/nvcc" --std=c++17 --shared -Xcompiler=-fPIC -arch=sm_89 \
        cuda-smoke.cu -o cuda-smoke.so
    '';
    paths = with pkgs.cudaPackages; [
      cuda_nvcc
      cuda_crt
      cuda_cudart
      cccl
    ];
  };
}
