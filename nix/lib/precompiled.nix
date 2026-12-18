{
  pkgs,
  mkRocmToolkit,
  mkCudaToolkit,
}:
{
  models,
  evaluator,
  rocmPackages ? null,
  cudaPackages ? null,
  package ? pkgs.hellas.cli.override { compute = true; },
}:
let
  inherit (pkgs) lib;
  hip = rocmPackages != null;
  toolkit = if hip then mkRocmToolkit rocmPackages else mkCudaToolkit cudaPackages;
  runtime = if hip then rocmPackages.clr else cudaPackages.cuda_cudart;
  runtimePath = lib.makeLibraryPath [
    runtime
    pkgs.stdenv.cc.cc.lib
  ];
  # A single GGUF can use fetchurl directly. Multi-file checkpoints can
  # supply a directory assembled from pinned fetches.
  fetch = model: if lib.isDerivation model then model else pkgs.fetchurl model;
  build = i: model: ''
    hellas program ${lib.escapeShellArg (fetch model)} --backend ${lib.escapeShellArg evaluator} --precompile "$TMPDIR/store-${toString i}"
    cp -r "$TMPDIR/store-${toString i}"/{native,programs} "$out/"
  '';
in
assert models != [ ];
assert hip != (cudaPackages != null);
assert lib.hasInfix (if hip then "-hip-" else "-cuda-") evaluator;
pkgs.runCommand "hellas-precompiled-${builtins.baseNameOf evaluator}"
  {
    nativeBuildInputs = [
      package
      toolkit
      pkgs.jq
    ];
    disallowedReferences = [ toolkit ];
    passthru = { inherit evaluator runtime; };
  }
  ''
    export HOME="$TMPDIR/home"
    mkdir -p "$HOME" "$out"
    ${lib.concatImapStringsSep "\n" build models}
    ${lib.optionalString hip ''
      # hipcc adds its build prefix to RUNPATH. Keep only the runtime libraries.
      ${lib.getExe pkgs.patchelf} --set-rpath ${runtimePath} "$out"/native/*.so
    ''}
    jq -s 'add | unique' "$TMPDIR"/store-*/admissions.json > "$out/admissions.json"
  ''
