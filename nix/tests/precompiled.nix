{ pkgs, package }:
let
  models = [
    {
      name = "mini-qwen3.gguf";
      url = "file://${../../crates/client/src/model/package/mini-qwen3.gguf}";
      hash = "sha256-OGDyfXPuHEnrTfq61ruJ6Lb2JjrPLKsOZBgvsEGQBH4=";
    }
  ];
  revision =
    (builtins.head (
      builtins.filter (p: p.name == "catena-lang")
        (builtins.fromTOML (builtins.readFile ../../Cargo.lock)).package
    )).source;
  evaluator = "hellas/catena-${
    builtins.substring 0 12 (builtins.elemAt (pkgs.lib.splitString "#" revision) 1)
  }";
  build = args: pkgs.hellasLib.precompiled ({ inherit package models; } // args);
  hip = build {
    evaluator = "${evaluator}-hip-gfx1151";
    inherit (pkgs) rocmPackages;
  };
  cuda = build {
    evaluator = "${evaluator}-cuda-sm_89";
    inherit (pkgs) cudaPackages;
  };
in
pkgs.runCommand "hellas-precompiled-programs"
  {
    nativeBuildInputs = [
      pkgs.jq
      pkgs.binutils
    ];
  }
  ''
    for store in ${hip} ${cuda}; do
      program=$(jq -er 'select(length == 1) | .[0] | select(.kind == "compute" and .model) | .program' "$store/admissions.json")
      test -s "$store/programs/$program"
      readelf -h "$store"/native/*.so | grep -q DYN
    done
    touch "$out"
  ''
