{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  packages = with pkgs; [
    llvmPackages.clang-unwrapped
    llvm
    libbpf
    elfutils
    zlib
    bpftools
    pkg-config
  ];

  # Expose libbpf headers/libs to the unwrapped clang for BPF compilation
  BPF_INCLUDE = "${pkgs.libbpf}/include";
  BPF_LIB = "${pkgs.libbpf}/lib";
}
