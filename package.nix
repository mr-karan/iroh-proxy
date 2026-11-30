# Build with `pkgs.callPackage ./package.nix { }`; the flake and downstream
# configurations share this definition.
{
  lib,
  rustPlatform,
}:
rustPlatform.buildRustPackage {
  pname = "iroh-proxy";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
    ];
  };

  cargoLock.lockFile = ./Cargo.lock;

  meta = {
    description = "One-way outbound proxy over iroh QUIC with mutual Ed25519 authentication";
    homepage = "https://git.mrkaran.dev/mr-karan/iroh-proxy";
    license = lib.licenses.mit;
    mainProgram = "iroh-proxy";
    platforms = lib.platforms.linux;
  };
}
