{
  description = "One-way outbound SOCKS5 + PAC proxy over Iroh QUIC with mutual Ed25519 authentication";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        iroh-proxy = pkgs.rustPlatform.buildRustPackage {
          pname = "iroh-proxy";
          version = "0.1.0";

          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./src
            ];
          };

          cargoLock.lockFile = ./Cargo.lock;

          meta = {
            description = "One-way outbound SOCKS5 + PAC proxy over Iroh QUIC with mutual Ed25519 auth";
            homepage = "https://git.mrkaran.dev/mr-karan/iroh-proxy";
            license = pkgs.lib.licenses.mit;
            mainProgram = "iroh-proxy";
            platforms = pkgs.lib.platforms.linux;
          };
        };

        default = iroh-proxy;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            rustc
            rustfmt
          ];
        };
      });

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.iroh-proxy;
      });
    };
}
