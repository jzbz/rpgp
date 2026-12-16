{
  description = "OpenPGP certificate manager built with Rust, Sequoia, and Slint";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      cargoToml = nixpkgs.lib.importTOML ./Cargo.toml;

      runtimeLibsFor =
        pkgs: with pkgs; [
          fontconfig
          libGL
          libx11
          libxcursor
          libxi
          libxkbcommon
          libxrandr
          vulkan-loader
          wayland
        ];

      mkRpgp =
        pkgs:
        let
          inherit (pkgs) lib;
          runtimeLibs = runtimeLibsFor pkgs;
        in
        pkgs.rustPlatform.buildRustPackage {
          pname = "rpgp";
          version = cargoToml.workspace.package.version;

          src = self;
          cargoLock.lockFile = ./Cargo.lock;

          cargoBuildFlags = [
            "-p"
            "rpgp-gui"
          ];

          nativeBuildInputs = with pkgs; [
            capnproto
            makeWrapper
            pkg-config
          ];

          buildInputs = [
            pkgs.freetype
            pkgs.sqlite
          ]
          ++ runtimeLibs;

          postInstall = ''
            install -Dm644 crates/rpgp-gui/desktop/app.rpgp.rPGP.desktop \
              $out/share/applications/app.rpgp.rPGP.desktop
            install -Dm644 crates/rpgp-gui/desktop/app.rpgp.rPGP.metainfo.xml \
              $out/share/metainfo/app.rpgp.rPGP.metainfo.xml
            for size in 64 128 256; do
              install -Dm644 "crates/rpgp-gui/desktop/app.rpgp.rPGP-''${size}.png" \
                "$out/share/icons/hicolor/''${size}x''${size}/apps/app.rpgp.rPGP.png"
            done
            install -Dm644 crates/rpgp-gui/desktop/app.rpgp.rPGP.svg \
              $out/share/icons/hicolor/scalable/apps/app.rpgp.rPGP.svg
            install -Dm644 LICENSE $out/share/licenses/rpgp/LICENSE
            install -Dm644 crates/rpgp-gui/ui/fonts/LICENSE \
              $out/share/licenses/rpgp/LICENSE-FONTS
            install -Dm644 crates/rpgp-gui/ui/icons/LICENSE \
              $out/share/licenses/rpgp/LICENSE-ICONS
          '';

          postFixup = ''
            wrapProgram $out/bin/rpgp \
              --suffix LD_LIBRARY_PATH : ${lib.makeLibraryPath runtimeLibs}
          '';

          meta = {
            description = "OpenPGP certificate manager built with Rust, Sequoia, and Slint";
            homepage = "https://rpgp.app/";
            license = lib.licenses.mit;
            mainProgram = "rpgp";
            platforms = lib.platforms.linux;
          };
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        rpgp = mkRpgp pkgs;
        default = rpgp;
      });

      overlays.default = final: _prev: {
        rpgp = mkRpgp final;
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.rpgp ];
          packages = with pkgs; [
            clippy
            rustfmt
          ];
          env.LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (runtimeLibsFor pkgs);
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
