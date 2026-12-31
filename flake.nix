{
  description = "abalone static shell-safety checker and isolated QEMU audit harness";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-linux" "x86_64-linux" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system:
          f system (import nixpkgs { inherit system; }));
    in
    {
      packages = forAllSystems (system: pkgs:
        let
          harness = import ./tools/qemu-harness/nix/package.nix {
            inherit pkgs;
            src = ./.;
          };
          freebsdHarness = import ./tools/freebsd-harness/nix/package.nix {
            inherit pkgs;
            src = ./.;
          };
        in
        {
          default = harness.runner;
          qemu-harness = harness.runner;
          qemu-harness-image = harness.image;
          qemu-harness-vm-packages = harness.vmTools;
          freebsd-harness = freebsdHarness.runner;
          freebsd-harness-image = freebsdHarness.image;
          freebsd-harness-vm-packages = freebsdHarness.nativeApps;
        });

      apps = forAllSystems (system: _pkgs:
        let
          runner = self.packages.${system}.qemu-harness;
        in
        {
          default = {
            type = "app";
            program = "${runner}/bin/qemu-harness";
          };
          qemu-harness = {
            type = "app";
            program = "${runner}/bin/qemu-harness";
          };
          freebsd-harness = {
            type = "app";
            program = "${self.packages.${system}.freebsd-harness}/bin/freebsd-harness";
          };
        });
    };
}
