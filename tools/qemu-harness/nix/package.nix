# Build the isolated QEMU audit harness from pinned Nixpkgs packages.
#
# Everything placed in the guest image is a Nix store path from the pinned
# nixpkgs input.  Building this derivation populates/caches the exact package
# closure; `tools/qemu-harness/cache.sh` can copy that closure to a binary
# cache so other checkouts do not rebuild it.
{ pkgs, src }:

let
  inherit (pkgs) lib;

  # Keep source fingerprints narrow so documentation or unrelated changes do
  # not invalidate cached driver/image derivations.
  driverSrc = lib.fileset.toSource {
    root = src;
    fileset = lib.fileset.unions [
      (src + "/Cargo.toml")
      (src + "/src")
      (src + "/crates")
      (src + "/tools/qemu-harness/vm/driver")
    ];
  };
  vmSrc = lib.fileset.toSource {
    root = src;
    fileset = src + "/tools/qemu-harness/vm";
  };
  vmRoot = vmSrc + "/tools/qemu-harness/vm";
  runQemuSrc = lib.fileset.toSource {
    root = src;
    fileset = src + "/tools/qemu-harness/run-qemu.sh";
  };

  # Tools available inside the guest.  Keep this list explicit: every package
  # here is part of the cached harness closure.
  vmTools = pkgs.buildEnv {
    name = "abalone-vm-tools";
    paths = with pkgs; [
      bashInteractive
      coreutils
      gawk
      gnugrep
      gnused
      findutils
      diffutils
      gnutar
      gzip
      hostname
    ];
    pathsToLink = [ "/bin" ];
  };

  driver = pkgs.rustPlatform.buildRustPackage {
    pname = "abalone-vm-driver";
    version = "0.1.0";
    src = driverSrc;
    cargoRoot = "tools/qemu-harness/vm/driver";
    buildAndTestSubdir = "tools/qemu-harness/vm/driver";
    cargoLock.lockFile = driverSrc + "/tools/qemu-harness/vm/driver/Cargo.lock";
    doCheck = false;
    meta = {
      description = "QEMU guest driver for the abalone static-analysis audit harness";
      license = lib.licenses.asl20;
      mainProgram = "abalone-vm-driver";
    };
  };

  bpfMonitor = pkgs.stdenv.mkDerivation {
    pname = "abalone-bpf-monitor";
    version = "0.1.0";
    src = vmRoot + "/bpf";
    nativeBuildInputs = [ pkgs.llvmPackages.clang-unwrapped ];
    buildInputs = [ pkgs.libbpf pkgs.elfutils pkgs.zlib pkgs.linuxHeaders ];
    dontConfigure = true;
    buildPhase = ''
      runHook preBuild
      ${pkgs.llvmPackages.clang-unwrapped}/bin/clang -O2 -g -target bpf \
        -I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include \
        -c monitor.bpf.c -o monitor.bpf.o
      ${pkgs.stdenv.cc}/bin/cc -O2 -I${pkgs.libbpf}/include monitor.c -o monitor \
        -L${pkgs.libbpf}/lib -L${pkgs.elfutils}/lib -L${pkgs.zlib}/lib \
        -Wl,-rpath,${lib.makeLibraryPath [ pkgs.libbpf pkgs.elfutils pkgs.zlib ]} \
        -lbpf -lelf -lz
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 monitor $out/bin/monitor
      install -Dm644 monitor.bpf.o $out/monitor.bpf.o
      runHook postInstall
    '';
    meta = {
      description = "BPF syscall monitor for the abalone QEMU audit harness";
      license = lib.licenses.gpl2Plus;
      mainProgram = "monitor";
    };
  };

  init = pkgs.stdenv.mkDerivation {
    pname = "abalone-vm-init";
    version = "0.1.0";
    src = vmRoot;
    nativeBuildInputs = [ pkgs.stdenv.cc ];
    dontConfigure = true;
    buildPhase = ''
      runHook preBuild
      $CC -O2 init.c -o init
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 init $out/bin/init
      runHook postInstall
    '';
    meta = {
      description = "Minimal init for the abalone QEMU guest";
      license = lib.licenses.asl20;
      mainProgram = "init";
    };
  };

  # Runtime closure copied into /nix/store of the guest rootfs.
  vmClosure = pkgs.closureInfo {
    rootPaths = [ vmTools driver bpfMonitor init ];
  };

  image = pkgs.stdenvNoCC.mkDerivation {
    pname = "abalone-qemu-initramfs";
    version = "0.1.0";
    src = vmRoot;
    nativeBuildInputs = [ pkgs.python3 pkgs.cpio pkgs.gzip ];
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      runHook preInstall
      root="$NIX_BUILD_TOP/rootfs"
      mkdir -p "$root"/{bin,bpf,dev,etc/abalone/policies,proc,results/bpf,root,stress/cases,stress/broken,sys,tmp,work,nix/store}
      chmod 1777 "$root/tmp"

      while IFS= read -r store_path; do
        [ -n "$store_path" ] || continue
        mkdir -p "$root$(dirname "$store_path")"
        cp -a "$store_path" "$root$store_path"
      done < ${vmClosure}/store-paths

      cp -a ${vmTools}/bin/. "$root/bin/"
      chmod u+w "$root/bin"
      [ -e "$root/bin/sh" ] || ln -s bash "$root/bin/sh"
      [ -e "$root/bin/awk" ] || ln -s gawk "$root/bin/awk"
      install -Dm755 ${driver}/bin/abalone-vm-driver "$root/bin/abalone-vm-driver"
      install -Dm755 ${bpfMonitor}/bin/monitor "$root/bin/bpf_monitor"
      install -Dm644 ${bpfMonitor}/monitor.bpf.o "$root/bpf/monitor.bpf.o"
      install -Dm755 ${init}/bin/init "$root/init"
      install -Dm755 ${vmRoot}/init.sh "$root/init.sh"
      install -Dm644 ${vmRoot}/defense.cedar "$root/etc/abalone/defense.cedar"

      printf 'root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n' > "$root/etc/passwd"
      printf 'root:x:0:\nnogroup:x:65534:\n' > "$root/etc/group"
      printf 'abalone-vm\n' > "$root/etc/hostname"

      mkdir -p "$NIX_BUILD_TOP/cases-base" "$NIX_BUILD_TOP/cases-contrarian" "$NIX_BUILD_TOP/cases-top-risk"
      python3 ${vmRoot}/generators/make_cases_500.py "$NIX_BUILD_TOP/cases-base"
      python3 ${vmRoot}/generators/make_contrarian.py "$NIX_BUILD_TOP/cases-contrarian"
      python3 ${vmRoot}/generators/make_top_risk.py "$NIX_BUILD_TOP/cases-top-risk"
      cp -a "$NIX_BUILD_TOP/cases-base"/*.sh "$root/stress/cases/"
      cp -a "$NIX_BUILD_TOP/cases-contrarian"/*.sh "$root/stress/cases/"
      cp -a "$NIX_BUILD_TOP/cases-top-risk"/*.sh "$root/stress/cases/"
      python3 ${vmRoot}/generators/make_broken.py "$root/stress/broken"
      python3 ${vmRoot}/generators/make_policies.py "$root/etc/abalone/policies"
      test "$(find "$root/stress/cases" -name '*.sh' | wc -l)" -eq 743
      test "$(find "$root/stress/broken" -name '*.sh' | wc -l)" -eq 100
      test "$(find "$root/etc/abalone/policies" -name '*.cedar' | wc -l)" -eq 100

      mkdir -p "$out"
      (cd "$root" && find . -print0 | sort -z | cpio --null -o --format=newc --owner=0:0 2>/dev/null | gzip -1 -n) > "$out/initramfs.cpio.gz"
      cp ${vmClosure}/store-paths "$out/nix-store-closure.txt"
      runHook postInstall
    '';
    meta = {
      description = "Isolated initramfs for the abalone QEMU audit harness";
      license = lib.licenses.asl20;
    };
  };

  qemuArch = pkgs.stdenv.hostPlatform.qemuArch;
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  qemuSystem = "qemu-system-${qemuArch}";
  qemuMachine = if isAarch64 then "virt" else "q35";
  kernelImage = if isAarch64 then "Image" else "bzImage";
  guestConsole = if isAarch64 then "ttyAMA0" else "ttyS0";

  # Host runner.  It deliberately has no 9p/virtiofs/drive sharing and passes
  # `-net none -nic none` so the guest has no network interface.
  runner = pkgs.writeShellScriptBin "qemu-harness" ''
    export ABALONE_VM_QEMU=${pkgs.qemu}/bin/${qemuSystem}
    export ABALONE_VM_MACHINE=${qemuMachine}
    export ABALONE_VM_KERNEL=${pkgs.linux}/${kernelImage}
    export ABALONE_VM_INITRAMFS=${image}/initramfs.cpio.gz
    export ABALONE_VM_CONSOLE=${guestConsole}
    export PATH=${pkgs.coreutils}/bin:${pkgs.gnugrep}/bin:${pkgs.gnused}/bin:$PATH
    exec ${pkgs.bash}/bin/bash ${runQemuSrc}/tools/qemu-harness/run-qemu.sh "$@"
  '';
in
{
  inherit image vmTools driver bpfMonitor init runner;
  default = runner;
}
