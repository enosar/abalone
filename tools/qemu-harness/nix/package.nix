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

  # Minimal virt-install CLI extracted from virt-manager without its desktop
  # GTK/audio stack.  The full virt-manager package drags in roughly 1.4 GiB of
  # GUI dependencies that the guest never uses.
  virtInstPython = pkgs.python3.withPackages (ps: with ps; [
    pygobject3
    libvirt-python
    libxml2
    requests
  ]);
  virtInst = pkgs.stdenvNoCC.mkDerivation {
    pname = "virt-install-minimal";
    version = "5.1.0";
    dontUnpack = true;
    dontBuild = true;
    nativeBuildInputs = [ pkgs.makeWrapper ];
    installPhase = ''
      mkdir -p $out/bin $out/share/virt-manager
      cp -a ${pkgs.virt-manager}/share/virt-manager/virtinst $out/share/virt-manager/
      chmod -R u+w $out/share/virt-manager
      sed -i "s|^prefix = .*|prefix = $out|" $out/share/virt-manager/virtinst/build.cfg
      for spec in virt-install:virtinstall virt-clone:virtclone virt-xml:virtxml; do
        name="''${spec%%:*}"
        mod="''${spec##*:}"
        cat > "$out/bin/$name" <<EOS
#!${virtInstPython}/bin/python3
import sys
sys.path.insert(0, "$out/share/virt-manager")
from virtinst import $mod
$mod.runcli()
EOS
        chmod 755 "$out/bin/$name"
        wrapProgram "$out/bin/$name" \
          --prefix GI_TYPELIB_PATH : "${pkgs.glib}/lib/girepository-1.0:${pkgs.libosinfo}/lib/girepository-1.0:${pkgs.libvirt-glib}/lib/girepository-1.0:${pkgs.gobject-introspection}/lib/girepository-1.0" \
          --prefix PATH : "${pkgs.xorriso}/bin"
      done
    '';
    meta.mainProgram = "virt-install";
  };

  # ufw is not packaged in the pinned nixpkgs input; install its Python CLI
  # from the pinned upstream release tarball so the top-risk tool set executes
  # in the guest without an ad-hoc unpinned dependency.
  ufw = pkgs.stdenvNoCC.mkDerivation {
    pname = "ufw";
    version = "0.36.2";
    src = pkgs.fetchurl {
      url = "https://launchpad.net/ufw/0.36/0.36.2/+download/ufw-0.36.2.tar.gz";
      hash = "sha256-Klepnuzva0TbNTftJSCzC643WfhGVFbiLkBM1kODi/U=";
    };
    dontBuild = true;
    nativeBuildInputs = [ pkgs.makeWrapper ];
    buildInputs = [ pkgs.python3 ];
    installPhase = ''
      mkdir -p $out/bin $out/lib/ufw $out/share/ufw
      cp src/*.py $out/lib/ufw/
      cp src/ufw $out/bin/ufw
      chmod 755 $out/bin/ufw
      sed -i '1s|^.*$|#!${pkgs.python3}/bin/python3|' $out/bin/ufw
      for f in $out/bin/ufw $out/lib/ufw/*.py; do
        sed -i \
          -e 's%#STATE_PREFIX#%/lib/ufw%g' \
          -e 's%#SHARE_DIR#%'$out'/share/ufw%g' \
          -e 's%#CONFIG_PREFIX#%/etc%g' \
          -e 's%#PREFIX#%'$out'%g' \
          -e 's%#IPTABLES_DIR#%${pkgs.iptables}/bin%g' \
          -e 's%#VERSION#%0.36.2%g' \
          "$f"
      done
      wrapProgram $out/bin/ufw --prefix PYTHONPATH : "$out/lib"
    '';
    meta.mainProgram = "ufw";
  };

  # bfg only needs a small Java runtime for its CLI wrapper.
  bfgApp = pkgs.bfg-repo-cleaner.override { jre = pkgs.jre_minimal; };

  # Tools available inside the guest.  Keep this list explicit: every package
  # here is part of the cached harness closure.  The top-quartile risky
  # utilities from the catalog are installed so the VM executes real
  # applications rather than only static analysis.  Packages that bundle
  # overlapping binaries are listed after the dedicated package (for example
  # kubectl/crictl/ctr precede k3s and minikube) and collisions are ignored so
  # the dedicated binaries win in /bin.
  vmTools = pkgs.buildEnv {
    name = "abalone-vm-tools";
    ignoreCollisions = true;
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
      git
      bfgApp
      git-filter-repo
      ufw
      iptables
      nftables
      firewalld
      fail2ban
      openssh
      mosh
      netcat-gnu
      nmap
      socat
      rsync
      rclone
      masscan
      rustscan
      caddy
      nginx
      haproxy
      traefik
      docker-client
      docker-compose
      podman
      podman-compose
      buildah
      skopeo
      nerdctl
      cri-tools
      containerd
      runc
      crun
      kubectl
      kubernetes-helm
      helmfile
      k9s
      kubectx
      kustomize
      kind
      k3s
      k3d
      eksctl
      istioctl
      linkerd
      argocd
      fluxcd
      velero
      stern
      kubeseal
      skaffold
      tilt
      ko
      libvirt
      qemu-utils
      virtInst
      minikube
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
    cargoBuildFlags = [ "--bin" "abalone-vm-driver" ];
    cargoInstallFlags = [ "--bin" "abalone-vm-driver" ];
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
      $CC -O2 boot_init.c -o boot-init
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 init $out/bin/init
      install -Dm755 boot-init $out/bin/boot-init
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
    pname = "abalone-qemu-rootfs";
    version = "0.1.0";
    src = vmRoot;
    nativeBuildInputs = [ pkgs.python3 pkgs.e2fsprogs pkgs.xz pkgs.cpio pkgs.gzip pkgs.fakeroot ];
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      runHook preInstall
      root="$NIX_BUILD_TOP/rootfs"
      mkdir -p "$root"/{bin,bpf,dev,etc/abalone/policies,proc,results/bpf,root,run,stress/cases,stress/broken,sys,tmp,work,nix/store}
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
      module_kernel_root="${pkgs.linux.modules}/lib/modules/${pkgs.linux.modDirVersion}/kernel"
      mkdir -p "$root/lib/modules"
      for mod in nfnetlink nf_tables x_tables nft_compat; do
        xz -dc "$module_kernel_root/net/netfilter/$mod.ko.xz" > "$root/lib/modules/$mod.ko"
        chmod 444 "$root/lib/modules/$mod.ko"
      done

      # Tiny bootstrap initramfs (modules + boot-init) only to load block/ext4
      # drivers when the kernel builds them as modules (x86_64); the actual
      # rootfs stays on the read-only disk image and is not held in guest RAM.
      mkdir -p "$out"
      bootroot="$NIX_BUILD_TOP/bootroot"
      mkdir -p "$bootroot"/{dev,lib/modules,newroot}
      install -Dm755 ${init}/bin/boot-init "$bootroot/init"
      glibc_dest="$bootroot${pkgs.glibc}"
      mkdir -p "$glibc_dest/lib"
      cp -a ${pkgs.glibc}/lib/ld-linux* ${pkgs.glibc}/lib/libc.so.6 "$glibc_dest/lib/"
      for mod in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk crc16 mbcache jbd2 ext4; do
        case "$mod" in
          virtio_blk) src="$module_kernel_root/drivers/block/$mod.ko.xz" ;;
          crc16) src="$module_kernel_root/lib/crc/$mod.ko.xz" ;;
          mbcache) src="$module_kernel_root/fs/$mod.ko.xz" ;;
          jbd2) src="$module_kernel_root/fs/jbd2/$mod.ko.xz" ;;
          ext4) src="$module_kernel_root/fs/ext4/$mod.ko.xz" ;;
          *) src="$module_kernel_root/drivers/virtio/$mod.ko.xz" ;;
        esac
        if [ -f "$src" ]; then
          xz -dc "$src" > "$bootroot/lib/modules/$mod.ko"
          chmod 444 "$bootroot/lib/modules/$mod.ko"
        fi
      done
      find "$bootroot" -exec touch -h -d @0 {} +
      (cd "$bootroot" && find . -print0 | sort -z | cpio --reproducible --null -o --format=newc --owner=0:0 2>/dev/null | gzip -1 -n) > "$out/boot-initramfs.cpio.gz"

      printf 'root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n' > "$root/etc/passwd"
      printf 'root:x:0:\nnogroup:x:65534:\n' > "$root/etc/group"
      printf 'abalone-vm\n' > "$root/etc/hostname"

      mkdir -p "$NIX_BUILD_TOP/cases-base" "$NIX_BUILD_TOP/cases-contrarian" "$NIX_BUILD_TOP/cases-top-risk" "$NIX_BUILD_TOP/cases-apps"
      python3 ${vmRoot}/generators/make_cases_500.py "$NIX_BUILD_TOP/cases-base"
      python3 ${vmRoot}/generators/make_contrarian.py "$NIX_BUILD_TOP/cases-contrarian"
      python3 ${vmRoot}/generators/make_top_risk.py "$NIX_BUILD_TOP/cases-top-risk"
      python3 ${vmRoot}/generators/make_apps.py "$NIX_BUILD_TOP/cases-apps"
      cp -a "$NIX_BUILD_TOP/cases-base"/*.sh "$root/stress/cases/"
      cp -a "$NIX_BUILD_TOP/cases-contrarian"/*.sh "$root/stress/cases/"
      cp -a "$NIX_BUILD_TOP/cases-top-risk"/*.sh "$root/stress/cases/"
      cp -a "$NIX_BUILD_TOP/cases-apps"/*.sh "$root/stress/cases/"
      python3 ${vmRoot}/generators/make_broken.py "$root/stress/broken"
      python3 ${vmRoot}/generators/make_policies.py "$root/etc/abalone/policies"
      test "$(find "$root/stress/cases" -name '*.sh' | wc -l)" -eq 806
      test "$(find "$root/stress/cases" -name 'apps_*.sh' | wc -l)" -eq "$(wc -l < ${vmRoot}/generators/app_tools.txt)"
      test "$(find "$root/stress/broken" -name '*.sh' | wc -l)" -eq 100
      test "$(find "$root/etc/abalone/policies" -name '*.cedar' | wc -l)" -eq 100

      mkdir -p "$out"
      # Deliver a read-only ext4 rootfs on a virtual block device instead of an
      # initramfs: an initramfs would pin the entire ~5 GiB rootfs in guest RAM
      # and force multi-GiB guest memory.  With a block image the guest keeps
      # only its page cache and small tmpfs state in RAM (2 GiB guest memory).
      # Size the image from regular-file/symlink sizes only (directory apparent
      # sizes vary by host filesystem) plus fixed 2 GiB headroom for ext4
      # metadata and inode tables.  This keeps the image deterministic across
      # builders while remaining ample for the read-only rootfs content.
      image_bytes=$(python3 -c '
import os, sys
root = sys.argv[1]
total = 0
for dirpath, _, names in os.walk(root):
    for name in names:
        total += os.lstat(os.path.join(dirpath, name)).st_size
print(total + 2 * 1024 * 1024 * 1024)
' "$root")
      (
        export SOURCE_DATE_EPOCH=0 E2FSPROGS_FAKE_TIME=0
        fakeroot -- bash -euc "
          chown -R 0:0 '$root'
          find '$root' -exec touch -h -d @0 {} +
          truncate -s $image_bytes '$out/rootfs.ext4'
          mkfs.ext4 -q -F -L abalone-root -O ^has_journal \
            -U 00000000-0000-4000-8000-000000000000 \
            -E root_owner=0:0,hash_seed=00000000-0000-4000-8000-000000000001,lazy_itable_init=0 \
            -d '$root' '$out/rootfs.ext4'
        "
      )
      cp ${vmClosure}/store-paths "$out/nix-store-closure.txt"
      runHook postInstall
    '';
    meta = {
      description = "Isolated read-only ext4 rootfs for the abalone QEMU audit harness";
      license = lib.licenses.asl20;
    };
  };

  qemuArch = pkgs.stdenv.hostPlatform.qemuArch;
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  qemuSystem = "qemu-system-${qemuArch}";
  qemuMachine = if isAarch64 then "virt" else "q35";
  kernelImage = if isAarch64 then "Image" else "bzImage";
  guestConsole = if isAarch64 then "ttyAMA0" else "ttyS0";

  # Host runner.  It deliberately has no 9p/virtiofs/host filesystem sharing
  # and passes `-net none -nic none` so the guest has no network interface.
  # The only block device is the Nix-built read-only rootfs image pinned below.
  runner = pkgs.writeShellScriptBin "qemu-harness" ''
    export ABALONE_VM_QEMU=${pkgs.qemu}/bin/${qemuSystem}
    export ABALONE_VM_MACHINE=${qemuMachine}
    export ABALONE_VM_KERNEL=${pkgs.linux}/${kernelImage}
    export ABALONE_VM_ROOTFS=${image}/rootfs.ext4
    export ABALONE_VM_BOOT_INITRAMFS=${image}/boot-initramfs.cpio.gz
    export ABALONE_VM_CONSOLE=${guestConsole}
    export PATH=${pkgs.coreutils}/bin:${pkgs.gnugrep}/bin:${pkgs.gnused}/bin:$PATH
    exec ${pkgs.bash}/bin/bash ${runQemuSrc}/tools/qemu-harness/run-qemu.sh "$@"
  '';
in
{
  inherit image vmTools driver bpfMonitor init runner;
  default = runner;
}
