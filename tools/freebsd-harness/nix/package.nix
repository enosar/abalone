# Optional amd64 FreeBSD live-CD audit guest, built on either supported Linux host.
{ pkgs, src }:

let
  inherit (pkgs) lib;
  driverSrc = lib.fileset.toSource {
    root = src;
    fileset = lib.fileset.unions [
      (src + "/Cargo.toml")
      (src + "/src")
      (src + "/crates")
      (src + "/tools/qemu-harness/vm/driver/Cargo.toml")
      (src + "/tools/qemu-harness/vm/driver/Cargo.lock")
      (src + "/tools/qemu-harness/vm/driver/src")
    ];
  };
  vmSrc = lib.fileset.toSource {
    root = src;
    fileset = src + "/tools/freebsd-harness/vm";
  };
  vmRoot = vmSrc + "/tools/freebsd-harness/vm";
  runnerSrc = lib.fileset.toSource {
    root = src;
    fileset = src + "/tools/freebsd-harness/run-qemu.sh";
  };
  cargoRoot = "tools/qemu-harness/vm/driver";
  payloadToolsSrc = lib.fileset.toSource {
    root = src;
    fileset = lib.fileset.unions [
      (src + "/tools/qemu-harness/vm/generators/make_policies.py")
      (src + "/tools/freebsd-harness/nix/packages.lock.json")
      (src + "/tools/freebsd-harness/nix/extract-packages.py")
    ];
  };
  packageTools = payloadToolsSrc + "/tools/freebsd-harness/nix";
  packageLock = builtins.fromJSON (builtins.readFile (packageTools + "/packages.lock.json"));
  packageArchives = builtins.listToAttrs (map (package: {
    name = package.name;
    value = pkgs.fetchurl {
      name = "freebsd-${package.name}-${package.version}.pkg";
      inherit (package) url sha256;
    };
  }) packageLock.packages);
  packageArchivePaths = pkgs.writeText "freebsd-package-archives.json"
    (builtins.toJSON packageArchives);

  # Official uncompressed disc1 checksum, not a mutable release alias:
  # https://download.freebsd.org/releases/amd64/amd64/ISO-IMAGES/14.4/CHECKSUM.SHA256-FreeBSD-14.4-RELEASE-amd64
  # disc1 contains installworld + GENERIC + all base tools and kernel modules;
  # see https://cgit.freebsd.org/src/tree/release/Makefile?h=releng/14.4
  releaseIso = pkgs.fetchurl {
    url = "https://download.freebsd.org/releases/amd64/amd64/ISO-IMAGES/14.4/FreeBSD-14.4-RELEASE-amd64-disc1.iso";
    sha256 = "ade3d84e77fc601d1207ced8d6dd8952c3fb7685afa3cf6b6b44d76ed94b2d8e";
  };

  hostDriver = pkgs.rustPlatform.buildRustPackage {
    pname = "abalone-freebsd-audit-host";
    version = "0.1.0";
    src = driverSrc;
    inherit cargoRoot;
    buildAndTestSubdir = cargoRoot;
    cargoLock.lockFile = driverSrc + "/${cargoRoot}/Cargo.lock";
    cargoBuildFlags = [ "--bin" "abalone-freebsd-audit" ];
    cargoInstallFlags = [ "--bin" "abalone-freebsd-audit" ];
    doCheck = false;
    meta.mainProgram = "abalone-freebsd-audit";
  };

  # Do not use the Nixpkgs FreeBSD libc: it may target a newer FreeBSD and
  # carries Nix-store runtime paths. Link against this exact guest's base ABI.
  sysroot = pkgs.runCommand "freebsd-14.4-release-sysroot" {
    nativeBuildInputs = [ pkgs.xorriso pkgs.libarchive pkgs.python3 ];
  } ''
    xorriso -abort_on FAILURE -osirrox on -indev ${releaseIso} \
      -extract /usr/freebsd-dist/base.txz base.txz
    mkdir -p "$out"
    bsdtar --no-same-owner -xf base.txz -C "$out" \
      ./usr/include ./usr/lib ./lib ./libexec
    # Some release-library symlinks are absolute. Keep sysroot resolution
    # inside the extracted tree rather than accidentally using Linux /lib.
    python3 - "$out" <<'PY'
    import os
    import sys
    root = sys.argv[1]
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(directory, name)
            if os.path.islink(path):
                target = os.readlink(path)
                if target.startswith('/'):
                    os.unlink(path)
                    os.symlink(os.path.relpath(root + target, directory), path)
    PY
  '';

  # The upstream compiler and target standard library must match exactly.
  # SHA256 values come from the official dated release manifest:
  # https://static.rust-lang.org/dist/channel-rust-1.94.0.toml
  rustVersion = "1.94.0";
  rustDate = "2026-03-05";
  hostTarget = if pkgs.stdenv.hostPlatform.isAarch64
    then "aarch64-unknown-linux-gnu" else "x86_64-unknown-linux-gnu";
  rustComponent = component: target: sha256: pkgs.fetchurl {
    url = "https://static.rust-lang.org/dist/${rustDate}/${component}-${rustVersion}-${target}.tar.xz";
    inherit sha256;
  };
  hostRustc = rustComponent "rustc" hostTarget
    (if pkgs.stdenv.hostPlatform.isAarch64
     then "7261b2fcdb88aef8b21f4b9f915d9a75c959674193f5b38e13fab4569684fc5b"
     else "31a0d3ac9383dfdeb4fce86eeed5ade3230131c635264c0eab7252dbf235f28e");
  hostStd = rustComponent "rust-std" hostTarget
    (if pkgs.stdenv.hostPlatform.isAarch64
     then "c781b3ef4fefa5508fbe05820eddc95e46351d905a30921cc020febd9c596a2e"
     else "dd33653107c36e040082050d9e547e64dac5b456ba74069430d838c00c189a05");
  freebsdStd = rustComponent "rust-std" "x86_64-unknown-freebsd"
    "081972f2f386ee859c15ed619695a9440896a80d1814d0e29d7620b7ef96207c";
  crossRust = pkgs.stdenvNoCC.mkDerivation {
    pname = "rust-freebsd-cross";
    version = rustVersion;
    dontUnpack = true;
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.zlib ];
    installPhase = ''
      runHook preInstall
      for archive in ${hostRustc} ${hostStd}; do
        mkdir component
        tar -xJf "$archive" -C component --strip-components=1
        bash component/install.sh --prefix="$out" --disable-ldconfig
        rm -rf component
      done
      runHook postInstall
    '';
  };
  targetRustStd = pkgs.runCommand "rust-${rustVersion}-freebsd-std" { } ''
    tar -xJf ${freebsdStd} --strip-components=1
    bash install.sh --prefix="$out" --disable-ldconfig
  '';
  # Never apply Linux autoPatchelf to the target's optional libstd.so.
  crossSysroot = pkgs.symlinkJoin {
    name = "rust-${rustVersion}-freebsd-sysroot";
    paths = [ crossRust targetRustStd ];
  };
  targetCc = pkgs.writeShellScript "freebsd-14.4-clang" ''
    exec ${pkgs.llvmPackages.clang-unwrapped}/bin/clang \
      --target=x86_64-unknown-freebsd14.4 --sysroot=${sysroot} \
      -B${sysroot}/usr/lib -L${sysroot}/usr/lib -L${sysroot}/lib \
      -fuse-ld=${pkgs.llvmPackages.lld}/bin/ld.lld "$@"
  '';
  vendor = pkgs.rustPlatform.importCargoLock {
    lockFile = driverSrc + "/${cargoRoot}/Cargo.lock";
  };
  guestDriver = pkgs.stdenv.mkDerivation {
    pname = "abalone-freebsd-audit-guest";
    version = "0.1.0";
    src = driverSrc;
    nativeBuildInputs = [ pkgs.cargo crossRust pkgs.llvmPackages.llvm ];
    dontConfigure = true;
    # Linux fixup hooks must never rewrite the FreeBSD interpreter or strip
    # this binary with a host-only tool. The guest uses /libexec/ld-elf.so.1.
    dontFixup = true;
    buildPhase = ''
      runHook preBuild
      export CARGO_HOME="$TMPDIR/cargo-home"
      mkdir -p "$CARGO_HOME"
      cat > "$CARGO_HOME/config.toml" <<EOF
      [source.crates-io]
      replace-with = "vendored-sources"
      [source.vendored-sources]
      directory = "${vendor}"
      EOF
      export RUSTC=${crossRust}/bin/rustc
      export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER=${targetCc}
      export CC_x86_64_unknown_freebsd=${targetCc}
      export AR_x86_64_unknown_freebsd=${pkgs.llvmPackages.llvm}/bin/llvm-ar
      export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_RUSTFLAGS='--sysroot=${crossSysroot} -C link-arg=-Wl,--dynamic-linker=/libexec/ld-elf.so.1'
      cargo build --manifest-path ${cargoRoot}/Cargo.toml --frozen --release \
        --target x86_64-unknown-freebsd --bin abalone-freebsd-audit \
        -j "$NIX_BUILD_CORES"
      runHook postBuild
    '';
    installPhase = ''
      install -Dm755 ${cargoRoot}/target/x86_64-unknown-freebsd/release/abalone-freebsd-audit \
        "$out/bin/abalone-freebsd-audit"
    '';
  };

  # Extract the complete pinned native closure, including language runtimes,
  # shared libraries, licenses and data. Never execute pkg or target binaries.
  nativeApps = pkgs.runCommand "abalone-freebsd-native-apps" {
    nativeBuildInputs = [ pkgs.python3 pkgs.zstd ];
  } ''
    python3 ${packageTools}/extract-packages.py \
      ${packageTools}/packages.lock.json ${packageArchivePaths} ${sysroot} "$out"
  '';
  mkPayload = mode: pkgs.runCommand "abalone-freebsd-payload-${mode}" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    # Prediction loads these same 100 policies, so generate them before prepare.
    python3 ${payloadToolsSrc}/tools/qemu-harness/vm/generators/make_policies.py "$out/policies"
    ${hostDriver}/bin/abalone-freebsd-audit prepare "$out" --mode ${mode}
    cp ${nativeApps}/abalone/apps.tsv "$out/apps.tsv"
  '';
  mkImage = mode: payload: pkgs.runCommand "abalone-freebsd-14.4-${mode}" {
    nativeBuildInputs = [ pkgs.xorriso pkgs.stdenv.cc ];
    passthru = { inherit mode payload guestDriver; };
  } ''
    mkdir -p overlay/abalone/bin overlay/work "$out"
    cp -R ${payload}/. overlay/abalone/
    cp -R ${vmRoot}/. overlay/abalone/
    mkdir -p overlay/usr
    cp -R ${nativeApps}/usr/local overlay/usr/local
    cp ${guestDriver}/bin/abalone-freebsd-audit overlay/abalone/bin/
    printf '%s\n' ${mode} > overlay/abalone/mode
    # Release live media omits the C toolchain. Expand DTrace's C macros on
    # the build host, never depend on a guest /usr/bin/cpp for `dtrace -C`.
    mkdir -p overlay/abalone/probes
    for script in overlay/abalone/cases/*.sh; do
      id="''${script##*/}"
      id="''${id%.sh}"
      cc -E -P -x c -D"CASE_ID=\"$id\"" ${vmRoot}/audit.d \
        -o "overlay/abalone/probes/$id.d"
    done
    cp ${vmRoot}/init.sh rc
    chmod 755 rc overlay/abalone/bin/abalone-freebsd-audit
    xorriso -abort_on FAILURE -osirrox on -indev ${releaseIso} \
      -extract /boot/loader.conf loader.conf
    cat >> loader.conf <<'EOF'
    boot_serial="YES"
    boot_multicons="NO"
    console="comconsole"
    comconsole_speed="115200"
    autoboot_delay="-1"
    beastie_disable="YES"
    vfs.mountroot.timeout="30"
    EOF
    # Preserve the original volume label, El Torito BIOS/EFI images and
    # recognizable hybrid boot equipment. Replay must follow file overlays.
    # https://www.gnu.org/software/xorriso/man_1_xorriso.html
    export SOURCE_DATE_EPOCH=1
    xorriso -abort_on FAILURE -indev ${releaseIso} -outdev "$out/freebsd.iso" \
      -map overlay/abalone /abalone -map overlay/work /work \
      -map overlay/usr/local /usr/local \
      -map rc /etc/rc -map loader.conf /boot/loader.conf \
      -uid 0 -gid 0 -boot_image any replay
  '';
  smokePayload = mkPayload "smoke";
  matrixPayload = mkPayload "matrix";
  smokeImage = mkImage "smoke" smokePayload;
  image = mkImage "matrix" matrixPayload;

  runner = pkgs.writeShellScriptBin "freebsd-harness" ''
    export ABALONE_FREEBSD_QEMU=${pkgs.qemu}/bin/qemu-system-x86_64
    export ABALONE_FREEBSD_ANALYZER=${hostDriver}/bin/abalone-freebsd-audit
    export ABALONE_FREEBSD_SMOKE_IMAGE=${smokeImage}/freebsd.iso
    export ABALONE_FREEBSD_MATRIX_IMAGE=${image}/freebsd.iso
    export ABALONE_FREEBSD_SMOKE_PAYLOAD=${smokePayload}
    export ABALONE_FREEBSD_MATRIX_PAYLOAD=${matrixPayload}
    export PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.gnugrep ]}
    exec ${pkgs.bash}/bin/bash ${runnerSrc}/tools/freebsd-harness/run-qemu.sh "$@"
  '';
in
{
  inherit runner image smokeImage hostDriver guestDriver nativeApps;
  default = runner;
}
