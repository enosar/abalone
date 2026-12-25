# 0019 — Installed application probes in the QEMU harness

- **Date:** 2026-12-24
- **Status:** Accepted
- **Decision source:** Erik requested installing the tools into the QEMU test
  harness so it tests proper applications rather than only static analysis.
- **Builds on:** [0017](0017-qemu-audit-harness.md),
  [0018](0018-vm-risk-and-builtin-coverage.md). Partially supersedes 0018's
  static-only consequence for top-risk utilities.

## Context

Decision 0018 added 63 top-quartile risky `TOP_250_COMMANDS` entries as
`static_top_risk_*` cases, but the minimal guest rootfs contained only basic
POSIX/coreutils packages. The top-risk invocations were therefore analyzed
statically but the real applications never ran in the guest. Erik asked for the
tools to be installed so the harness exercises proper applications.

The pinned nixpkgs input (`nixos-26.11`, revision
`a70507a5bf7d2cf17e49402ec3da4471a4d2867d`) packages 62 of the 63 selected
utilities; `ufw` is not packaged in that input. Several packages also bundle
overlapping binaries (`minikube` and `k3s` ship `kubectl`; `k3s` also ships
`crictl`/`ctr`), the full `qemu` package pulls system emulators and firmware far
beyond the `qemu-img` binary needed by the corpus, the full `virt-manager`
package pulls a desktop GTK/audio stack far beyond `virt-install`, and the
default `bfg-repo-cleaner` JRE is larger than needed for the CLI.

The dangerous top-risk invocations remain unsuitable for execution in a
no-network guest: some need a daemon (`docker run`, `virsh destroy`), kernel
firewall state (`iptables -F`, `nft flush ruleset`), a long-running server
(`k3s server`), interactive terminals (`k9s`), or cloud/registry network
access. They must stay in the static-analysis corpus.

Installing the application binaries also broke the initramfs delivery model:
the mutable rootfs grew to ~5.8 GiB uncompressed, and an initramfs pins that
entire rootfs in guest RAM, forcing multi-GiB guest memory. Erik requires the
VM runtime RAM to stay within 2–3 GiB, so the rootfs is delivered as a
read-only ext4 disk image attached as the sole virtio-blk device instead.
Writable guest state (`/work`, `/results`, `/tmp`, `/root`, `/run`) is mounted
as disposable tmpfs; guest memory defaults to 2 GiB. The pinned aarch64 kernel
builds ext4/virtio-blk in, but the pinned x86_64 kernel builds them as modules
(`CONFIG_EXT4_FS=m`, `CONFIG_VIRTIO_BLK=m`, `CONFIG_VIRTIO_PCI=m`), so a tiny
bootstrap initramfs carries only the required virtio/ext4 module dependency
closure plus glibc loader and execs `/init` on the mounted read-only rootfs;
the real rootfs never sits in guest RAM.

## Alternatives considered

1. **Keep the top-risk tools static-only.** Rejected: this is the gap Erik
   asked to close; static analysis alone does not prove the real applications
   run in the guest or expose syscall behavior to the eBPF audit oracle.
2. **Install the binaries without adding execution probes.** Rejected: the
   image would contain packages that no matrix case executes, so a missing or
   broken binary would go unnoticed.
3. **Install every static-only utility in the coverage table.** Rejected for
   this slice: it would pull cloud/configuration stacks (`aws`, `terraform`,
   `ansible`) and privileged/system tools (`mount`, `sudo`, `reboot`) that
   cannot be meaningfully exercised in the guest; the requested follow-up was
   to test the top-quartile tools as proper applications.
4. **Leave `ufw` static-only.** Rejected: all 63 selected tools should run.
   `ufw` is installed from its pinned upstream 0.36.2 release tarball with a
   fixed hash instead of being dropped from the executable set.
5. **Use full `virt-manager` or the full QEMU package.** Rejected for image
   size: extract only the `virt-install` Python CLI and point `qemu-img` at
   `qemu-utils`; use the minimal JRE for `bfg`.
6. **Keep the initramfs and raise guest RAM to 8 GiB.** Rejected: an initramfs
   pins the whole unpacked rootfs in RAM; the VM must stay within 2–3 GiB.
7. **Use a 9p/virtiofs host share for the rootfs.** Rejected: host filesystem
   sharing breaks the harness's isolation model.
8. **Attach a read-only ext4 rootfs image as a virtio-blk device.** Chosen:
   the guest reads the image on demand through its page cache, keeps writable
   state in tmpfs, and runs in 2 GiB of RAM without host filesystem sharing.
   The image is Nix-built and attached with `readonly=on`; it is not a host
   block device or writable share.

## Choice

- **Install all 63 top-risk tools in `vmTools`:** add the explicit Nixpkgs
  packages to `tools/qemu-harness/nix/package.nix`, using `qemu-utils` for
  `qemu-img`, `git` as the runtime dependency of `git-filter-repo`, a minimal
  `virt-install` helper (copied from `virt-manager` with only its Python CLI
  modules and non-GUI runtime) and the minimal JRE for `bfg`. Install `ufw`
  from the pinned upstream 0.36.2 tarball (`sha256-Klepnuzva0TbNTftJSCzC643WfhGVFbiLkBM1kODi/U=`)
  with substituted paths and a Python wrapper. List dedicated packages before
  packages that bundle overlapping binaries (`kubectl`, `cri-tools`,
  `containerd` before `k3s`/`minikube`) and set `ignoreCollisions = true` so
  the dedicated binaries win in `/bin`.
- **Keep the 63 dangerous invocations static:** `static_top_risk_*` cases
  remain unchanged and unexecuted.
- **Add 63 safe application probes:** add
  `tools/qemu-harness/vm/generators/app_tools.txt` (equal to the top-risk
  manifest) and `make_apps.py`, which generates `apps_<tool>.sh` for each
  installed tool. Probes are POSIX shell, offline, deterministic, and fast:
  version/help checks, local file/config operations (`qemu-img create`/`info`,
  `rsync` local copy, `socat` file copy, `rclone` local read, `caddy validate`,
  `nginx -t`, `haproxy -c`, `docker-compose config`, `kustomize build`,
  `kubectl` client dry-run configmap), and explicit expected-exit-code checks
  for `scp`, `sftp`, `ssh-copy-id`, and `ssh-keyscan` whose usage probes exit 1.
- **Image and driver accounting:** the image builds 806 matrix cases
  (500 base + 180 contrarian + 63 top-risk static + 63 app probes) and asserts
  the app-probe count matches `app_tools.txt`. The guest driver counts
  `app_cases` and `app_checks` separately and continues to fail on any
  execution failure. Smoke mode's sorted first 60 cases are app probes.
- **Disk rootfs and guest memory:** replace the full initramfs with a
  Nix-built read-only ext4 image (`rootfs.ext4`) attached as the only
  virtio-blk device with `readonly=on`, plus a tiny bootstrap initramfs
  (`boot-initramfs.cpio.gz`) that loads the x86_64 virtio/ext4 module closure
  and glibc loader, mounts the image, and execs `/init` on it. Init mounts
  tmpfs on `/work`, `/results`, `/tmp`, `/root`, and `/run`, and loads the
  small netfilter module set needed by the `iptables`/`nft` probes. Guest
  memory defaults to `-m 2048` (2 GiB) in `run-qemu.sh`, overridable with
  `ABALONE_VM_MEMORY`. App probes get a 20s per-case timeout to accommodate
  slow JVM/TCG startup and chain required steps with `&&` so an early failure
  cannot be masked by a later success.
- **Deterministic image:** normalize rootfs ownership and timestamps under
  `fakeroot`, set fixed ext4 UUID/hash seed and `SOURCE_DATE_EPOCH=0`/
  `E2FSPROGS_FAKE_TIME=0`, omit the unneeded journal, and build the bootstrap
  cpio with `--reproducible` and sorted entries.
- **Virt-install packaging fix:** expand `$out` when rewriting `build.cfg` so
  virtinst resolves its resources relative to the actual store path rather
  than the literal `$out`.
- **Coverage/test contract:** update `COVERAGE.md` to mark all 63 top-risk
  tools `executed + static`. `tests/qemu_harness_coverage.rs` asserts
  `app_tools.txt` equals the top-risk manifest and matches the coverage rows.
- **No checker change:** the `abalone` library, parser, catalog, policy engine,
  risk scoring, and Lean models are untouched; this is test-harness tooling
  only, so no new Lean model applies.

## Consequences

- The guest rootfs image is large on disk (6.5 GiB logical, ~4.5 GiB
  allocated) but guest runtime memory stays at the 2 GiB default: the image is
  read on demand into page cache,
  the bootstrap initramfs is ~1.1 MiB, and writable state is tmpfs-only, with
  no host shares or network. Boot and matrix runtime grow modestly; app probes
  use a 20s timeout for slow TCG/JVM startup. The image derivation and
  bootstrap initramfs are reproducible.
- Every installed top-risk application is invoked for real in the guest under
  eBPF monitoring, giving execution evidence and real syscall observations to
  compare with static effects. Version/help probes still do not exercise every
  dangerous flag; those remain static-only and every command stays `partial`
  under the coverage definition.
- All 63 top-risk commands have both dangerous static cases and installed
  application probes; `ufw` relies on a small local derivation pinned to its
  upstream release tarball, so its hash/version must be updated deliberately.
- Package or builtin/risk inventory changes require updating the manifests,
  generated cases, coverage table, and tests; the build and test fail closed on
  drift.

## Verification

- `nix build --no-link .#qemu-harness .#qemu-harness-image` passed; the
  rootfs image is a 6.5 GiB read-only ext4 image (`rootfs.ext4`, ~4.5 GiB on
  disk), the boot initramfs is 1.1 MiB, and the guest default is `-m 2048`
  (2 GiB). `nix build --rebuild --no-link .#qemu-harness-image` passed after
  the final image-sizing fix, confirming the derivation is reproducible.
- `nix build --no-link .#qemu-harness-vm-packages` built the complete guest
  tool closure including `ufw`, minimal `virt-install`, `bfg` on
  `jre_minimal`, and `qemu-utils`; the rebuilt `virt-install` `build.cfg`
  contains the actual store prefix (not literal `$out`).
- x86_64 kernel configuration was checked (`CONFIG_EXT4_FS=m`,
  `CONFIG_VIRTIO_BLK=m`, `CONFIG_VIRTIO_PCI=m`, `CONFIG_VIRTIO_MMIO=m`); the
  bootstrap initramfs module set and load order (`virtio_ring` before
  `virtio`, then `virtio_pci_*`, `virtio_blk`, `crc16`, `mbcache`, `jbd2`,
  `ext4`) match the `modules.dep` dependency closure. Live VM runs were
  executed on the aarch64 host; x86_64 live boot was not run on this aarch64
  host.
- `nix run .#qemu-harness -- --mode smoke` (rerun after the final image-sizing
  and module-order fixes): 60 app probes x 10 policies (`checks=1800`, 1119
  allow / 681 deny / 0 error), `exec_pass=60 exec_fail=0`,
  `BUILTIN_SUMMARY dialects=7 names=119 dialect_pairs=367 command_pairs=363
  syntax_pairs=4 checks=3670 errors=0 missing_names=0`,
  `ebpf_monitor_ready=true ebpf_failures=0 monitored_cases=60`, driver elapsed
  51s; smoke exited 0 with `ABALONE_VM_DONE mode=smoke rc=0`.
- `nix run .#qemu-harness -- --mode broken`: 100 broken cases, 30,000 checks,
  30,000 rejected, `accepted=0`, `bash_nonzero=80`, `bash_zero=0`,
  `partial_effect_cases=0`, `ebpf_monitor_ready=true`, `ebpf_failures=0`;
  `ABALONE_VM_DONE mode=broken rc=0`.
- `nix run .#qemu-harness -- --mode matrix --timeout 1800`:
  `cases=806 base_cases=500 contrarian_cases=180 top_risk_cases=63
  app_cases=63 policies=100 command_shell_pairs=2198 checks=219800
  base_checks=132000 contrarian_checks=50000 top_risk_checks=18900
  app_checks=18900 allow=152784 deny=67016 error=0`;
  `defense_allow=0 defense_deny=180 defense_error=0`; `exec_pass=608
  exec_fail=0 static_only=198`; `ebpf_monitor_ready=true ebpf_failures=0
  monitored_cases=608 observed_write_cases=502 observed_read_cases=506
  observed_mut_cases=132 observed_net_cases=3`; audit findings
  `fn_write_miss=2 fn_read_miss=55 fn_fs_mut_miss=3 fn_net_miss=0
  readonly_policy_fn=0`; `BUILTIN_SUMMARY dialects=7 names=119
  dialect_pairs=367 command_pairs=363 syntax_pairs=4 checks=36700 errors=0
  missing_names=0`; `ABALONE_VM_DONE mode=matrix rc=0` (857s driver /
  860s wall). The 55 read misses / 2 write misses / 3 mkdir misses are audit
  observations from real app config/HOME access (mostly unknown-config reads)
  and are triage material for `docs/known-gaps.md`, not matrix failures.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
  --locked -- -D warnings`, and `cargo test --workspace --all-targets --locked`
  passed, including the 4 tests in `tests/qemu_harness_coverage.rs`.
  Driver `cargo fmt`/`clippy --locked --all-targets -- -D warnings` passed;
  local redacted `gitleaks dir` found no leaks.
- Independent review (`openai-codex/gpt-6.3-astra:high`) found the x86_64
  modular-boot gap, app-probe failure masking, non-deterministic ext4 image,
  literal `$out` in virt-install `build.cfg`, stale 0018 note, and coverage
  flags drift; fixes were applied and re-verified (smoke, broken, and matrix
  rerun after fixes; matrix reproducible rebuild passed). A follow-up review
  then found the x86 `virtio_ring`/`virtio` load order, `du -sb` filesystem
  dependence in image sizing, and the indirect-Git coverage definition; those
  were fixed and the smoke, broken, focused tests, and image reproducibility
  checks were rerun on the final build. The full matrix result above was
  collected on the same corpus/boot path immediately before those final
  x86-order/sizing adjustments.
- No checker or Lean model changed; the Lean tree and its existing proofs are
  unaffected by this harness-only change.

## Links

- Package closure and image: [`tools/qemu-harness/nix/package.nix`](../../tools/qemu-harness/nix/package.nix).
- Runner and memory setting: [`tools/qemu-harness/run-qemu.sh`](../../tools/qemu-harness/run-qemu.sh).
- App probes/manifest:
  [`tools/qemu-harness/vm/generators/make_apps.py`](../../tools/qemu-harness/vm/generators/make_apps.py),
  [`app_tools.txt`](../../tools/qemu-harness/vm/generators/app_tools.txt).
- Guest driver: [`tools/qemu-harness/vm/driver/src/main.rs`](../../tools/qemu-harness/vm/driver/src/main.rs).
- Coverage table: [`tools/qemu-harness/COVERAGE.md`](../../tools/qemu-harness/COVERAGE.md).
- Invariant tests: [`tests/qemu_harness_coverage.rs`](../../tests/qemu_harness_coverage.rs).
