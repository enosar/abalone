# QEMU audit harness

`tools/qemu-harness/` is an optional, isolated stress/audit harness for
`abalone`. It builds a read-only ext4 rootfs image plus a tiny bootstrap
initramfs (only the block/ext4 modules needed on kernels such as x86_64 and the
dynamic loader) from pinned Nixpkgs packages, boots it under QEMU with **no
network interface and no host filesystem/device sharing**, and runs the static
checker against generated command/policy corpora inside the guest. The real
rootfs stays on the read-only block image (not in RAM) and writable guest state
lives in tmpfs. A small eBPF monitor records actual guest syscalls as an audit
oracle for static evidence misses.

The harness is test tooling only. The `abalone` library remains a static
checker and does not gain an execution engine. All test commands run inside the
disposable VM; **never execute the generated hostile scripts on the host**.

## Layout

- `flake.nix` / `tools/qemu-harness/nix/package.nix` — pinned Nix packages,
  read-only rootfs image build, filtered source derivations, and QEMU runner.
- `vm/boot_init.c` — minimal bootstrap PID 1 from the tiny initramfs: loads
  virtio-blk/ext4 modules when the kernel builds them modular, mounts the
  read-only ext4 rootfs, and execs `/init` on it.
- `vm/init.c`, `vm/init.sh` — rootfs PID 1 mounting `/proc`, `/sys`, `/dev`
  and writable tmpfs directories, loading the netfilter kernel modules,
  selecting the requested mode from the kernel command line, and powering off.
- `vm/driver/` — standalone Rust guest driver using the local `abalone` facade.
  It generates/loads the cases and policies, runs the checker, executes the
  corpus scripts in `/work`, and correlates eBPF observations.
- `vm/bpf/` — libbpf ring-buffer syscall monitor and BPF tracepoint program.
- `vm/generators/` — deterministic generators for the 806-case matrix corpus
  (500 base + 180 contrarian + 63 top-risk static cases + 63 app probes),
  100 case-broken corpus, and 100 Cedar policies.
- `vm/defense.cedar` — read-only / deny-unknown defense oracle for contrarian
  cases.
- `run-qemu.sh` — QEMU invocation with isolation flags and guest-verdict check.
- `cache.sh` — copies the complete harness closure to a Nix binary cache.

## Run

```sh
# Quick check: bounded subset of the corpus/policies (60 cases x 10 policies)
nix run .#qemu-harness -- --mode smoke

# Malformed/partial-command audit (100 broken cases x 100 policies x 3 dialects)
nix run .#qemu-harness -- --mode broken

# Full matrix, save serial log (806 cases x 100 policies + defense policy + eBPF)
nix run .#qemu-harness -- --mode matrix --timeout 1200 --out qemu-matrix.log
```

`run-qemu.sh` also accepts `--out LOG` and `--timeout SECONDS` (default 3600).
The runner prints QEMU serial output, checks QEMU exit status, and requires the
guest to emit `=== ABALONE_VM_DONE mode=<mode> rc=0 ===`; otherwise it exits
nonzero. Guest boot reports `net_devices_begin` / `routes_begin` /
`interfaces_begin` sections so isolation is visible in the log.

Modes:

- **`smoke`** — sorted first 60 cases and first 10 policies, with eBPF enabled.
  Because the 63 `apps_*` probes sort first, smoke executes 60 real application
  probes across 10 policies plus the builtin dialect subset. Intended for quick
  contributor verification on TCG.
- **`broken`** — 100 malformed/partial scripts (80 executable partial inputs +
  20 hostile static inputs), 100 policies, 3 dialects. The driver fails if any
  case is parsed/accepted, if a partial script has an eBPF-observed side effect
  or bash exits zero, or if the eBPF monitor is unavailable.
- **`matrix`** — full 806 cases across 100 policies, defense policy, dialect
  matrix, execution and eBPF monitoring. It also runs the builtin dialect
  matrix (119 builtin names across 7 shell dialects: 367 dialect/builtin pairs
  = 363 command-builtin probes + 4 syntax-only `[[`/`]]` extended-test probes,
  x 100 policies), includes 63 top-quartile risky `TOP_250_COMMANDS` static
  cases, and executes 63 safe offline probes of the installed top-risk
  application binaries. It prints observed static-analysis gaps
  (`FN_WRITE_MISS`, `FN_READ_MISS`, etc.); those are audit findings to triage
  against `docs/known-gaps.md`, not policy enforcement. The driver exits
  nonzero on command execution failures, checker errors, missing/failed eBPF,
  or missing/failed builtin coverage.

The guest rootfs image contains `bashInteractive`, coreutils, grep, sed, gawk,
findutils, diffutils, tar, gzip, hostname, `git`, the 63 installed top-risk
application packages (see [`COVERAGE.md`](COVERAGE.md); `ufw` comes from its
pinned upstream tarball and `virt-install` is a minimal CLI extraction to keep
the image smaller), the harness binaries, generated corpora, and policies. The
rootfs is a Nix-built read-only ext4 image attached as the only virtio-blk
device (`readonly=on`); the tiny bootstrap initramfs contains only the
virtio-blk/ext4 module set and glibc loader needed to mount it on x86_64.
`/work`, `/results`, `/tmp`, `/root`, and `/run` are disposable tmpfs mounts.
The guest boots with `-m 2048` (2 GiB) by default (override with
`ABALONE_VM_MEMORY`). The ext4 image uses a fixed UUID/hash seed, normalized
ownership and timestamps, and no journal so the derivation is reproducible.

## Command coverage

The checked-in corpora currently exercise 173 commands: 153 executed in the
guest and 20 static-only. All are **partial** under the strict definition
`full` = every CLI flag/option tested, `partial` = a selection of flags/forms
tested; no command is currently `full`. See
[`COVERAGE.md`](COVERAGE.md) for the per-command table, flags/forms exercised,
the top-quartile risky utility selection, and the builtin dialect matrix.
Update that note when generated corpora, risk rankings, or defense cases
change.

## Why packages are cached

The guest is built from pinned Nixpkgs packages (`flake.lock`), not copies of
host `/run/current-system/sw` binaries:

- `pkgs.buildEnv` (`abalone-vm-tools`) contains the complete explicit guest
  tool list. Nixpopulates/substitutes these package store paths from the normal
  binary cache (`cache.nixos.org`) on first build, then keeps them in the local
  Nix store.
- The custom derivations (`abalone-vm-driver`, BPF monitor, init, rootfs
  image, runner) are ordinary Nix store outputs. Their sources are filtered to the
  files they actually use, so documentation or unrelated repository changes do
  not invalidate cached guest images.
- To make the custom closure available to other machines/CI, copy the entire
  closure to a binary cache:

```sh
# Local file binary cache example
tools/qemu-harness/cache.sh file:///var/cache/abalone-qemu

# Or use any Nix-supported destination via the environment
ABALONE_QEMU_NIX_CACHE=s3://my-bucket/abalone-qemu tools/qemu-harness/cache.sh
```

`cache.sh` runs `nix build .#qemu-harness .#qemu-harness-image
.#qemu-harness-vm-packages`, collects `nix path-info -r` for those roots
(including the driver, BPF monitor, VM tools, kernel, and QEMU), and runs
`nix copy --to <cache>`. The cache then contains all NixOS packages used to
build and run the harness, not just an uncached local image.

Consume a populated cache with normal Nix substituter options, for example:

```sh
nix build .#qemu-harness --option substituters "file:///var/cache/abalone-qemu https://cache.nixos.org"
```

`nix build .#qemu-harness-vm-packages` builds only the explicit guest tool
closure if you want to warm the package cache without building the full image.

## Notes and limits

- Supported hosts: `aarch64-linux` and `x86_64-linux` (guest architecture
  matches the host; no cross-architecture guest emulation is attempted).
- QEMU runs with TCG (`-machine virt`/`q35`, no KVM acceleration), `-nodefaults`,
  `-no-user-config`, `-net none`, `-nic none`, and no 9p/virtiofs sharing. The
  only block device is the Nix-built read-only ext4 rootfs image attached via
  virtio-blk with `readonly=on`; guest writes go to tmpfs. Do not add host
  shares to test hostile content.
- The eBPF monitor requires a kernel with tracepoint/BPF support and sufficient
  privileges in the guest (the rootfs init runs as guest root). It is an
  observational audit oracle, not an enforcement boundary; syscall visibility
  is limited to executed commands and filtered paths.
- The 100-policy matrix and `defense.cedar` are test fixtures, not a substitute
  for reviewing a deployment-specific policy. See `docs/known-gaps.md`,
  `docs/security-model.md`, and the decision log for the static checker's
  documented limits.
- The driver has its own checked-in `Cargo.lock` (an explicit exception to the
  repository's root `Cargo.lock` ignore rule) so its Nix build is reproducible.
  The root Rust workspace lock remains ignored as before.
