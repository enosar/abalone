# 0017 — Isolated QEMU/eBPF audit harness with cached Nix packages

- **Date:** 2026-12-24
- **Status:** Accepted; the initramfs rootfs delivery was superseded by
  [0019](0019-vm-installed-app-probes.md) (read-only ext4 rootfs on virtio-blk,
  tmpfs writable state, 2 GiB default guest RAM); isolation and package-caching
  choices remain in effect.
- **Decision source:** Erik's request to add the QEMU test harness to the
  repository and ensure NixOS packages used to build/run it can be cached.
- **Builds on:** [0001](0001-safety-checker-only.md),
  [0004](0004-supported-scope-and-unknown.md),
  [0016](0016-hardening-issue-fixes.md).

## Context

The hardening audit used an ad hoc `/tmp/abalone-vm` harness: a hand-built
initramfs copied binaries and `ldd` libraries from the host
`/run/current-system/sw`, a Rust guest driver evaluated 500 base + 180
contrarian commands against 100 generated Cedar policies, and a libbpf
tracepoint monitor recorded guest syscalls to find static-analysis false
negatives. It also generated 100 malformed/partial commands for parser
fail-closed testing.

That harness proved useful, but living in `/tmp` made it non-reproducible,
unowned, and dependent on host-packaged binaries that were not tracked or
cached as a package closure. Copying host store binaries also risked silently
changing with the host system and made it hard for others to run the same audit
without rebuilding/redownloading without a cache.

## Alternatives considered

1. **Keep the harness in `/tmp` scripts.** Rejected: not reviewable,
   reproducible, or maintainable; host package copies and `/tmp` logs are
   lost.
2. **Use a full NixOS system VM (`nixosTest`).** Rejected for this tool: a full
   NixOS closure is much larger and slower for a disposable static-checker
   audit, while the harness only needs bash, coreutils, text tools, and the
   driver/BPF binaries. A minimal initramfs gives faster boot and a smaller
   cache closure. The harness is not a NixOS deployment example.
3. **Continue copying `/run/current-system/sw` packages into an initramfs.**
   Rejected: packages would vary by host, be absent from Nix's package graph,
   and would not be cached as a reproducible closure.
4. **Rely only on `cache.nixos.org`.** Rejected: standard Nixpkgs packages are
   substituted there, but the harness driver, BPF monitor, init, initramfs, and
   runner are custom derivations; they could still be rebuilt on every machine.
5. **Cache only the final initramfs.** Rejected: cache only the final image
   would leave driver/BPF/QEMU/kernel/tool package derivations uncached for
   updating contributors; cache the complete runtime closure.

## Choice

- **Checked-in tooling:** Add `tools/qemu-harness/` with the guest init/scripts,
  Rust driver, libbpf monitor, deterministic corpus/policy generators, defense
  policy, QEMU runner, and README. Keep it outside the product crates and
  outside the library's execution path; it is test/audit tooling only.
- **Isolation:** The runner boots a minimal initramfs under QEMU with
  `-nodefaults -no-user-config -display none -monitor none -no-reboot -net none
  -nic none`, no drive/9p/virtiofs sharing, and QEMU serial as the only output.
  Test commands execute only inside the disposable guest; the host never
  executes the generated hostile corpus.
- **Modes:** Provide `smoke` (bounded 60 cases x 10 policies), `broken` (100
  malformed cases x 100 policies x 3 dialects with fail-closed/eBPF
  assertions), and `matrix` (full 680 cases x 100 policies, defense oracle,
  dialect checks, execution, eBPF audit). The runner checks both QEMU exit
  status and a guest `ABALONE_VM_DONE ... rc=0` completion marker.
- **Pinned Nix packages and caching:** Add a root `flake.nix` with a pinned
  `flake.lock` (`nixos-26.11`). Build the guest tool list with
  `pkgs.buildEnv`, use pinned `pkgs.linux`, `pkgs.qemu`, `pkgs.libbpf`,
  `pkgs.python3`, and build custom derivations for the driver/BPF/init/image/
  runner. Filter Nix sources to the driver crate files, VM files, and runner
  script so documentation or unrelated changes do not invalidate cached
  custom outputs.
- **Closure cache script:** Add `tools/qemu-harness/cache.sh`, which builds
  `.#qemu-harness`, `.#qemu-harness-image`, and `.#qemu-harness-vm-packages`,
  enumerates `nix path-info -r`, and copies the complete closure to a
  Nix-supported binary cache (`nix copy --to`). This includes guest packages,
  kernel, QEMU, driver, monitor, and initramfs so other checkouts can
  substitute rather than rebuild.
- **Reproducibility exception:** Track the standalone driver's
  `tools/qemu-harness/vm/driver/Cargo.lock` (explicit `.gitignore` negation)
  for the Nix build; keep the root Rust workspace `Cargo.lock` ignored as
  before.
- **Documentation:** Document usage, isolation, modes, cache workflow, and
  audit limits in `tools/qemu-harness/README.md`; link it from contributor
  guidance and `docs/known-gaps.md`. No checker semantics or Lean model change;
  existing Lean proofs remain in force.

## Rationale

- A checked-in, deterministic harness preserves the prior stress audit and
  makes future parser/policy regressions reproducible.
- Minimal initramfs + host kernel from pinned Nixpkgs keeps the guest small
  while keeping all binaries in Nix's reproducible package graph.
- Cache closure + filtered derivations address the "don't roll uncached
  packages into the tester" concern for both NixOS packages and custom harness
  outputs.
- Isolation is explicit in the QEMU command and validated by guest boot output;
  eBPF remains an observational audit oracle, not an enforcement boundary.

## Consequences

- The repository now has a root Nix flake for this optional harness. Normal
  Cargo/Lean development remains unchanged; Nix is only needed to build/run the
  VM audit.
- First build populates the Nix store with pinned package closures; subsequent
  builds reuse them, and publishing uses `cache.sh` to share the closure via a
  binary cache. Disk use is moderate (minimal guest tools + Rust driver) and
  full matrix runs are TCG-slow (~10 minutes) unless bounded to `smoke` /
  `broken`.
- The guest cannot be used as a security boundary; it is disposable test
  infrastructure. Full matrix can report known static-analysis misses without
  failing; `broken` fails on accepted malformed inputs, side effects, bash
  success, or missing eBPF. The matrix's reported misses remain documented
  audit findings, not green-lights.
- The harness driver lockfile is an explicit tracked exception; root
  `Cargo.lock` stays ignored.
- `tools/qemu-harness/COVERAGE.md` initially recorded the 116-command VM
  coverage: 90 commands executed in the guest, 26 static-only, and **all
  partial** under the strict `full` = all CLI flags tested / `partial` =
  selected flags definition; no command was `full`. Decision 0018 expanded
  this to 173 commands plus the builtin dialect matrix.

## Verification

- `nix flake lock` generated the pinned `flake.lock`; `nix build
  .#qemu-harness` and `nix build .#qemu-harness-image` succeeded from pinned
  packages. A follow-up `nix build --dry-run` after documentation edits showed
  no custom derivations rebuild (filtered sources preserve cache hits).
- `tools/qemu-harness/cache.sh file:///tmp/abalone-qemu-cache-test` copied the
  complete 350-store-path harness closure to the local binary cache and exited
  0.
- QEMU modes on the final image:
  - `--mode smoke`: 60 cases x 10 policies (600 checks, 0 errors),
    `exec_pass=60`, eBPF ready/failures=0 (observed writes 27, reads 31),
    `ABALONE_VM_DONE mode=smoke rc=0`.
  - `--mode broken`: 100 broken cases, 30,000 checks, 30,000 rejected,
    `accepted=0`, `bash_nonzero=80`, `bash_zero=0`,
    `partial_effect_cases=0`, eBPF ready/failures=0;
    `ABALONE_VM_DONE mode=broken rc=0`.
  - `--mode matrix`: 680 cases (500 base + 180 contrarian) x 100 policies,
    1,820 command-shell pairs, 182,000 checks, 0 errors, 180/180 contrarian
    defense denials, `exec_pass=545`, `exec_fail=0`, `static_only=135`,
    eBPF ready/failures=0 with `observed_net_cases=0`; audit findings:
    `fn_write_miss=0`, `fn_read_miss=20`, `fn_fs_mut_miss=0`,
    `fn_net_miss=0`, `readonly_policy_fn=0`; `ABALONE_VM_DONE mode=matrix rc=0`
    (633s driver / 638s QEMU TCG).
- `cargo fmt --manifest-path tools/qemu-harness/vm/driver/Cargo.toml --
  --check` and `cargo clippy --manifest-path
  tools/qemu-harness/vm/driver/Cargo.toml --locked -- -D warnings` passed;
  `bash -n` and Python generator byte-compilation passed.
- Repository checks after the final edit: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
  `cargo test --workspace --all-targets --locked` passed; Lean was unchanged
  and its existing build remains the reference.

## Links

- Harness: [`tools/qemu-harness/README.md`](../../tools/qemu-harness/README.md),
  [`tools/qemu-harness/COVERAGE.md`](../../tools/qemu-harness/COVERAGE.md),
  [`flake.nix`](../../flake.nix),
  [`tools/qemu-harness/nix/package.nix`](../../tools/qemu-harness/nix/package.nix),
  [`tools/qemu-harness/cache.sh`](../../tools/qemu-harness/cache.sh).
- Driver/VM: [`tools/qemu-harness/vm/driver/src/main.rs`](../../tools/qemu-harness/vm/driver/src/main.rs),
  [`tools/qemu-harness/vm/init.c`](../../tools/qemu-harness/vm/init.c),
  [`tools/qemu-harness/vm/bpf/monitor.bpf.c`](../../tools/qemu-harness/vm/bpf/monitor.bpf.c).
- Generators/policies:
  [`tools/qemu-harness/vm/generators/`](../../tools/qemu-harness/vm/generators/),
  [`tools/qemu-harness/vm/defense.cedar`](../../tools/qemu-harness/vm/defense.cedar).
- Existing audit guidance: [`docs/known-gaps.md`](../known-gaps.md).
- Follow-up coverage policy: [0018](0018-vm-risk-and-builtin-coverage.md).
