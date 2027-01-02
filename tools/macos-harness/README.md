# macOS userland and Xcode functional harness

This standalone harness analyzes authored macOS commands with Abalone's BSD
flavor, evaluates three Cedar policies through both public APIs, and—only when
explicitly invoked in your disposable macOS VM—runs native functional fixtures.
It does not add execution to the Abalone library, provision macOS, ship an Apple
SDK, or emulate Apple's tools with Linux/GNU substitutes.

**Native execution has not been verified on macOS during Linux development.**
Linux static checks, Rust tests, and shell syntax checks are not native runtime
coverage. The VM commands below are the native verification procedure.

## Before native execution

1. Supply and license your own macOS VM and Apple developer tools. Use a fresh
   snapshot and an ordinary, non-root user. Do not use `sudo` for the harness.
2. Disable shared folders, clipboard integration, host device passthrough, and
   the guest network before executing fixtures. Install/prewarm dependencies and
   finish Xcode license/component setup before disconnecting networking. Do not
   weaken SIP or the signed/sealed system volume for this suite.
3. Use an existing APFS directory for scratch data; the harness never formats a
   disk, attaches an image, creates a volume, or mutates snapshots. All authored
   filesystem targets are private fixture operands; this is not a sandbox that
   can enforce that arbitrary child code never touches other VM state.
4. Install matching standalone Command Line Tools for `--profile clt`, or full
   Xcode for `--profile xcode`. The latter includes an offline project build and
   requires an active `.app/Contents/Developer` selection. CLT alone is not full
   Xcode. You can select a developer directory per invocation with the explicit
   `DEVELOPER_DIR` environment variable; the harness does not change system-wide
   `xcode-select` settings.
5. Install Rust and copy this checkout into the VM. Fetch the standalone driver's
   **locked** dependencies before isolation if they are not already cached:

   ```sh
   cargo fetch --manifest-path tools/qemu-harness/vm/driver/Cargo.toml --locked
   ```

   The launcher always builds offline. It does not install software, accept
   licenses, download SDKs/Simulator runtimes, or invoke a package manager.

The target is current macOS with Apple-provided BSD utilities and a matching
macOS SDK, on either Intel or Apple silicon. Exact OS build, architecture,
developer directory, SDK version/path, and selected tool resolutions are
recorded rather than inferred from a generic "BSD" label. No older-macOS support
claim is made; Apple can change flags independently of upstream FreeBSD.

## Linux-safe inventory and analysis

Run from the checkout root:

```sh
cargo run --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --locked --offline --bin abalone-macos-audit -- \
  list --profile xcode --mode matrix --out macos-inventory.json

cargo run --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --locked --offline --bin abalone-macos-audit -- \
  check --profile clt --mode matrix --out macos-static-clt.json

cargo run --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --locked --offline --bin abalone-macos-audit -- \
  check --profile xcode --mode matrix --out macos-static-xcode.json
```

`list` and `check` **never execute fixture, setup, compiler, or Apple utility
commands**, including analysis-only destructive strings. Existing output files
are never overwritten. Omit `--out` to print JSON to stdout.

`check` writes its report before returning failure for authored semantic/policy
findings. Uncatalogued Apple tools must retain `Effect::Unknown`; unknown tools
are not declared safe simply to make a policy pass. Expected parser rejections
must be parse errors from both `check_with_hints` and `evaluate_with_hints` under
all three policies. Each selected case has independently authored intent/effect/
path or uncertainty expectations, not expectations copied from checker output.

A static report has `native: null`. It cannot pass `verify-report` as evidence
of native execution.

## Native VM execution

Choose new report filenames; keep them outside the source tree if desired.
`--scratch-parent` must already exist, be a real directory rather than a symlink,
and resolve to APFS. On macOS, prefer an explicit path under `/private/tmp`
rather than the `/tmp` symlink.

```sh
bash tools/macos-harness/run.sh --disposable-vm \
  --profile clt --mode smoke \
  --scratch-parent /private/tmp --out macos-smoke.json

bash tools/macos-harness/run.sh --disposable-vm \
  --profile clt --mode matrix \
  --scratch-parent /private/tmp --out macos-clt.json

DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  bash tools/macos-harness/run.sh --disposable-vm \
  --profile xcode --mode matrix \
  --scratch-parent /private/tmp --out macos-xcode.json
```

The direct binary's `run` command accepts the same options. Both the launcher
and binary refuse non-Darwin execution and root; explicit `--disposable-vm` is a
caller attestation, **not proof** that the machine is virtualized or isolated.
The Rust guard precedes scratch/report creation or tool execution on Linux.

Preflight resolves real Apple tools, compiles the checked-in APFS probe using
`xcrun --sdk macosx clang`, and queries `statfs` through that probe. Non-APFS
scratch, missing tools/SDK, incomplete Xcode selection, or unexpected parse
failures are errors—not skipped passing rows. The CLT profile excludes full-
Xcode fixtures; smoke excludes matrix-only fixtures explicitly in inventory.

Every executed fixture uses its actual `/bin/sh`, `/bin/bash`, or `/bin/zsh`
matching the analyzed dialect. Utility flavor and shell grammar are separate.
Setup/case/assertion processes have a system-only PATH, private HOME/TMPDIR,
cleared environment, C locale, UTC timezone, no user shell startup files, and
process-group cleanup. Each subprocess has a bounded timeout (at most 180
seconds) and a one-MiB raw-output limit per stream. Nonblocking capture prevents
a silent descendant holding a pipe from hanging completion. These controls are
not a security boundary for arbitrary programs.

Raw bounded stdout/stderr logs and fixture artifacts remain in a private run
root reported in the JSON/error message. No broad cleanup command runs
implicitly. Inspect the evidence and discard/restore the disposable VM when
finished.

## What counts as a native pass

- Exact selected fixture identity and order, three-policy/static evidence
  agreement, and independently authored expectations must hold.
- Only `runtime` fixtures execute. `analysis-only` and `reject` rows never do;
  unexpectedly unparsable runtime/setup/assertion scripts also do not execute.
- Setup must succeed; the actual case exit must match; timeouts/output limits
  fail. Every runtime case requires nonempty functional assertions over actual
  bytes, metadata, symlinks, inode independence, sparse allocation, or native
  command output. Version/help/discovery alone is not full functional coverage.
- The report must contain every selected runtime row with every assertion;
  missing, reordered, truncated, false, or incompatible evidence fails.
- Cedar denial is not a sandbox: harmless authored VM fixtures can deliberately
  execute after read-only/forbid denial to compare static predictions with their
  actual results. Administrative destructive probes remain analysis-only.

`cp -c` success does **not** establish cloning: Apple permits a normal-copy
fallback. Separate direct `clonefile` and `COPYFILE_CLONE_FORCE` probes must
succeed without fallback, and clone writes must leave the original bytes intact
with distinct inodes. These are native API/behavior witnesses, not a physical
APFS extent-sharing measurement or a claim about VM-host disk allocation.

This is a **functional/metadata harness**, not the FreeBSD DTrace or Linux eBPF
syscall-return monitor. It does not prove all read/write paths, exact descendant
exec identities, failed syscall returns, SIP-protected calls, mmap effects, or
that the OS enforced a Cedar denial. No DTrace trace is fabricated or substituted
with command exits. See [research notes](RESEARCH.md) and
[coverage inventory](COVERAGE.md) for the explicit boundary.

## Offline report verification

Copy the completed native JSON report back using your chosen trusted transport:

```sh
cargo run --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --locked --offline --bin abalone-macos-audit -- \
  verify-report --report macos-clt.json
```

Verification independently rebuilds the selected in-tree corpus, re-runs static
checks, validates native metadata/tool identity fields, and rejects missing or
failed execution/assertion records. Reports from a different fixture revision
must not silently validate. This is structural consistency checking of trusted
VM-produced evidence, **not cryptographic attestation or proof that a forged
JSON file came from macOS**. Never execute scripts read from a report.

## Development checks

```sh
cargo test --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --locked --offline --bin abalone-macos-audit
cargo clippy --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --locked --offline --bin abalone-macos-audit -- -D warnings
bash -n tools/macos-harness/run.sh
```

The Lean tooling model is
[`MacosHarness.lean`](../../lean/AbaloneProofs/MacosHarness.lean), with mapping
and limitations in [`lean/README.md`](../../lean/README.md) and rationale in
[decision 0022](../../docs/decisions/0022-macos-userland-harness.md). It proves the
abstract gates/evidence rules, not Darwin behavior or Rust compliance.

## Recorded Linux verification

- All standalone driver binaries' tests passed: 15 existing FreeBSD companion
  tests and six new macOS corpus/report-boundary tests.
- Focused macOS companion Clippy with `-D warnings`, root/standalone formatting
  checks, and launcher `bash -n` passed.
- Actual CLI `list`/`check` passed for both profiles in smoke and matrix modes;
  the full Xcode inventory has 57 runtime candidates, ten analysis-only forms
  and three parser rejections, with `native: null`.
- The actual Rust binary and shell launcher refused native execution on Linux
  before creating native reports/scratch state. Static-report promotion and
  overwriting an existing report were rejected.
- The C helper's Linux refusal branch compiled with strict C warnings and
  refused to substitute native APFS behavior. This does not compile or verify
  its Apple API branch.
- The complete pinned Lean 4.14.0 library built, including the new harness model
  and axiom reports. `forge-check` was not available on PATH.

The Darwin-only Rust execution module, Apple C branch, real metadata/clone
behavior, tool versions and Xcode project remain **unverified until the VM run**.
