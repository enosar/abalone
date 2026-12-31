# 0021 — Expanded FreeBSD policy, command and application matrix

- **Date:** 2026-12-30
- **Status:** Accepted
- **Decision source:** Erik requested FreeBSD coverage comparable to the Linux
  harness, varied command complexity and intent validation, and 20–30 additional
  installed applications including curl.

## Context

[Decision 0020](0020-freebsd-dtrace-audit-harness.md) established real native
FreeBSD/Cedar evaluation, BSD hints, DTrace return evidence and isolated live-CD
execution. Its initial 16/31 cases and three policies were useful smoke coverage,
not comparable to the Linux harness's breadth. Merely installing tools or
executing their help output would not validate their behavior.

## Alternatives considered

1. Replay Linux/GNU strings unchanged: increases counts without validating BSD
   flags or native utility behavior.
2. Pad fixture counts with renamed paths: provides little independent coverage.
3. Use a networked guest to install latest packages: introduces mutable state,
   online execution and dependency drift.
4. Treat all applications as precisely modeled: hides existing catalog gaps.
5. Reuse the Linux policy corpus while authoring independent BSD command cases
   and offline functional application probes: preserves comparable policy
   dimensions without pretending the operating-system inventories are identical.

## Choice

Extend the optional harness, not the static-checker product:

- Author BSD option and operand variants across direct commands, pipelines,
  append/conditionals, case dispatch, substitutions, bounded loops, groups and
  waited-for children. Require at least 806 distinct normalized runtime bodies.
- Use the same 100 generated Cedar policies as Linux plus the three fixed
  return-audit policies. Exercise both public APIs for every policy/case, reject
  Cedar diagnostics and compare decisions/IR. Maintain the exact 367-pair,
  seven-dialect static builtin matrix and 119-name union with BSD hints.
- Give cases independent expected intent/effect/path subsets, network targets,
  ports, environment keys and explicit unknown requirements. Never derive those
  expected values from actual predictions to make a run pass.
- Keep malformed, unsupported, unresolved and higher-risk probes analysis-only.
  Match actual runtime interpreters to analyzed Sh/Bash/Zsh dialects. Preserve
  direct array assignment as a visible fail-closed parser limitation, while
  functional interpreter `-c` cases test native array execution opaquely.
- Package 25 additional real FreeBSD applications using a SHA256/size/ABI-pinned
  64-package official quarterly closure. Extract without running postinstall
  scripts or target executables on the host. Verify paths, symlinks, executable
  interpreters and ELF library closure against the pinned base sysroot.
- Require successful exec evidence for all 25 exact installed paths, and compare
  functional results rather than accepting help/version output as coverage.
- Use a fixed guest-loopback HTTP service for client tests. Keep QEMU without
  NICs, forwarding or external services; use explicit readiness and bounded
  requests. Retain read-only CD/tmpfs isolation and no host shares.
- Extend paired evidence to positive-byte reads, Internet-family network
  attempts and successful execs, separate from filesystem mutations/failures.
  Preserve strict completeness, diagnostics, counters and positive-control gates.

## Rationale and consequences

This checks actual FreeBSD binaries and native Abalone evaluation, not only
flavor hints on Linux. Required normalized-body uniqueness prevents path-only
padding. Application values and successful exec paths distinguish meaningful
probes from inventory lists. Explicit unknown/opaque modes report real analysis
limits rather than promising complete modeling of application internals.

The authored matrix contains 1076 runtime and 22 analysis-only fixtures, including
11 expected parse rejections; smoke has 68 runtime plus the same static fixtures.
The runtime families and per-tool variants are recorded in
[`tools/freebsd-harness/COVERAGE.md`](../../tools/freebsd-harness/COVERAGE.md).
Counts remain inventory assertions, not evidence that every option is covered.

The 100 shared policies are a broad API/decision matrix. The three audit policies
additionally correlate observed effects with allow/deny predictions; none is a
kernel enforcement mechanism. Denied commands intentionally execute only inside
the disposable guest. Static required subsets are not an exact syscall-to-IR
proof. Arbitrary mmap writes, daemon lifetimes, remote networking, all syscalls
and other BSD operating systems remain outside this fixture harness.

Native integration exposed descriptor passing by Capsicum/libcasper in BSD
head/md5 and Ruby's typed wakeup descriptors. Replace the initial PID/fd map
with version-pinned kernel open-file-description identity and captured open
provenance. Dup/fork/SCM_RIGHTS retain identity; final-reference `_fdrop` retires
cached paths before reuse. Only positively typed non-filesystem objects get
virtual labels; unresolved vnode/FIFO paths remain failures. A paired
`tmpfs_create` return proves empty-file creation that `O_CREAT` alone cannot.
A compile-only preflight checks the actual monitor before native policy
evaluation. Kernel/CTF access errors and diagnostics remain hard failures.

The live descriptor table is a snapshot, not a held reference. The model assumes
correct identity observation/final-drop coverage; it does not mechanically prove
kernel concurrency, CTF layout or arbitrary descriptor races. The guest remains
version-pinned, single-CPU and bounded. The socket matrix also includes a traced,
immediately closed ephemeral loopback listener, independent of the untraced
HTTP fixture. Lua's stdin-script `-` must not follow `--`, which denotes a
literal filename instead; the functional probes use the actual interpreter CLI.

The copied launcher executes from `/work/payload/`, outside the compared fixture
resources. `/abalone/` remains in scope for deliberate read-only mutation targets.
This separates infrastructure reads from the analyzed command without weakening
read/unknown coverage gates. Unexpected CLI exits include prefixed stdout/stderr
diagnostics in serial evidence because guest tmpfs disappears at shutdown.

BSD `cmp` compares regular files through memory mappings. Network downloads,
CPU-only computations and mmap-capable searches can therefore pass exact-content
checks without any positive scoped `read(2)` return. Their authored byte-read
requirements reflect that distinction; logical file-read assertions and all
observed-read/static-effect-or-unknown checks remain intact. See the pinned
[FreeBSD comparison implementation](https://github.com/freebsd/freebsd-src/blob/releng/14.4/usr.bin/cmp/regular.c).

The expanded native run exposed a valid Git clone `openat` whose raw user
pathname could not be read by DTrace at syscall entry. The kernel subsequently
completed the operation. Capture pathname bytes from
`fbt::cache_fplookup:entry`, after `namei_getpath` copies them into kernel
storage and before either lookup path can rewrite the buffer. Match the saved
syscall operand pointer, preserve entry-time cwd/dirfd provenance, and retain
only the first matching capture. `proc:::exec` supplies the copied executable
name before the old address space disappears. Missing captures still fail
closed; diagnostics remain fatal. The corpus defines one canonical order shared
by the manifest, guest execution and strict serial parser: positive control,
all application variants, then the base-command cross product. There is no
guest-only reordering or relaxed out-of-order acceptance.
Primary contracts: [namei](https://github.com/freebsd/freebsd-src/blob/releng/14.4/sys/kern/vfs_lookup.c),
[fast lookup](https://github.com/freebsd/freebsd-src/blob/releng/14.4/sys/kern/vfs_cache.c),
and [exec](https://github.com/freebsd/freebsd-src/blob/releng/14.4/sys/kern/kern_exec.c).

CMake legitimately probes `mkdir("")`. Preserve that positively captured empty
operand as `<empty-path>`, a non-path marker accepted only for pathname syscalls
returning `-1/ENOENT`. Missing capture, fd-I/O markers and successful empty-name
operations still fail closed. Native fixtures also preserve SQLite's CSV CRLF
output and jq 1.8's parse-error exit status 5. BSD reverse `tail` uses mappings;
`wc -m` in the single-byte C locale may use file size rather than `read(2)`.
Those byte-read requirements are distinct from logical file-read effects.

Do not infer utility-level changes from an idempotent request: FreeBSD `chmod`
skips `fchmodat` when the requested mode already matches on this tmpfs fixture.
The recursive probe removes group/other permissions so actual metadata returns
are required. The shell hash probe caches an unqualified `cat` before displaying
the cache; a qualified `/bin/cat` does not populate it. These fixtures retain the
metadata/positive-byte-write gates rather than weakening them. See
[chmod's equality check](https://github.com/freebsd/freebsd-src/blob/releng/14.4/bin/chmod/chmod.c).

The complete native audit also found a product-level omission: `split` and
`csplit` issued positive input-file reads while their shared catalog exposed only
writing. Retain primary `WriteFiles`, add `ReadFiles`, and project the input
operand independently from option values, output prefixes and boundary patterns.
Unknown options, missing option arguments and dynamic paths remain conservative.
This fixes both BSD and default-flavor analysis rather than exempting the probes
from read-policy checks. Focused regressions exercise wrappers, options, stdin,
dynamic operands, and read permits/forbids through both facade APIs.

The full native audit emitted `FREEBSD_AUDIT_PASS`, but the rc replacement's
init-coordinated `shutdown` returned to a login prompt instead of powering off.
Finish by stopping the loopback fixture and calling `halt -p -q` directly.
The kernel still synchronizes filesystems because `RB_NOSYNC` is not requested;
all writable storage is disposable tmpfs. Retain the host's successful-QEMU-exit,
guest-completion and independent-analysis gates. This is harness termination,
not a product execution lifecycle. See the pinned
[reboot/halt implementation](https://github.com/freebsd/freebsd-src/blob/releng/14.4/sbin/reboot/reboot.c).

## Formal and executable correspondence

The model was extended before implementation in
[`lean/AbaloneProofs/FreebsdAudit.lean`](../../lean/AbaloneProofs/FreebsdAudit.lean):

- `semanticMatches`, `missing_expected_intent_fails`,
  `missing_expected_path_fails`, `expanded_semantics_consistency_witness`:
  authored required evidence and explicit uncertainty.
- `rejected_never_executes`, `static_only_never_executes`: safe execution gating.
- `comprehensive`, `missing_tool_coverage_fails`,
  `missing_semantic_checks_fails`, `comprehensive_matrix_consistency_witness`:
  native checks, policy/builtin/complexity dimensions and all required tools.
- `network_wrapper_semantics_witness`: URL, port and environment evidence.
- `failed_read_is_not_success`, `missing_required_read_fails`,
  `missing_required_network_fails`, `unmodeled_known_read_network_fails`,
  `expanded_runtime_consistency_witness`: read/network coverage and uncertainty.
- `namespace_mutation_consistency_witness`: successful namespace/length changes
  are mutations, not byte-write or open-capability claims.
- `wrong_path_operand_ignored`, `captured_path_is_immutable`,
  `empty_path_stays_unresolved`, `kernel_path_capture_consistency_witness`:
  initial matching kernel pathname capture, without reading raw user memory.
- `missing_capture_never_empty`, `empty_operand_success_rejected`,
  `empty_operand_consistency_witness`: known failed empty lookups are not
  missing paths or successful filesystem operations.
- `descriptor_transfer_preserves_resolution`, invalid/unknown descriptor rules,
  `final_drop_prevents_stale_path_reuse`, `descriptor_identity_consistency_witness`:
  shared identity, strict unknown rejection, typed virtual objects and retirement.
- `vnode_creation_failure_never_mutates`, `unpaired_vnode_creation_never_mutates`,
  `vnode_creation_consistency_witness`: independent paired creation evidence.
- `split_missing_read_effect_rejected`, `split_missing_read_intent_rejected`,
  `split_missing_positive_read_rejected`, `split_primary_write_preserved`,
  `split_read_write_consistency_witness`: both semantic read evidence and actual
  positive reads for the two chunking fixtures, preserving writing as primary.

Concrete witnesses cover accepted and rejected cases and print axiom dependencies;
no custom axioms, `sorry` or `admit` are introduced. These are abstract models,
not a mechanical proof of Rust, DTrace, package provenance, kernel attribution,
QEMU isolation or the shell parser. The
[Lean mapping](../../lean/README.md#model-abaloneproofsfreebsdauditlean)
links focused consumer-visible regression tests. Actual guest/host results belong
in the [harness verification record](../../tools/freebsd-harness/README.md#implementation-and-verification).
