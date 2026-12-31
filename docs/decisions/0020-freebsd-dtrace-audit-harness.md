# 0020 — Native FreeBSD policy and BSD-tool audit with DTrace

- **Date:** 2026-12-30
- **Status:** Accepted
- **Decision source:** Erik requested a FreeBSD counterpart to the Linux VM
  harness, using DTrace to inspect successful and failed filesystem syscalls,
  then clarified that Abalone policy evaluation and BSD-style command parsing
  must run inside FreeBSD itself.

## Context

The Linux QEMU/eBPF harness tests GNU-oriented tooling. A BSD flavor hint in a
Linux process cannot demonstrate that the checker runs on FreeBSD or compare
its predictions with real BSD utility behavior. Syscall entries alone also
cannot distinguish a write attempt from a successful write, and write-capable
opens do not necessarily modify files.

## Alternatives considered

1. Run GNU tools with BSD-looking arguments on Linux: not an implementation of
   BSD utility semantics.
2. Execute FreeBSD commands but evaluate Cedar only on the Linux host: useful
   trace comparison, but fails the clarified native-checker requirement.
3. Build Rust dependencies inside an offline FreeBSD VM: possible but slower
   and larger than cross-compiling a guest executable against the exact release.
4. Use a writable preprovisioned FreeBSD VM disk: unnecessary persistent state;
   a read-only live CD and tmpfs suffice for the bounded fixtures.

## Choice

Add optional `tools/freebsd-harness/`, exposed as `.#freebsd-harness` and
`.#freebsd-harness-image`, without changing the library's static-only scope or
replacing the Linux harness.

- Pin the official FreeBSD 14.4-RELEASE amd64 disc1 ISO by SHA256 and preserve
  its boot equipment when remastering it with xorriso.
- Cross-compile a native FreeBSD audit companion using pinned Rust 1.94.0,
  matching FreeBSD standard library, and a sysroot extracted from that ISO.
  Use FreeBSD's runtime loader and libraries, never Nix-store runtime paths.
  Expand DTrace's C macros per fixture during the image build because official
  live media omits the C toolchain; runtime tracing needs no guest compiler.
- Execute the native checker and Cedar policies in the guest. Apply
  `ShellDialect::Sh` separately from `EnvironmentFlavor::Bsd`, and compare
  `check_with_hints` and `evaluate_with_hints` decisions and intent IR.
- Run 16 smoke / 31 matrix fixtures against baseline, read-only and explicit
  forbid rulesets. Use native base-system tools and BSD flags, with both
  successful tmpfs operations and deliberately failed ISO operations.
- Trace the controlled process tree with DTrace. Pair entries/returns, retain
  errno, propagate descriptor paths across duplication/fork, and bound the
  traced shell to 64 descriptors. Use one emulated CPU for monitor counters.
- Distinguish write capability, definite mutation, positive-byte data movement
  and failed attempts. Reject incomplete evidence, monitor diagnostics/drops,
  missing positive control, execution mismatches, missing static mutation
  effects, or read-only Cedar permits for observed successful mutations.
  Conservative denials of benign executions remain visible findings, not hard
  failures or a reason to weaken static analysis.
- Use TCG, one read-only CD, no writable disks/NICs/host shares/passthrough, and
  tmpfs for runtime state. Check native guest analysis, a completion marker,
  QEMU status, and an independent host analysis.

## Rationale and consequences

This tests Abalone's actual FreeBSD build and runtime, not just a flavor
selection on Linux. BSD command syntax remains catalog/lowering behavior layered
on the existing shell parser; no separate BSD shell grammar is introduced.

Denied fixtures execute solely to audit static predictions. Cedar does not
cause syscall failure; guest filesystem permissions and read-only mounts do.
The harness remains test tooling, not an execution engine, policy-enforcement
boundary, or proof of safety. Production deployments still require sandboxing,
firewall rules, least privilege and other defense-in-depth controls.

The initial build downloads the official ISO and pinned dependencies. Coverage
is partial and fixture-specific: no arbitrary shared-mmap writes, daemon
lifetimes, networking, other BSD operating systems, or complete CLI inventories.
New cases must extend trace coverage and expectations rather than silently
ignoring unsupported evidence.

## Proof and executable mapping

[`lean/AbaloneProofs/FreebsdAudit.lean`](../../lean/AbaloneProofs/FreebsdAudit.lean)
models paired/scoped events, write capability versus successful mutation,
failed attempts, native/BSD prerequisites, and fail-closed completion. Named
rules include `errno_failure_never_mutates`, `unpaired_never_mutates`,
`outside_scope_never_mutates`, `missing_evidence_fails`, `trace_fault_fails`,
`non_native_fails`, `readonly_mutation_fails`, and `readonly_attempt_fails`. The
`freebsd_audit_consistency_witness` contains accepted and rejected concrete
cases; all key rules print their axiom dependencies.

This is an abstract model, not a mechanical proof of DTrace, Rust, FreeBSD,
QEMU isolation, descriptor attribution, or the parser. Executable correspondence
is checked by the companion regression tests and actual guest smoke/matrix
runs described in [`tools/freebsd-harness/README.md`](../../tools/freebsd-harness/README.md).

Primary references:
[FreeBSD DTrace handbook](https://docs.freebsd.org/en/books/handbook/dtrace/),
[FreeBSD syscall-return implementation](https://github.com/freebsd/freebsd-src/blob/releng/14.4/sys/kern/subr_syscall.c),
[official release checksums](https://download.freebsd.org/releases/amd64/amd64/ISO-IMAGES/14.4/CHECKSUM.SHA256-FreeBSD-14.4-RELEASE-amd64),
[Rust 1.94 manifest](https://static.rust-lang.org/dist/channel-rust-1.94.0.toml).

## Recorded verification

- Native FreeBSD 14.4 amd64 smoke (16 cases) and matrix (31 cases), each against
  all three Cedar rulesets: guest analysis and independent host analysis passed,
  with `ABALONE_FREEBSD_DONE` / `ABALONE_FREEBSD_HOST_DONE` status zero.
- The native checker exercised BSD hints and required agreement between
  `check_with_hints` and `evaluate_with_hints` before any fixture execution.
- Five focused companion regression tests passed. The pinned Lean 4.14 model
  tree built; the audit consistency witness has no axiom dependencies.
- Guest shell syntax and DTrace build-time macro expansion were checked.
  Nix exports evaluated for the x86_64 Linux runner and aarch64 Linux host;
  only the x86_64-host guest was booted.
- Runtime integration exposed live-media `cpp` omission, FreeBSD's raw
  `struct proc::p_pid` process-provider field, and the 8 MiB DTrace buffer
  limit. The implementation handles these directly rather than suppressing
  diagnostics or bypassing monitoring.
- The non-in-place BSD sed probe produced a conservative read-only denial with
  no observed mutation. It remains an explicit finding, not a policy relaxation.
