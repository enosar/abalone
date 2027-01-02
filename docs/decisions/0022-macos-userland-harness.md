# 0022 — Native macOS userland and Xcode functional harness

- **Date:** 2027-01-01
- **Status:** Accepted
- **Decision source:** Erik requested starting a macOS test suite on a branch
  from Linux, with native verification to be performed in a user-supplied macOS
  VM. Scope is Xcode utilities/Command Line Tools and Apple's modified BSD-based
  userland, including APFS-related behavior.
- **Related:** [0020](0020-freebsd-dtrace-audit-harness.md),
  [0021](0021-freebsd-expanded-policy-and-application-matrix.md).

## Context and research

Upstream FreeBSD and GNU compatibility do not establish Apple's command
semantics. Apple extends copying with metadata/resource-fork handling and clone
requests, adds ACL command forms, and ships a selected developer toolchain behind
`xcrun`/`/usr/bin` shims. A CLT installation is not a full Xcode installation.
Current Apple `readlink` source also supports `-f`, so historical blanket advice
about missing macOS options is not a reliable test oracle.

[Research notes](../../tools/macos-harness/RESEARCH.md) pin Apple OSS revisions,
link primary Apple developer documentation, and identify the tested differences.
Those source snapshots guide authored fixtures, not a claim about which exact
release a VM runs. Native OS build/SDK/tool-path records and real assertions must
establish that release's behavior.

## Alternatives and choice

1. **Run Linux utilities with BSD-flavor hints and call it macOS coverage.**
   Rejected: static analysis hints do not emulate Darwin or Apple's utilities.
2. **Automatically download/build a macOS VM from Linux.** Rejected for this
   task: the requester supplies and runs a licensed VM. No Apple binaries, SDKs,
   installation images, or virtualization entitlement workarounds belong here.
3. **Port the FreeBSD DTrace monitor and weaken SIP until it works.** Rejected:
   syscall availability and restrictions differ, no native environment is
   available for verification, and there must be no fabricated tracing fallback.
4. **Separate Linux-safe analysis from explicit native functional execution.**
   Chosen: an additional standalone `abalone-macos-audit` binary in the existing
   harness workspace, with curated Apple-specific fixtures, bounded private
   native execution, structured evidence, and a strict offline report verifier.
   The Abalone library remains a static checker only.

## Contract

- `list` and `check` execute no fixture/setup/assertion/tool commands, and work on
  Linux. They cover fixed CLT and full-Xcode profiles, smoke/matrix selection,
  authored intent/effect/path/Unknown expectations and three Cedar policies
  through both `check_with_hints` and `evaluate_with_hints`.
- `run` requires Darwin, explicit `--disposable-vm`, matching nonzero real and
  effective UID, a real selected macOS SDK/toolchain, requested tools, and an
  existing APFS scratch parent. The full-Xcode profile additionally requires the
  actual application developer directory and working `xcodebuild`. Missing
  prerequisites fail, never silently skip into a passing suite.
- VM isolation is a caller attestation, not something Darwin/toolchain detection
  proves. The operator must use a disposable snapshot, no host shares/devices,
  and no guest network. The harness does not weaken SIP, mount images, format
  disks, create/delete APFS volumes/snapshots, or change global tool selection.
- Only trusted in-tree runtime fixtures can execute. Analysis-only administrative
  strings and declared parser rejections never execute. Unexpectedly unparsable
  runtime/setup/postcondition scripts are rejected before execution.
- Each fixture gets private directories, isolated HOME/TMPDIR, system-only PATH,
  fixed locale/timezone, and actual matching sh/bash/zsh. Subprocess groups have
  timeout/output bounds and cleanup. These are resource/lifecycle controls,
  **not an OS sandbox for arbitrary child behavior**.
- Successful exits alone are insufficient. Every runtime fixture has real byte,
  metadata, symlink, inode, allocation or command-output assertions. Any failed
  stage, assertion, timeout, output cap or missing/reordered record fails native
  verification. Raw bounded logs/artifacts remain for diagnosis.
- Native reports pin authored fixture contents and the embedded APFS probe
  source. Offline verification rebuilds the same corpus, re-runs static checks,
  and validates native metadata/complete functional records. Static-only reports
  cannot be promoted to native verification. JSON consistency checks are not
  cryptographic attestation of a guest or authenticated proof of execution.

## Apple-specific probes and coverage meaning

The corpus covers byte/metadata copy policies, Apple ACL/xattr/resource-fork
forms, BSD sed/formatting/selection options, property-list manipulation, native
compiler/archive/Mach-O/debug-symbol workflows, local Git/make/Swift, and one
unsigned offline Xcode command-line project. The
[coverage inventory](../../tools/macos-harness/COVERAGE.md) distinguishes native
runtime candidates, discovery/query cases, analysis-only forms, and rejections.
All coverage is partial; setup/secondary tool names are not independently traced
exec witnesses.

`cp -c` can fall back to an ordinary copy. Separate direct `clonefile` and
`COPYFILE_CLONE_FORCE | COPYFILE_ACL` calls fail on unsupported cloning and test
independent original/clone bytes/inodes. Sparse tests measure a controlled hole,
logical size, block-allocation bound and edge bytes. Neither mechanism claims to
inspect physical APFS extent sharing or VM-host storage savings.

This is functional/metadata evidence, not Linux eBPF or FreeBSD DTrace syscall-
return evidence. It does not prove all filesystem reads/writes, mmap effects,
protected OS operations, or OS enforcement of Cedar denials. Unknown Apple tools
remain visible gaps; no catalog/default-deny behavior is weakened to hide them.

## Formal and executable mapping

[`MacosHarness.lean`](../../lean/AbaloneProofs/MacosHarness.lean) was defined before
implementation. `mayExecute` models platform/ack/privilege/APFS/toolchain/profile/
parseability gates; named theorems reject each missing prerequisite and both
non-runtime fixture kinds. `functionalPass` requires exit correctness, bounded
completion and nonempty all-true oracles. `nativePass` additionally requires
native identity, complete matching fixtures and static agreement. Concrete
allowed/rejected witnesses include wrong result bytes, timeout, missing tools,
static-only reports and APFS rejection; key rules print axioms without custom
axioms, `sorry`, or `admit`.

The [Lean mapping](../../lean/README.md) explicitly excludes Apple command
behavior, VM ownership/isolation, native syscall/COW implementation, and Rust
refinement. Rust tests exercise static contracts and report-corruption boundaries;
Linux CLI smoke runs exercise actual list/check and native refusal behavior.
macOS execution—including Darwin-specific Rust code, native C APIs, Apple's
outputs/versions, and Xcode builds—remains for the requester's VM. No Linux check
is recorded as native macOS success.
