# FreeBSD QEMU/DTrace audit harness

Optional tooling that runs **Abalone and Cedar natively inside FreeBSD**, checks
BSD-flavored intent/effect predictions, and compares them with real utility
execution and syscall returns. It does not add execution to the library or
enforce Cedar decisions in the operating system.

## Run

From a Linux host with Nix flakes enabled:

```sh
nix run .#freebsd-harness -- --mode smoke --out freebsd-smoke.log
nix run .#freebsd-harness -- --mode matrix --timeout 14400 --out freebsd-matrix.log
nix build .#freebsd-harness-image
nix build .#freebsd-harness-vm-packages
```

The guest is FreeBSD 14.4-RELEASE amd64 under QEMU TCG, with one CPU and
2048 MiB RAM. `ABALONE_FREEBSD_MEMORY` overrides RAM. The flake exports Linux
x86_64 and aarch64 host builds; guest architecture does not change. Initial
builds download the pinned official ISO, Rust components and native FreeBSD
packages. Subsequent builds reuse the Nix store. `--timeout` bounds QEMU, not
the initial image build; the default is 14400 seconds for the complete TCG
matrix, including native policy evaluation and final analysis. `--out` retains serial
evidence; otherwise the temporary log is removed.

## Coverage and comparison

These are compiled corpus inventories, not claims of exhaustive CLI coverage:

| Dimension | Smoke | Matrix |
| --- | ---: | ---: |
| Runtime fixtures | 68 | 1076 |
| Analysis-only fixtures | 22 | 22 |
| Expected parser rejections | 11 | 11 |
| Cedar policies | 103 | 103 |
| Static builtin/dialect pairs | 367 | 367 |
| Required installed and successfully executed app paths | 25 | 25 |
| Complexity levels | 4 | 4 |

At least 806 matrix runtime bodies must be distinct after fixture-root
normalization; merely renaming case directories cannot satisfy that minimum.
The [coverage inventory](COVERAGE.md) describes BSD flags, dataflows, application
variants, the Linux comparison, and intentional limits.

The image includes 25 additional native applications, not Linux executables:
`curl`, `wget`, `git`, `rsync`, `jq`, `rg`, `fd`, `tree`, `pv`, `sqlite3`,
`python3.11`, `perl`, `ruby`, `lua54`, `bash`, `zsh`, `gmake`, `cmake`, `ninja`,
`7zz`, `zip`, `unzip`, `zstd`, `socat`, and `yq`. Functional fixtures compare
actual transformed, copied, queried or extracted values; help/version output
alone is not an execution witness. `yq` is the Python/jq implementation.

## What runs where

1. Nix cross-compiles a real FreeBSD audit companion with pinned Rust 1.94.0,
   matching target std, clang/lld and the exact release sysroot. No target
   executable or package installation script runs on the host. DTrace macros
   are expanded during image construction because the live CD omits `cpp`.
2. The host companion prepares authored scripts, setup scripts and expected
   intents/effects/paths. The same generator supplies the Linux harness's 100
   Cedar policies; baseline, read-only and explicit-forbid audit policies make
   103. Exact policy sources and fixture contents are pinned in the manifest.
3. A native compile-only DTrace preflight checks the monitor before the policy
   matrix. The **native guest companion** rechecks every valid case using both
   `check_with_hints` and `evaluate_with_hints`, requiring matching decisions
   and intent IR and rejecting Cedar evaluation diagnostics. Expected parser
   failures must be parse failures through both APIs under every policy.
4. Authored assertions check required intent/effect membership, literal file
   paths, network targets, ports, environment keys and required `Unknown`.
   Uncatalogued applications remain explicitly unknown, not falsely precise.
5. Runtime fixtures use real `/bin/sh`, packaged Bash or packaged Zsh matching
   the analyzed dialect, always with `EnvironmentFlavor::Bsd`. Shell grammar
   and utility flavor are separate; this is not a new BSD shell parser.
6. The guest prepares each fixture before tracing, then runs the bounded case
   under DTrace. Rejected/analysis-only cases never execute. The static builtin
   matrix covers seven dialects and 119 union names; it does not execute every
   dialect's builtin set in a native interpreter.
7. Guest and host analyzers check serial integrity, actual exits, scoped
   mutation/read/network expectations, the three audit-policy verdicts and
   successful execution of all 25 exact `/usr/local/bin/...` application paths.
   Guest completion, QEMU status and the independent host analysis must agree.

The other 100 policies exercise syntax, paths, canonical flows, networking,
wrappers, environment handling and risk through both public APIs. They are
not 100 independently enforced kernel sandboxes. See [decision 0021](../../docs/decisions/0021-freebsd-expanded-policy-and-application-matrix.md).

## Return semantics and fail-closed checks

- Failed calls (`result=-1`, nonzero errno) are attempts, never successful writes.
- Writable opens prove capability, not byte movement. `O_CREAT` alone does not
  prove creation; successful `O_TRUNC` or `O_CREAT|O_EXCL` proves mutation.
  A paired `tmpfs_create` return independently proves empty-file creation.
- Positive `write`/`writev`/`pwrite`/`pwritev`/`copy_file_range` returns prove data
  movement. Positive scoped read returns are distinct from EOF or failed reads.
  Byte-stream fixtures require positive read returns; network/computation and
  mmap-capable application probes do not invent that requirement. Every observed
  scoped byte read still requires a static file-read effect or explicit `Unknown`.
  Pathnames come from namei's kernel-copied buffer before fast/slow lookup,
  matched to the original syscall operand and entry-time cwd/dirfd provenance.
  Executable names come from `proc:::exec`'s copied kernel filename. The monitor
  does not dereference raw pathname pointers at syscall entry or after exec.
  A `<empty-path>` marker means a positively captured empty kernel operand,
  not missing provenance. It is accepted only for failed pathname lookups
  returning `-1/ENOENT`, never as a successful filesystem operation.
- Successful rename, delete, directory, link, FIFO, truncate and metadata calls
  count as mutations, including idempotent operations. This is not a durability
  guarantee after power loss.
- Internet-family `connect`/`bind`/`listen` attempts are reported separately from
  filesystem failures. Unix sockets do not become Internet evidence.
- Successful exec probes prove actual executable paths, rather than finding
  tool names in script text. Trace and exec counts have independent footers.
- A positive control requires real positive-byte writes and the exact expected
  fixture contents. A monitor-ready message or successful open is insufficient.
- Missing records, unresolved paths, bad sequencing/counters, DTrace diagnostics,
  errors/drops, absent native evaluation or incomplete execution fail the audit.
  There is no exit-status-only fallback.

Successful scoped mutations require static mutation evidence and a read-only
Cedar denial. Deliberately failed mutation fixtures require the expected exit,
failed category and no successful mutation. Successful mutators may have failed
optimizations before falling back; those attempts remain visible. A conservative
read-only denial of a benign execution is reported as `CONSERVATIVE_DENIAL`,
not hidden by relaxing the checker or policy.

`CASE_AUDIT` reports policy verdicts/IDs, static evidence, write capabilities,
data reads/writes, successful mutations, failed attempts, network attempts and
successful executable counts. Raw `TRACE`/`EXEC` records retain identities,
sequence, return/errno and paths. Open flags are native `O_*` bits; fd-based
records carry the positively observed FreeBSD `DTYPE_*`, and network records
carry address family. Creation returns are separate events, not fabricated
`O_EXCL` bits or byte-write counts.

Descriptor provenance follows the live kernel open-file description, not just a
PID/fd-number pair. This covers Capsicum/libcasper `SCM_RIGHTS` in BSD head/md5,
duplication and fork aliases. Final-reference `_fdrop` removes cached provenance
before object reuse; closing one sender does not discard the receiver's path.
Typed pipe/socket/eventfd/kernel objects get virtual non-filesystem labels.
Unknown vnode/FIFO provenance is still an audit failure. The fixed launcher's
inherited stdio is explicitly identified as out-of-fixture harness traffic.

## Offline packages and loopback HTTP

`nix/packages.lock.json` pins a 64-package FreeBSD dependency closure, ABI,
versions, archive sizes and SHA256 values. Extraction checks paths, symlinks,
interpreters and ELF shared-library closure against the exact base sysroot.
Setuid/setgid files and special files are rejected. There is no guest `pkg
install`, network bootstrap, or substitution of host executables.

The guest enables only `lo0`. A fixed Python HTTP fixture serves bounded GET,
HEAD, POST and PUT responses on `127.0.0.1:18080`, with an explicit readiness
handshake and socket/client timeouts. It runs outside the traced case tree.
There is no NIC, external DNS, host port forwarding or Internet service.

To deliberately refresh the lock from official quarterly metadata:

```sh
python3 tools/freebsd-harness/nix/refresh-packages.py
nix build .#freebsd-harness-vm-packages
```

Review the resulting versions, ABI and full closure, then run the matrix.
A lock refresh is a dependency update, never an implicit fallback to latest.

## Isolation and limitations

One remastered, SHA256-pinned read-only release CD; **no writable disks, network
NICs, host filesystem shares, passthrough devices, KVM or guest command input**.
`/work`, `/tmp` and `/var` are disposable tmpfs. Boot checks reject interfaces
other than `lo0`. Native loader hints and `fdescfs` support packaged programs
and shell descriptor facilities without sharing host state.

Denied cases intentionally execute only inside the guest to audit predictions.
Cedar denial does **not** cause `EROFS`/`EACCES`; the read-only ISO causes the
failed-write fixtures. Never run corpus or setup scripts on a host. Production
use still needs sandboxing, firewalls, least privilege and other defenses.

This is a bounded fixture tracer, not a general sandbox/proof of BSD behavior.
Descriptors are limited to 64. Scoped file comparisons cover
`/work/cases/<id>/` and `/abalone/`, excluding library, console, pipe, harness-code,
harness-log and status traffic. The launcher runs from `/work/payload/`, outside
the compared resource namespace. Shared-mmap writes, arbitrary daemon lifetimes, arbitrary
symlink/dirfd behavior, all syscalls, remote networking and exhaustive options
are not covered. Successful read mappings are not positive-byte read returns.
Direct Bash/Zsh array assignment currently fails closed in the parser; those
valid-but-unsupported forms are analysis-only rejection fixtures. Functional
`bash -c`/`zsh -c` array probes still run as opaque interpreter commands.
FreeBSD results do not establish other BSD or GNU/BusyBox compatibility.

## Implementation and verification

- `nix/package.nix`, `nix/*packages*.py`, `nix/packages.lock.json`: image,
  toolchain and offline native package closure.
- `run-qemu.sh`, `vm/init.sh`, `vm/run-case.sh`: isolated orchestration.
- `vm/audit.d`, `vm/http-server.py`: return/exec evidence and loopback fixture.
- `../qemu-harness/vm/driver/src/bin/freebsd-audit.rs` and `freebsd_audit/`:
  authored corpus, policy/builtin checks, manifest and strict analyzer.
- [`../../lean/AbaloneProofs/FreebsdAudit.lean`](../../lean/AbaloneProofs/FreebsdAudit.lean):
  abstract fail-closed evidence, semantic expectations and coverage invariants.

```sh
cargo test --manifest-path tools/qemu-harness/vm/driver/Cargo.toml \
  --bin abalone-freebsd-audit --locked
```

The [Linux eBPF harness](../qemu-harness/README.md) remains independent.

Recorded component verification: 15 focused companion tests and three split/csplit
regressions passed. Workspace formatting and
`cargo test --workspace --all-targets --locked` passed. Focused companion Clippy
with `-D warnings` and the shared Linux driver check passed. Workspace Clippy is
not green: existing `src/bin/abalone-hook.rs:258` triggers
`clippy::single_element_loop`; that unrelated code was left unchanged. The pinned
Lean 4.14 model tree built, including axiom-free consistency witnesses; the pinned
64-package native closure built
with archive/interpreter/shared-library checks. Historical initial 16/31-case
VM verification is recorded in [decision 0020](../../docs/decisions/0020-freebsd-dtrace-audit-harness.md),
not evidence for the expanded matrix.

Expanded full-data verification: native FreeBSD and independent Linux-host
analysis both reported
`FREEBSD_AUDIT_PASS cases=1098 executed=1076 policies=103 builtin-pairs=367`.
All 25 application paths had successful exec witnesses (110 distinct executables
overall). This verifies the complete command/intent/syscall matrix, not merely
installation or smoke coverage. That full run's old init-coordinated shutdown
returned to a login prompt after the guest audit passed, so the outer runner
timed out; it is not recorded as a successful full-runner exit. Direct kernel
poweroff replaces that termination path.

After that termination fix, the smoke runner completed with exit 0: native and
host audits passed all 90 analyzed/68 executed cases, the guest printed
`ABALONE_FREEBSD_DONE mode=smoke rc=0`, ACPI powered the VM off, and the runner
printed `ABALONE_FREEBSD_HOST_DONE mode=smoke rc=0`. This exercises the shared
completion path without claiming that the full matrix was rerun after a
termination-only change.
