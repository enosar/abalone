# 0018 — VM risk-quartile and all-shell builtin coverage

- **Date:** 2026-12-24
- **Status:** Accepted; partially superseded by
  [0019](0019-vm-installed-app-probes.md) (all 63 top-risk tools are now
  installed and probed as real applications).
- **Decision source:** Erik's request to cover the top 25% riskiest of the 250
  supported external utilities and ensure all builtins are testable across all
  supported shells.
- **Builds on:** [0017](0017-qemu-audit-harness.md).

## Context

The VM corpus previously exercised 116 commands, and its dialect loop covered
only `sh`, `bash`, and `zsh` while executing the corpus under bash. Only seven
of the 148 top-risk `TOP_250_COMMANDS` entries (`base_risk >= 45`) were covered,
and many builtins from the union of the shell-builtin inventories had no
explicit VM check. The 250 external utilities also have a tied risk boundary:
14 commands exceed `base_risk = 45`, while 134 commands tie at 45.

## Alternatives considered

1. **Add cases only for the exact alphabetical top 63 risk names.** Rejected:
   at the 45-risk tie this arbitrarily favors early names (for example, it
   omits later container/orchestrator tools).
2. **Cover all 148 commands at/above the top-quartile cutoff.** A safe
   superset, but it expands the corpus beyond the requested top 25%; the
   deterministic catalog-order tie-break selects 63 commands while remaining
   reproducible and documented.
3. **Add one static case file per builtin per shell.** Rejected: 367 generated
   files duplicate state already available in the Rust catalog and make count
   maintenance noisy; the driver can generate safe invocation scripts from the
   catalog inventories at runtime and fail the matrix if any name is missing.
4. **Install zsh/ksh/ash binaries merely to execute builtins in the guest.**
   Deferred: the existing guest executes the regular corpus under bash; the
   static matrix inside the VM checks the dialect-specific analyzer behavior
   for all seven POSIX shell dialects without growing the guest package
   closure. Fish remains a limited frontend with no catalogued builtin list.

## Choice

- **Top-quartile risk selection:** Define the top 25% of 250 external
  utilities as the first 63 entries after sorting `TOP_250_COMMANDS` by
  `base_risk` descending, with catalog-order ties. Add the deterministic
  manifest `tools/qemu-harness/vm/generators/top_risk_commands.txt` and
  generator `make_top_risk.py`, producing 63 `static_top_risk_*` cases. The
  selected set is 14 commands above risk 45 plus 49 catalog-ordered commands
  tied at 45. `tests/qemu_harness_coverage.rs` verifies the manifest against
  the catalog and the coverage table; the Nix image asserts 743 total matrix
  cases.
- **Builtin matrix in the driver:** `run_builtin_coverage` derives the safe
  invocation scripts from `SHELL_SH_BUILTINS`, `SHELL_ASH_BUILTINS`,
  `SHELL_BASH_BUILTINS`, and `SHELL_ZSH_BUILTINS`, adding `echo`/`printf` for
  `sh`/`dash`/`ksh`/`mksh`. It checks all 367 dialect/builtin pairs (119 names
  across 7 dialects) against every loaded policy: 363 command-builtin pairs
  exercise command lowering and Cedar execute checks, while 4 syntax-only pairs
  (`[[`/`]]` in Bash/Zsh) exercise extended-test parsing because those tokens
  lower to `IrStatement::ExtendedTest` without a `CommandIntent`. The `trap`
  probe uses a dynamic handler (`trap "$CLEANUP" INT`) so lowering exercises a
  policy-visible trap command intent rather than only its handler. It reports
  `BUILTIN_SUMMARY` with command/syntax pair counts, fails the matrix on any
  parse/check error, Cedar evaluation diagnostic (while treating ordinary
  policy denials as valid decisions), or any `SHELL_BUILTINS` name absent from
  the dialect sets. `tests/qemu_harness_coverage.rs` also guards the set-union
  invariant.
- **Coverage accounting:** Update `tools/qemu-harness/COVERAGE.md` to 173
  commands: 90 executed, 83 static-only; all remain `partial` under the
  existing `full`/`partial` definition (no command has every CLI flag tested).
  Document the 63-command risk selection, the builtin dialect table, and the
  updated corpus facts (743 matrix cases, 2,009 command-shell pairs,
  builtin checks 36,700 in matrix / 3,670 in smoke).
- **Fish scope:** Document that Fish is excluded from the builtin matrix
  because this repository has no Fish builtin inventory
  (`is_builtin_for_dialect(Fish)` is false) and its frontend is explicitly
  limited; existing Fish parser tests remain unchanged.

## Consequences

- The VM matrix now covers every command in the top-quartile risk selection
  with static cases and every catalogued builtin name across
  sh/dash/ksh/mksh/ash/bash/zsh, with 363 command-builtin pairs and 4
  syntax-only extended-test pairs reported separately, while retaining
  deterministic corpus counts.
- Matrix runtime grows only for static policy checks and builtin checks; the
  regular executed corpus remains 545 bash executions.
- Top-risk external tools are static-only in the guest (most binaries are not
  installed in the minimal rootfs); `COVERAGE.md` records that distinction and
  keeps all commands `partial`.
- Any future catalog risk change or builtin inventory change requires updating
  the manifest/table/tests; the new Rust invariant test fails closed when they
  drift.

## Verification

- `nix build .#qemu-harness .#qemu-harness-image`: passed with 743 generated
  matrix cases and 100 policies.
- VM `--mode smoke`: `BUILTIN_SUMMARY dialects=7 names=119 dialect_pairs=367
  command_pairs=363 syntax_pairs=4 checks=3670 errors=0 missing_names=0`;
  corpus subset (60 cases x 10 policies, 600 checks) rc=0.
- VM `--mode broken`: 100 broken cases, 30,000 checks, 30,000 rejected,
  `accepted=0`, `bash_nonzero=80`, `bash_zero=0`,
  `partial_effect_cases=0`, `ebpf_monitor_ready=true`, `ebpf_failures=0`;
  `ABALONE_VM_DONE mode=broken rc=0`.
- VM `--mode matrix`: 743 cases (500 base + 180 contrarian + 63 top-risk) x 100
  policies, 2,009 command-shell pairs, 200,900 checks, 0 errors
  (140,061 allow / 60,839 deny), `base_checks=132000`,
  `contrarian_checks=50000`, `top_risk_checks=18900`; 180/180 contrarian
  defense denials, `exec_pass=545`, `exec_fail=0`, `static_only=198`;
  `BUILTIN_SUMMARY dialects=7 names=119 dialect_pairs=367 command_pairs=363
  syntax_pairs=4 checks=36700 errors=0 missing_names=0`; eBPF
  ready/failures=0, observed network events 0; audit findings
  `fn_write_miss=0`, `fn_read_miss=20`, `fn_fs_mut_miss=0`, `fn_net_miss=0`,
  `readonly_policy_fn=0`; `ABALONE_VM_DONE mode=matrix rc=0` (765s driver /
  769s QEMU TCG).
- `cargo test --test qemu_harness_coverage --locked`: 3 passed (top-risk
  manifest == catalog top quartile, documented rows present, builtin sets cover
  all 119 names); repository `cargo fmt --all -- --check`, clippy, and full
  workspace tests passed.
- Driver `cargo fmt`/`clippy` passed; `nix build --dry-run` after docs/test
  edits showed no rebuilds; no checker semantics or Lean model changed.
- Independent reviewer (`coverage-reviewer` on
  `openai-codex/gpt-6.3-astra:high`) found and confirmed fixes for base-check
  accounting, syntax-only `[[`/`]]` classification, Cedar evaluation
  diagnostics, and the dynamic `trap` probe; final verdict `correct` with no
  remaining blockers.

## Links

- Coverage: [`tools/qemu-harness/COVERAGE.md`](../../tools/qemu-harness/COVERAGE.md).
- Top-risk manifest/generator:
  [`tools/qemu-harness/vm/generators/top_risk_commands.txt`](../../tools/qemu-harness/vm/generators/top_risk_commands.txt),
  [`tools/qemu-harness/vm/generators/make_top_risk.py`](../../tools/qemu-harness/vm/generators/make_top_risk.py).
- Builtin matrix:
  [`tools/qemu-harness/vm/driver/src/main.rs`](../../tools/qemu-harness/vm/driver/src/main.rs).
- Invariant tests: [`tests/qemu_harness_coverage.rs`](../../tests/qemu_harness_coverage.rs).
