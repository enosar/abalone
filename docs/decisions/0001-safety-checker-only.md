# 0001 — Restrict abalone to static command safety checking

- **Date:** 2026-12-21
- **Status:** Accepted
- **Decision source:** Erik interview on 2026-12-21 (`scope=analysis_only`, `cleanup=trim_all`, `api=keep_abalone`, `landing=publish_merge`)

## Context

`abalone` had grown beyond static command safety checking into command generation and execution:

- Layer 1/2 IR parsing, intent lowering, effect annotation, risk scoring, and Cedar validation.
- Shell escaping/assembly (`escape.rs`, `assemble_program`, `Abalone::generate_safe_command`, `ApprovedCommand`) that produced dialect-escaped commands.
- An execution stack (`planner.rs`, `registry.rs`, `runtime.rs`, `auth.rs`, `contracts.rs`, `remote.rs`, `agent.rs`, `digest.rs`) that built integrity-bound `ExecutionPlan`s, issued receipts, spawned processes, verified contracts, and serialized remote commands.

The desired product is a toolset that only determines whether a command is safe to execute.

## Alternatives considered

1. **Remove shell assembly only**, keeping the planner/runtime/authorization/contract/remote/agent execution stack. Rejected: still goes beyond the requested safety-decision toolset and retains a larger execution and remote-serialization surface.
2. **Keep static planning (`planner.rs`/`registry.rs`)** as extra capability analysis while removing runtime execution and assembly. Rejected: plan construction, digest binding, and receipts exist to bind authorization to execution; retaining them without execution leaves half of an execution contract.
3. **Keep removed code/docs/proofs as historical or feature-gated material.** Rejected: stale public API, docs, and proofs would describe capabilities the library no longer provides; git history preserves the old implementation.
4. **Pure static safety checker (chosen).** Retain parse -> Intent IR -> risk score -> Cedar validation and the existing checker API.

## Choice

`abalone` is a static safety checker only.

Removed:

- `src/escape.rs`, `src/planner.rs`, `src/registry.rs`, `src/runtime.rs`, `src/auth.rs`, `src/contracts.rs`, `src/remote.rs`, `src/agent.rs`, `src/digest.rs`.
- Public exports for those modules, `ApprovedCommand`, `Abalone::generate_safe_command`, `AbaloneError::Assembly`, `AbaloneError::RiskThresholdExceeded`, and the now-unused `AbaloneError::Validation` variant.
- `tests/security_engine.rs`, the Quint execution-lifecycle spec, and execution-only Lean requirements/theorems.
- `libc` dependency (only used by the removed runtime).

Retained:

- `parse_script`, `lower_to_intent`, `score_intent_program`, `ValidationSpec`, and `Abalone::{new, from_cedar_policy, check, evaluate, score}`.
- Syntax IR and Intent IR, effect annotations, deterministic `0..=99` risk scoring, and Cedar validation for `Action::"syntax"` and `Action::"execute"` plus optional max risk threshold.

## Rationale

- Matches the requested product boundary: callers receive a safety decision and own command invocation, escaping, and OS isolation.
- Shrinks the trusted computing base to the parser, intent lowerer, scorer, and Cedar checker.
- Removes duplicated command-generation semantics and the execution/remote surface that was not part of the desired toolset.
- Preserves the existing `Abalone` checking API named in the interview.

## Consequences

- **Breaking change:** callers relying on `generate_safe_command`, `ApprovedCommand`, execution plans, runtime execution, remote serialization, or agent sessions must remove those dependencies. Callers execute approved scripts themselves.
- `Abalone::check` remains the primary decision API: `allowed` is true iff `violations` is empty. Risk-threshold failures are reported as `ValidationViolation` entries with rule `risk_threshold`.
- Documentation, Lean model, and tests now cover only the retained checker. The Lean model abstracts Cedar policies into command/intent/pipe allow-deny rules plus a risk threshold; it does not formalize parsing or scoring heuristics and is not mechanically linked to Rust.
- No OS isolation or runtime fidelity is claimed; the alpha warning remains.

## Verification

- **Acceptance criteria** (from interview): with a Cedar policy permitting only intents `["read_files", "text_output", "system_inspect"]` and `max_risk_score = 49`:
  - `ls -la | grep Cargo` (Bash) -> `check().allowed == true`, no violations.
  - `rm -rf /tmp/x` (Bash) -> `check().allowed == false` with a violation.
  - `touch foo.txt` (Sh) -> `check().allowed == false` with a violation.
  - Implemented in `tests/pipeline.rs::acceptance_read_only_policy_checks_command_safety`.
- **Formal model:** `lean/AbaloneProofs/Invariants.lean` proves fail-closed default-deny (`empty_policy_denies_all`), deny-overrides-allow (`deny_overrides_allow`), syntax gating (`invalid_syntax_denied`), pipeline soundness and pipe gating (`pipeline_allowed_implies_every_command_allowed`, `validated_pipeline_commands_allowed`, `multi_command_pipeline_requires_allow_pipe`), risk threshold boundaries (`risk_above_threshold_denied`, `risk_at_threshold_permitted`), decision soundness (`check_allowed_implies`), and a concrete non-vacuous witness (`consistency_witness`). Proof limitations: Cedar expressions/effects/paths/ports and parser/scorer heuristics are abstracted.
- **Retention tests:** `tests/pipeline.rs` covers Cedar policies, risk thresholds, effect/path/port annotations, `evaluate`, comprehensive shell syntax, canonical IR round-trips, and parser/checker non-panicking fuzz input; `tests/corpus_1000.rs` exercises 1,000 scripts across dialects.

## Supersession

Supersedes the shell-assembly/generation portions of the initial scaffold (`333a5d6`) and the execution-engine portions of `60f125b` (PR #2). Prior implementation remains available in git history.
