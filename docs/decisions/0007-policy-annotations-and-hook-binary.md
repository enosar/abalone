# 0007 — Cedar policy annotations and pre-execution hook binary

- **Date:** 2026-12-23
- **Status:** Accepted
- **Decision source:** Erik requests on 2026-12-23: surface Cedar policy reasons for allow/deny in a human-readable way in templates/results, and provide a buildable Bash pre-execution hook binary that exits `0` when allowed, `1` when blocked, and prints execution issues to stderr.
- **Builds on:** [0003](0003-standard-intents-catalog-flavors.md), [0004](0004-supported-scope-and-unknown.md), [0006](0006-command-tags.md).

## Context

Cedar returns matched policy IDs in authorization diagnostics, not free-text
explanations. Policy authors can attach arbitrary Cedar annotations (`@key("value")`),
and agents calling `abalone` need human-friendly denial and acceptance feedback.
Additionally, harnesses such as Claude Code need a simple executable pre-hook
around Bash tool calls.

## Alternatives considered

1. **Use generated `policyN` IDs only.** Rejected: opaque to policy authors and
   agents; does not attach author intent.
2. **Put explanations inside Cedar `when` expressions or context.** Rejected:
   policies are boolean authorization rules; author text belongs in annotations.
3. **Require callers to parse raw `policy_src` separately.** Rejected: result
   objects should carry matched policy IDs and explanations directly while
   preserving generated metadata.
4. **Make the hook a shell wrapper around a library test/examples.** Rejected:
   a first-class binary is easier to build/install and test, can parse
   Claude-style hook JSON, and centralizes exit-code/stderr behavior.
5. **Fail open on policy/hook errors.** Rejected: missing policies, parse
   errors, and analysis errors must exit nonzero and print to stderr.

## Choice

- **Annotations:** `abalone` reads `@id("...")` for a human policy label
  (fallback `policyN`), and `@reason("...")`, then `@explanation("...")`, then
  `@advice("...")` for explanation text.
- **Result surface:** `ValidationViolation`, `CheckResult`, `CommandEvaluation`,
  and `ScriptEvaluation` expose `policy_ids` and `explanations` (deduplicated,
  deterministic order) for matched policies on both allow and deny decisions.
  Violation `detail` appends matched explanations while retaining existing
  generated metadata/rules. A missing permit remains `denied (no matching permit
  policy)`.
- **Example policies:** all files under `examples/policies/` carry `@id` and
  `@reason` annotations, including explicit deny rules where practical.
- **Hook binary:** `src/bin/abalone-hook.rs` builds as `abalone-hook`. It accepts
  `--policy`/`ABALONE_POLICY`, `--shell`/`ABALONE_SHELL`, `--flavor`/`ABALONE_FLAVOR`,
  `--max-risk`/`ABALONE_MAX_RISK_SCORE`, `--command`, and `--verbose`. Input is
  raw command text or Claude-style hook JSON (`tool_name` + `tool_input.command`,
  optional `hook_event_name`) on stdin. For Claude Code `PreToolUse` JSON, exit
  `0` allows (normal permission flow) and exit `2` blocks or reports
  hook/policy/analysis errors to stderr, matching Claude Code's blocking
  contract (exit `1` is non-blocking there). For raw command input, exit `1`
  blocks or reports errors. Non-Bash hook JSON exits `0`.

## Rationale

Cedar annotations are the native place for author meaning, while the library
keeps generated IDs and failure details separate and deterministic. The hook
binary gives harnesses a stable, fail-closed contract without embedding a policy
engine in shell glue.

## Consequences

- Public result structs gained `policy_ids` and `explanations` fields;
  `ValidationViolation` gained both plus `with_policy_feedback`.
- The root crate depends directly on `serde_json` for hook JSON parsing.
- Policy authors can add human explanations without changing generated rule
  codes or Cedar authorization semantics.
- Hook users must supply a Cedar policy file; missing/invalid policies and
  unparseable commands fail closed with exit code `1` and stderr diagnostics.

## Links and verification

- [`examples/policies/`](../../examples/policies/README.md),
  [`docs/permissions-spec.md`](../permissions-spec.md),
  [`README.md`](../../README.md#pre-execution-hook-binary).
- Rust tests: `tests/example_policies.rs::example_annotations_expose_human_reasons_for_allow_and_deny`,
  `tests/hook_binary.rs` (allow, deny + annotation reason, Claude JSON, env
  policy, missing policy, parse error, verbose acceptance).
