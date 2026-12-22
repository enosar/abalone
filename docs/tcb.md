# Trusted Computing Base (TCB) & Guarantee Boundaries

`abalone` establishes static safety decisions over clearly defined analysis boundaries rather than claiming universal command safety.

## Trusted Computing Base (TCB)

The TCB consists of:
1. **Rust standard library & `rustc` compiler**
2. **`cedar-policy` evaluator** (`4.16.0`) and the caller-supplied policy, optional schema, and optional entities in `ValidationSpec`
3. **Abalone's parser, intent lowering, scorer, and Cedar checker** (`crates/abalone-syntax/src/parser.rs`, `crates/abalone-syntax/src/ir.rs`, `crates/abalone-intent/src/intent.rs`, `crates/abalone-scorer/src/lib.rs`, `crates/abalone-policy/src/cedar_engine.rs`, `src/lib.rs`)

## Claimed Guarantees and Their Limits

| Guarantee | Mechanism | Explicit Limit |
| --- | --- | --- |
| **Execute Authorization (Default-Deny)** | Cedar `Authorizer` evaluates `Action::"execute"` for each lowered `CommandIntent`; no matching `permit` denies, and `forbid` overrides `permit` | Policy is only as restrictive as the caller's Cedar rules. `ValidationSpec::with_schema` supplies a schema for entity loading and request construction, but the policy set is parsed without Cedar policy type validation; policy/schema consistency is the caller's responsibility. Intent lowering and risk scoring are heuristics and may miss runtime behavior, dynamic expansion targets, or effects inside external binaries. |
| **Syntax Gating** | Cedar `Action::"syntax"` blocks matching `forbid` policies and request/context construction failures | By default `Action::"syntax"` is forbid-only: absence of a syntax `permit` does not deny unless `ValidationSpec::with_require_syntax_permit(true)` is set. |
| **Risk Threshold** | `ValidationSpec::max_risk_score` (`0..=99`) checked by `Abalone::check` and `Abalone::evaluate` | `Abalone::score` returns only the numeric risk assessment and bypasses Cedar and threshold enforcement. Risk scoring is heuristic. |
| **Validation Scope** | Syntax IR plus lowered Intent IR, including nested command substitutions lowered from command words, environment assignments, and arguments | Not every shell construct produces a separate execute intent (for example, nested commands inside redirect targets, standalone arithmetic, and some compound redirections). Callers should deny unanalyzable syntax. |
| **Policy Evaluation Errors** | Execute-path diagnostics record Cedar policy evaluation errors when a decision is denied | Cedar's authorizer uses error-skipping evaluation semantics: an erroneous policy expression alongside a matching `permit` may still allow a request, and syntax evaluation errors are not surfaced as violations. Validate policies independently. |
| **Fail-Closed Parsing** | `parse_script` rejects detected malformed/unsupported syntax and dialects; `Abalone::check` returns `allowed = false` whenever any Cedar or risk-threshold violation exists | Detected parse errors prevent authorization, but accepted input is not proof of complete analysis: the parser may accept constructs whose full semantics are not modeled (for example, parameter-expansion modifier values stored as literals). |
| **Static Analysis Only** | No command generation, escaping, assembly, or process execution code is part of the library | Callers own execution, sandboxing, and TOCTOU-safe invocation of approved commands. |
