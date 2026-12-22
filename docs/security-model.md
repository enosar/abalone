# Security Model & Alpha Limitations

> **WARNING:** `abalone` is currently in **early alpha** and **cannot be relied upon for security yet**.

## Intended Use

`abalone` is being built for a coding harness to decide whether shell commands are safe to execute before the harness runs them. It:
- Converts raw shell input into a constrained two-layer IR.
- Annotates per-command intents and effects and scores risk (`0..=99`).
- Enforces explicit Cedar policies against syntax and intent IR.

`abalone` does not generate, escape, assemble, or execute commands. The caller is responsible for execution, sandboxing, and invocation safety.

## Current Alpha Limitations

- **Heuristic analysis:** Intent lowering and risk scoring are static heuristics, not a proof of runtime behavior. Dynamic expansions and external binaries can perform actions not captured by the catalog; policies should deny what they cannot inspect.
- **Parser acceptance is not complete analysis:** Recognized parse errors deny authorization, but `parse_script` may accept constructs whose full semantics are not modeled (for example, parameter-expansion modifier values stored as literals).
- **Validation coverage gaps:** Intent lowering does not emit a separate execute intent for every shell construct (for example, nested commands inside redirect targets, standalone arithmetic, and some compound redirections). Cedar therefore may not see every nested operation; deny syntax the checker cannot analyze.
- **Cedar configuration and errors:** `ValidationSpec` defaults to no Cedar schema and empty entities. `with_schema` supplies a schema for entity loading and request construction, but policy compilation does not type-check the policy set against it; policy/schema consistency is the caller's responsibility. `Action::"syntax"` is forbid-only unless `require_syntax_permit` is enabled. Cedar's authorizer uses error-skipping semantics, so an erroneous policy expression alongside a matching permit may not fail closed. Validate policies independently and test them.
- **Scoring is not authorization:** `Abalone::score` returns only the numeric risk score and does not apply Cedar policies or the configured threshold; use `Abalone::check` or `Abalone::evaluate` for the merged decision.
- **No OS sandboxing:** `abalone` only validates command strings; it does not isolate processes, filesystems, or network access.
- **Lean proofs are model-level:** Formal specifications in `lean/` cover abstract safety-check rules and are not mechanically verified against the Rust implementation.
- **Alpha status:** Interfaces and intent/risk classifications may change without compatibility guarantees.
