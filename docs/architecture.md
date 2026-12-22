# Architecture

`abalone` is structured as a multi-instance, two-layer IR pipeline for coding harnesses that statically decides whether a shell command is safe to execute:

```text
  shell script (sh/bash/zsh) ──▶ [1. Syntax Parser] ──▶ Layer 1: Syntax IR (IrProgram)
                                                               │
                                                               ▼
                                                        [2. Intent Lowering] ──▶ Layer 2: Intent IR (IntentProgram)
                                                                                       │
                     ┌─────────────────────────────────────────────────────────────────┤
                     ▼                                                                 ▼
          [3. Risk Scorer (0-99)]                                      [4. Cedar Safety Check]
                     │                                                                 │
                     ▼                                                                 ▼
           RiskScore (Abalone::score)                     check/evaluate decision + violations
```

## Workspace Crates

The repository is a Cargo workspace with four library sub-crates and a facade crate:

- `abalone-syntax` (`crates/abalone-syntax/`) — Layer 1 Syntax IR and parser.
- `abalone-intent` (`crates/abalone-intent/`) — Layer 2 Intent IR, command catalog, coreutils classification, and lowering from Syntax IR.
- `abalone-scorer` (`crates/abalone-scorer/`) — Deterministic risk scoring over Intent IR.
- `abalone-policy` (`crates/abalone-policy/`) — Cedar policy validation of Syntax IR and Intent IR.
- `abalone` (repository root) — Facade crate preserving the public module paths, flat re-exports, `Abalone` engine, and top-level errors.

Dependencies flow one way: `abalone-syntax` <- `abalone-intent` <- `abalone-scorer` <- `abalone-policy` <- `abalone`, with `abalone-policy` also depending on `abalone-syntax` to evaluate Layer 1 syntax checks. There are no cyclic dependencies.

## Stages

1. **Layer 1 Syntax Parser (`crates/abalone-syntax/src/parser.rs`, `ir.rs`)**: Parses `sh`, `bash`, and `zsh` scripts (conditionals, variables, command substitutions, pipes, redirections, subshells, and all commands/flags) into `IrProgram`.
2. **Layer 2 Intent Lowering (`crates/abalone-intent/src/intent.rs`, `coreutils.rs`, `catalog.rs`)**: Converts `IrProgram` into `IntentProgram`, classifying GNU/BSD coreutils, builtins, flags, and targets into semantic intents (`read_files`, `write_files`, `delete_files`, `arbitrary_exec`, etc.).
3. **Risk Scorer (`crates/abalone-scorer/src/lib.rs`)**: Scores `IntentProgram` on a `0..=99` risk scale. `Abalone::score` exposes this numeric assessment alone without enforcing Cedar policies or the risk threshold.
4. **Cedar Safety Check (`crates/abalone-policy/src/cedar_engine.rs`, `src/lib.rs`)**: Evaluates syntax and intent IR against Cedar `permit`/`forbid` policies plus an optional risk threshold, exposing `Abalone::check` and `Abalone::evaluate`. Schema validation is optional, `Action::"syntax"` is forbid-only unless `require_syntax_permit` is enabled, and only lowered intents are checked; see [Security Model](security-model.md) for coverage limits.

`abalone` does not generate, escape, assemble, or execute shell commands after the decision; callers own execution and OS isolation.
