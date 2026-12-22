# abalone

> **Experiment Warning:** `abalone` is an early-stage experiment and **cannot be relied upon for security yet**.

A multi-instance Rust library for coding harnesses that parses `sh`, `bash`, and `zsh` scripts into a two-layer Intermediate Representation (Syntax IR + Intent IR), annotates per-command effects (files, ports, network), scores risk (`0..=99`), and validates commands against [Cedar](https://www.cedarpolicy.com/) policies to determine whether they are safe to execute.

`abalone` is a static safety checker only: it does not generate, escape, assemble, or execute shell commands.

## Intent

This project is an experiment: I wanted a way to secure shell execution from models in a custom-built agent harness. `abalone` is intended to analyze model-issued shell commands, classify their intents and effects, score risk, and enforce Cedar policies so the harness can decide whether a command is safe to execute.

## Pipeline

1. **Layer 1 — Syntax IR (`abalone::parse_script`)**: Parses `sh`, `bash`, and `zsh` scripts into `IrProgram`, covering pipelines (`|`, `|&`, `!`), conditionals (`if/elif/else/fi`, `case/in/esac`, `&&`, `||`, `[ ... ]`, `[[ ... ]]`), loops (`for`, `while`, `until`), functions, arithmetic (`(( ... ))`, `$(( ... ))`), variables (`$VAR`, `${VAR:-default}`), command/process substitutions (`$(...)`, `<(...)`), ANSI-C quotes (`$'...'`), and redirections (`<`, `>`, `>>`, `2>&1`, `&>`, `<<<`, `<<`).
2. **Layer 2 — Intent IR (`abalone::lower_to_intent`)**: Lowers Syntax IR into `IntentProgram`, classifying GNU/BSD coreutils, shell builtins, and 500+ common non-coreutils CLI tools (`crates/abalone-intent/src/catalog.rs`) into semantic intents and annotating structured `Effect`s (`FileRead`, `FileWrite`, `FileDelete`, `FileMetadata`, `Network`, `PortBind`, `ProcessSignal`, `ProcessExec`, `PrivilegeChange`, `EnvMutation`, `SystemRead`).
3. **Risk Scoring (`abalone::score_intent_program`)**: Computes a deterministic `0..=99` risk score (`RiskScore`) from intents, flags, effects, variables, substitutions, pipes, and redirections.
4. **Cedar Validation (`abalone::Abalone`)**: Evaluates Cedar policies against both **Layer 1 Syntax IR** (`Abalone::Action::"syntax"`) and **Layer 2 Intent IR** (`Abalone::Action::"execute"`), plus optional max risk thresholds. `Abalone::check` returns the overall allow/deny decision and violations, `Abalone::evaluate` returns per-command actions, effects, and decisions, and `Abalone::score` returns the risk score alone.

## Usage

```rust
use abalone::{Abalone, ShellDialect, ValidationSpec};

let policy = r#"
    permit(
        principal,
        action == Abalone::Action::"execute",
        resource
    ) when {
        ["read_files", "text_output"].contains(context.intent) &&
        context.risk_score < 50
    };
    forbid(
        principal,
        action == Abalone::Action::"syntax",
        resource
    ) when {
        context.has_subshell || context.has_background
    };
"#;

let engine = Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(49))?;

let allowed = engine.check("ls -la | grep Cargo", ShellDialect::Bash)?;
assert!(allowed.allowed);
assert!(allowed.violations.is_empty());

let denied = engine.check("rm -rf /tmp/x", ShellDialect::Bash)?;
assert!(!denied.allowed);

// Inspect per-command actions & effects:
let eval = engine.evaluate("ls -la | grep Cargo", ShellDialect::Bash)?;
assert!(eval.commands[0].actions.iter().any(|a| a.contains("read file(s)")));
# Ok::<(), abalone::AbaloneError>(())
```

## Repository Layout

- `src/` — Root `abalone` facade crate (`lib.rs` public API/re-exports, `error.rs`, `Abalone` engine)
- `crates/abalone-syntax/` — Layer 1 Syntax IR (`ir.rs`), shell parser (`parser.rs`), and parse errors
- `crates/abalone-intent/` — Layer 2 Intent IR (`intent.rs`), command catalog (`catalog.rs`), and coreutils classification (`coreutils.rs`)
- `crates/abalone-scorer/` — Deterministic `0..=99` risk scoring for Intent IR
- `crates/abalone-policy/` — Cedar policy validation (`cedar_engine.rs`) and validation violations
- `tests/` — Integration tests (`pipeline.rs` and the 1,000-command/script `corpus_1000.rs`)
- `docs/` — Specifications, architecture notes, alpha security model, decision log, and [`top-500-commands.md`](docs/top-500-commands.md)
- `lean/` — Lean 4 formal model and proofs for the retained safety-check rules

## Development

```sh
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

If Lean 4 (`elan` / `lake`) is installed:

```sh
cd lean && lake build
```
