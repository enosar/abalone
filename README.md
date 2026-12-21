# abalone

> **Alpha Warning:** `abalone` is currently in **early alpha** and **cannot be relied upon for security yet**.

A multi-instance Rust library for coding harnesses that parses `sh`, `bash`, and `zsh` scripts into a two-layer Intermediate Representation (Syntax IR + Intent IR), annotates per-command effects (files, ports, network), scores risk (`0..=99`), validates against [Cedar](https://www.cedarpolicy.com/) policies, and assembles dialect-escaped commands.

## Pipeline

1. **Layer 1 — Syntax IR (`abalone::parse_script`)**: Parses `sh`, `bash`, and `zsh` scripts into `IrProgram`, covering pipelines (`|`, `|&`, `!`), conditionals (`if/elif/else/fi`, `case/in/esac`, `&&`, `||`, `[ ... ]`, `[[ ... ]]`), loops (`for`, `while`, `until`), functions, arithmetic (`(( ... ))`, `$(( ... ))`), variables (`$VAR`, `${VAR:-default}`), command/process substitutions (`$(...)`, `<(...)`), ANSI-C quotes (`$'...'`), and redirections (`<`, `>`, `>>`, `2>&1`, `&>`, `<<<`, `<<`).
2. **Layer 2 — Intent IR (`abalone::lower_to_intent`)**: Lowers Syntax IR into `IntentProgram`, classifying GNU/BSD coreutils, shell builtins, and 500+ common non-coreutils CLI tools (`src/catalog.rs`) into semantic intents and annotating structured `Effect`s (`FileRead`, `FileWrite`, `FileDelete`, `FileMetadata`, `Network`, `PortBind`, `ProcessSignal`, `ProcessExec`, `PrivilegeChange`, `EnvMutation`, `SystemRead`).
3. **Risk Scoring (`abalone::score_intent_program`)**: Computes a deterministic `0..=99` risk score (`RiskScore`) from intents, flags, effects, variables, substitutions, pipes, and redirections.
4. **Cedar Validation (`abalone::Abalone`)**: Evaluates Cedar policies against both **Layer 1 Syntax IR** (`Abalone::Action::"syntax"`) and **Layer 2 Intent IR** (`Abalone::Action::"execute"`), plus optional max risk thresholds.
5. **Escaped Assembly (`abalone::assemble_program`)**: Renders approved commands into dialect-escaped `sh`, `bash`, or `zsh` strings.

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

let eval = engine.evaluate("ls -la | grep Cargo", ShellDialect::Bash)?;
assert!(eval.allowed);
// Inspect per-command actions & effects:
// eval.commands[0].actions -> ["read file(s)"]

let approved = engine.generate_safe_command(r#"echo "hello world" "it's""#, ShellDialect::Zsh)?;
assert_eq!(approved.command, r#"echo 'hello world' 'it'\''s'"#);
# Ok::<(), abalone::AbaloneError>(())
```

## Repository Layout

- `src/` — Rust library crate (`lib.rs`, `ir.rs`, `parser.rs`, `coreutils.rs`, `catalog.rs`, `intent.rs`, `scorer.rs`, `cedar_engine.rs`, `escape.rs`, `error.rs`)
- `tests/` — Integration tests (`pipeline.rs` and the 1,000-command/script `corpus_1000.rs`)
- `docs/` — Specifications, architecture notes, alpha security model, and [`top-500-commands.md`](docs/top-500-commands.md)
- `lean/` — Lean 4 formal specifications and proofs defining deterministic requirements

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

If Lean 4 (`elan` / `lake`) is installed:

```sh
cd lean && lake build
```
