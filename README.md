# abalone

> **Experiment Warning:** `abalone` is an early-stage experiment and **cannot be relied upon for security yet**.

A multi-instance Rust library for coding harnesses that parses `sh`, `bash`, `zsh`, `dash`, and `ash` scripts into a two-layer Intermediate Representation (Syntax IR + Intent IR), attaches standardized semantic intents, per-command effects (files, ports, network, domains/IP addresses), and primary-purpose command tags, scores risk (`0..=99`), and validates commands against [Cedar](https://www.cedarpolicy.com/) policies to determine whether they are safe to execute.

The library models two independent flavor hints:

- **Shell flavor (Layer 1):** `ShellDialect` selects `sh`/`dash`/`ash` POSIX syntax or `bash`/`zsh` extensions. Every flavor parses the full syntax tree (functions, variables, conditionals, loops, pipelines, redirections, substitutions); bash/zsh add `function`, `[[ ... ]]`, `(( ... ))`, process substitutions, here-strings, and `select`; `zsh` alone adds `repeat`.
- **Environment flavor (Layer 2):** `IntentHints { flavor }` selects `Auto`, `Gnu`, `Bsd`, or `BusyBox` catalog resolution. The resolved command flavor and the hint are exposed to Cedar as `context.flavor` and `context.environment_flavor`.

`abalone` is a static safety checker only: it does not generate, escape, assemble, or execute shell commands.

## Intent

This project is an experiment: I wanted a way to secure shell execution from models in a custom-built agent harness. `abalone` is intended to analyze model-issued shell commands, classify their intents and effects, score risk, and enforce Cedar policies so the harness can decide whether a command is safe to execute.

## Pipeline

1. **Layer 1 — Syntax IR (`abalone::parse_script`)**: Parses scripts for the requested `ShellDialect` into `IrProgram`, covering pipelines (`|`, `|&`, `!`), lists (`;`, `&&`, `||`, `&`), conditionals (`if/elif/else/fi`, `case/in/esac`, `[ ... ]`, and bash/zsh `[[ ... ]]`), loops (`for`, `while`, `until`, bash/zsh `select`, zsh `repeat`), functions (`name() { ... }` and bash/zsh `function`), arithmetic (`(( ... ))` in bash/zsh, `$(( ... ))` everywhere), variables and assignments (`$VAR`, `${VAR:-default}`, prefixes), command/process substitutions (`$(...)`, backticks, bash/zsh `<(...)`/`>(...)`), ANSI-C quotes (`$'...'`), and redirections (`<`, `>`, `>>`, `2>&1`, `&>`, bash/zsh `<<<`, `<<`).
2. **Layer 2 — Intent IR (`abalone::lower_to_intent` / `lower_to_intent_with_hints`)**: Lowers Syntax IR into `IntentProgram` using source-inventory catalogs for GNU coreutils (107), BSD coreutils (321), BusyBox applets (309), shell built-ins (119 unique across `sh`/`bash`/`zsh`/`ash`), plus an additional top-250 external list (`crates/abalone-intent/src/catalog/`) covering cloud/IaC, language toolchains, and developer tooling with standardized catalog intents. Resolves the command's environment flavor from `IntentHints`, attaches a primary-first list of standardized `IntentKind`s and `IntentVerb`s (file `read`/`write`/`modify`/`delete`, network `send`/`receive`/`resolve` DNS/`listen`, process/privilege/exec/inspect/output/check/assign), and annotates structured `Effect`s (`FileRead`, `FileWrite`, `FileDelete`, `FileMetadata`, `Network` with domains/IP addresses/ports/operations, `PortBind`, `ProcessSignal`, `ProcessExec`, `PrivilegeChange`, `EnvMutation`, `SystemRead`, and policy-visible `Unknown` fallbacks). Analysis targets ~90% of common command/CLI use-cases; see [known gaps](docs/known-gaps.md).
3. **Risk Scoring (`abalone::score_intent_program`)**: Computes a deterministic `0..=99` risk score (`RiskScore`) from intents, flags, effects, variables, substitutions, pipes, and redirections.
4. **Cedar Validation (`abalone::Abalone`)**: Evaluates Cedar policies against both **Layer 1 Syntax IR** (`Abalone::Action::"syntax"`) and **Layer 2 Intent IR** (`Abalone::Action::"execute"`), plus optional max risk thresholds. Execute context exposes `context.tags` (primary-purpose tool tags such as `cryptography`, `encoding`, `network`, `programming_language_shells`) for tag-based allow/deny rules; see [Command Tags](docs/command-tags.md). `Abalone::check` returns the overall allow/deny decision and violations, `Abalone::evaluate` returns per-command actions, effects, and decisions, and `Abalone::score` returns the risk score alone. `check_with_hints`, `evaluate_with_hints`, and `score_with_hints` accept `IntentHints` for environment flavor resolution.

## Usage

```rust
use abalone::{Abalone, EnvironmentFlavor, IntentHints, ShellDialect, ValidationSpec};

let policy = r#"
    permit(
        principal,
        action == Abalone::Action::"execute",
        resource
    ) when {
        ["read_files", "text_output"].containsAll(context.intents) &&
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

// Resolve commands against an explicit environment flavor:
let bsd = engine.check_with_hints(
    "ls -la",
    ShellDialect::Bash,
    IntentHints::new().with_flavor(EnvironmentFlavor::Bsd),
)?;
assert!(bsd.allowed);
assert_eq!(bsd.intent_ir.intents[0].flavor, EnvironmentFlavor::Bsd);

// Inspect per-command standardized intents, actions & effects:
let eval = engine.evaluate("ls -la | grep Cargo", ShellDialect::Bash)?;
assert!(eval.commands[0].actions.iter().any(|a| a.contains("read file(s)")));
# Ok::<(), abalone::AbaloneError>(())
```

## Pre-Execution Hook Binary

`abalone-hook` is a small CLI for Bash/shell pre-execution hooks (for example,
a Claude Code `PreToolUse` hook):

```sh
cargo build --release --locked
# Raw command on stdin:
printf 'rm -rf /tmp/x\n' | target/release/abalone-hook --policy examples/policies/01-deny-dangerous-and-unknown.cedar
# Claude-style hook JSON on stdin:
printf '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | \
  target/release/abalone-hook --policy examples/policies/01-deny-dangerous-and-unknown.cedar
```

Exit status is `0` when allowed and `1` when blocked or when the hook, policy,
or command analysis fails. Denial details (including matching `@id` and
`@reason` annotations), parse errors, and policy-loading errors are printed to
stderr. Non-Bash hook JSON (`tool_name` present and not `Bash`/`shell`) exits
`0` without evaluating a command. Options: `--policy <file>` (or
`ABALONE_POLICY`), `--shell <dialect>` (default `bash`; or `ABALONE_SHELL`),
`--flavor <auto|gnu|bsd|busybox>` (or `ABALONE_FLAVOR`), `--max-risk <0-99>`
(or `ABALONE_MAX_RISK_SCORE`), `--command <string>`, and `--verbose` (print
acceptance explanations).

## Repository Layout

- `src/` — Root `abalone` facade crate (`lib.rs` public API/re-exports, `error.rs`, `bin/abalone-hook.rs` pre-execution hook binary, `Abalone` engine)
- `CONTRIBUTING.md`, `LICENSE` — contribution workflow/DCO and Apache-2.0 licensing
- `crates/abalone-syntax/` — Layer 1 Syntax IR (`ir.rs`, `ShellDialect` feature matrix), shell parser (`parser.rs`), and parse errors
- `crates/abalone-intent/` — Layer 2 Intent IR (`intent/{mod,types,lower,classify,effects,git,options,support,wrappers}.rs`), standardized vocabulary (`vocab.rs`), network analysis (`network/{mod,targets,options,ports}.rs`), source-inventory catalog (`catalog/{mod,specs/,sources/}`), and coreutils classification (`coreutils.rs`)
- `crates/abalone-scorer/` — Deterministic `0..=99` risk scoring for Intent IR
- `crates/abalone-policy/` — Cedar policy validation (`cedar_engine.rs`) and validation violations
- `tests/` — Integration tests (`pipeline.rs`, `edge_cases.rs`, `regressions.rs`, `hook_binary.rs`, `hostile_hook.rs`, `example_policies.rs`, `policy_corpus.rs`, and the 1,000-command/script `corpus_1000.rs`), plus the 250-policy fixture corpus under `tests/fixtures/policies/` (200 environment policies across five host profiles and 50 hostile-behavior policies)
- `docs/` — Specifications, architecture notes, alpha security model, [decision log](docs/decisions/README.md), [known gaps](docs/known-gaps.md), [command tags](docs/command-tags.md), and [`top-250-commands.md`](docs/top-250-commands.md)
- `lean/` — Lean 4 formal models and proofs for standardized intents, environment flavor selection, shell flavor features, and retained safety-check rules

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

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for development checks, commit/DCO
expectations, static-only malicious-test rules, and contribution licensing.
Contributions are accepted under `Apache-2.0` (inbound=outbound); no CLA is
required.

## License

Licensed under the **Apache License, Version 2.0** (`Apache-2.0`). See
[`LICENSE`](LICENSE) for the full license text.

Individuals and organizations may use, modify, and redistribute `abalone`
freely, including in proprietary applications, provided they comply with the
Apache-2.0 notice, attribution, and change-marking requirements. Apache-2.0 is
permissive: modifications to `abalone` are not required to be published. This
summary is not legal advice; the license text governs.
