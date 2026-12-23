# 0007 — Port PR #3 static-checker syntax features

- **Date:** 2026-12-22
- **Status:** Accepted
- **Decision source:** Erik assignment on 2026-12-22: port the still-applicable static-checker/syntax portions of historical PR #3 (`597113a`) onto the workspace split and safety-checker-only architecture, without reintroducing execution-engine or registry/planner/runtime/agent/escape APIs.
- **Builds on:** [0001](0001-safety-checker-only.md), [0002](0002-workspace-subcrates.md), and [0003](0003-standard-intents-catalog-flavors.md).

## Context

Historical PR #3 was authored before the safety-checker-only refactor and workspace crate split. Its execution-engine additions (registry/planner/runtime/agent/escape/pipefail runtime enforcement, execution-plan fields, and new EffectKind/Capability/EffectCertainty models) are obsolete and must not return. Its surviving static-checker work spans Layer 1 syntax parsing, Layer 2 intent lowering, Cedar syntax feature exposure, formal Lean modeling, tests, and documentation.

Current code already implements `select` loops, but lacks Ksh/Mksh dialects, arithmetic `for (( ... ))` loops, `coproc`, and `trap` IR/parsing. The parser also currently accepts stray control reserved keywords at command position as ordinary command words in some contexts.

## Alternatives considered

1. **Cherry-pick the full PR #3 commit.** Rejected: it would resurrect removed execution-engine modules and conflicting registry/planner/effect models that the project intentionally dropped.
2. **Port only dialect names without parsing/lowering.** Rejected: `ksh`/`mksh` would advertise extensions that the parser rejects or mishandles, and arithmetic `for`, `coproc`, and `trap` would remain opaque command strings without structured dynamic-expression or lowering evidence.
3. **Model `trap` handlers as unstructured raw strings.** Rejected: recursive parsing lets nested handler commands and effects (for example deletes or writes) flow into Layer 2 intents and Cedar analysis, while unresolved handler words are preserved explicitly for fail-closed analysis.
4. **Add new DSL or execution semantics for traps/coprocs.** Rejected: the project remains a static checker; traps are parsed/lowered as syntax and intent context, not executed or scheduled.

## Choice

- **Dialects (`crates/abalone-syntax/src/ir.rs`):** add `ShellDialect::Ksh` and `ShellDialect::Mksh`, canonical names `ksh`/`mksh`, with `FromStr` accepting `ksh`, `ksh93`, and `mksh`. Both are POSIX-compatible and support the existing bash-extension capability methods (`function` keyword, extended tests, arithmetic commands, process substitution, here-strings, `select`), while `repeat` remains Zsh-only. Layer 2 builtin resolution treats them as POSIX `sh` builtin inventories with `echo`/`printf`.
- **Syntax IR (`crates/abalone-syntax/src/ir.rs`):** add `IrStatement::ArithmeticFor { init, cond, step, body }`, `IrStatement::Coproc { name: Option<String>, body: Box<IrStatement> }`, and `IrStatement::Trap(IrTrap)` with `TrapAction::{Handler(IrProgram), Dynamic(IrWord), Reset, Ignore, List}` and `IrTrap { action, signals, redirects }`. All are serde-serializable and re-exported by the facade (`IrTrap`, `TrapAction`). Dynamic collection covers arithmetic-for clauses (`arith_for_init`/`arith_for_cond`/`arith_for_step`), coproc bodies, trap handler programs, dynamic trap handler words (`trap_handler`), and trap redirect targets (`trap_redirect`). Trap signal operands remain static `Vec<String>` and dynamic signal words are rejected at parse time.
- **Parser (`crates/abalone-syntax/src/parser.rs`):** parse arithmetic `for (( init; cond; step )); do ... done` requiring exactly two quote/escape/depth-aware top-level semicolons and `coproc [NAME] <command|compound>` gated by `supports_bash_extensions()` (unsupported dialect headers rejected; one pipeline stage per body; bare compound lookahead; scope-bounded recursion; pipeline-leading tokenization inside compound bodies); parse `trap` for static handlers (recursively parsed in the same dialect with nested errors rebased to enclosing input), dynamic handler words, static signal words, `''` ignore, `-` and leading unsigned-decimal reset (`trap 2 15`), and list forms (`trap`, `-p`, `-l`), collecting interspersed redirects on `IrTrap`; reject stray `then`, `elif`, `else`, `fi`, `do`, `done`, `esac`, and `}` at command position only when lexically bare so escaped/quoted words such as `\done` and `\}` remain literal commands. PR #3's `pipefail` plan/runtime fields are intentionally excluded.
- **Layer 2 lowering (`crates/abalone-intent/src/intent/lower.rs`):** `ArithmeticFor` sets conditional context and lowers its body; `Coproc` sets background context and lowers its body in subshell/background context; `Trap` sets conditional context, lowers static handler programs, lowers nested substitutions in dynamic handler words, emits a policy-visible shell-builtin `trap` intent (`ArbitraryExec` + `Effect::Unknown`) for dynamic handlers, shares `:redirect` lowering for trap redirects (descriptor-only redirects emit no pseudo command), and emits no nested intents for reset/ignore/list actions beyond redirects.
- **Cedar syntax features (`crates/abalone-policy/src/cedar_engine.rs`):** `ArithmeticFor` sets `has_loop` and `has_arithmetic` and visits the body; `Coproc` sets `has_background` and visits the body; `Trap` visits handler programs, dynamic handler words, and trap redirect targets/heredocs, leaving reset/ignore/list actions inert. Dialect context already uses `ShellDialect::as_str()`, so `ksh`/`mksh` are exposed automatically; `/dev/tcp`/`/dev/udp` network redirect classification is explicitly Bash/Zsh-only (ksh/mksh use ordinary file effects).
- **Lean (`lean/AbaloneProofs/ShellSyntax.lean`, `lean/README.md`):** extend `ShellFlavor` with `ksh`/`mksh`, model `coproc` with the bash-extension set (without `repeat` for `ksh`/`mksh`), add/update executable support-matrix theorems and witness (`ksh_mksh_support_extensions`, `shell_flavor_witness`, `repeat_only_in_zsh`, all-flavor POSIX proofs), and print axioms for every theorem.
- **Documentation:** update [`docs/ir-spec.md`](../ir-spec.md), [`docs/architecture.md`](../architecture.md), [`docs/permissions-spec.md`](../permissions-spec.md), [`docs/tcb.md`](../tcb.md), and the README dialect overview; add this decision entry and index row.

## Rationale

Extending the existing `ShellDialect` capability methods and syntax/intent/Cedar traversal preserves the workspace dependency flow and safety-checker-only contract. Structured `ArithmeticFor`, `Coproc`, and `Trap` variants keep dynamic expressions and nested handler commands visible to lowering, effects, and Cedar features, while rejecting stray reserved words closes malformed-script acceptance gaps. The Lean matrix and executable witnesses keep the formal shell-flavor model aligned with the Rust capability methods.

## Consequences

- `ShellDialect` now has eight variants (`Sh`, `Dash`, `Ash`, `Ksh`, `Mksh`, `Bash`, `Zsh`, `Fish`); exhaustive matches and dialect lists in code, docs, and tests include `ksh`/`mksh`.
- `IrStatement` and `TrapAction` are public serialized IR additions; existing statement semantics remain unchanged. `select` remains as currently implemented and is exposed for `ksh`/`mksh` through `supports_select`.
- Trap static handlers contribute nested effects/intents; dynamic trap handlers retain variable/substitution evidence, lower nested substitutions and a conservative `ArbitraryExec` + `Effect::Unknown` intent, and reject dynamic signal operands fail-closed. Trap interspersed redirects and static handlers are not exposed as harness command programs. Traps do not execute at analysis time.
- No execution-engine, registry/planner/runtime/agent/escape, execution-plan, `EffectKind`, `Capability`, `EffectCertainty`, or `pipefail` enforcement features are reintroduced.

## Links and verification

- IR and parser: `crates/abalone-syntax/src/ir.rs`, `crates/abalone-syntax/src/parser.rs`; facade re-exports in `src/lib.rs`; lowering in `crates/abalone-intent/src/intent/lower.rs` and builtin resolution in `crates/abalone-intent/src/intent/support.rs`; Cedar syntax traversal in `crates/abalone-policy/src/cedar_engine.rs`.
- Documentation: [IR Specification](../ir-spec.md), [Architecture](../architecture.md), [Permissions & Cedar Policy Specification](../permissions-spec.md), [TCB](../tcb.md), [Lean README](../../lean/README.md), and [Decision Log](README.md).
- Lean: `lean/AbaloneProofs/ShellSyntax.lean` (`ksh`, `mksh`, `ksh_mksh_support_extensions`, updated `shell_flavor_witness`/`repeat_only_in_zsh`), verified with Lean build and `forge-check lean --`.
- Rust tests: `tests/pr3_syntax.rs` covers ksh/mksh parsing and dialect gating, arithmetic `for` clause validation, coproc forms/one-stage bodies/negation/dialect rejection/single-stage lowering, trap actions/handlers/dynamic policy visibility/redirects/static signals/error spans/lowering, escaped reserved words vs bare stray keywords, numeric reset/function named `trap`, Bash/Zsh-only `/dev/tcp` network redirects, and Cedar dialect/feature exposure; `tests/edge_cases.rs` updates dialect alias coverage and `tests/pipeline.rs` traverses the new variants.
- Verification commands: `cargo fmt --all --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and Lean build/`forge-check lean -- lean/AbaloneProofs/Invariants.lean lean/AbaloneProofs/ShellSyntax.lean`.
