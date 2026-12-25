# AGENTS.md

## What this repository is

`abalone` is a static shell-command safety checker for coding harnesses. It parses a shell script into syntax IR, lowers commands into semantic intents/effects using command catalogs and network analysis, computes a deterministic `0..=99` risk score, and asks a Cedar policy whether each command is allowed. It **does not generate, sandbox, or execute commands**.

Pipeline: shell text + `ShellDialect` → Layer 1 syntax IR → Layer 2 intent/effect IR → risk score → Cedar syntax/execute checks. `abalone-hook` exposes the checker to harness hooks; `Abalone` in `src/lib.rs` is the library facade.

This is a static-checker-only project (see `docs/decisions/0001-safety-checker-only.md`). Do not add an execution engine, planner, runtime, sandbox, or old Quint execution-lifecycle model. It is early alpha: fail closed, never hide analysis gaps, and never execute hostile test commands on a host. `abalone` is only one layer of defense in depth—document and assume it is used with firewall rules, sandboxing, least privilege, and other controls, never alone.

## Where things live

- `src/lib.rs`: public `Abalone` API, `ValidationSpec`, `check`/`evaluate`/`score`, result/violation types.
- `src/bin/abalone-hook.rs`: hook CLI, stdin JSON protocols, exit-code semantics (`0` allow, `2` Claude/Codex/Gemini block, `1` raw block, Cursor JSON response).
- `crates/abalone-syntax/src/{parser.rs,ir.rs,error.rs}`: Layer 1 parser, `ShellDialect` feature capabilities, syntax IR.
- `crates/abalone-intent/src/`:
  - `intent/{canonical,lower,classify,effects,wrappers,git,options,types,support}.rs`: canonical dataflow/equivalence graph, lowering, command classification, effects/descriptions, `env`/`busybox` wrappers, Git subcommands, option arity, Intent IR public types.
  - `network/{mod,options,ports,targets}.rs`: network goals/targets, ports/forwarding, URL/credential handling.
  - `catalog/{mod,specs/{core,network,system,tools},sources/*,tags}.rs`: command inventories, per-command intents/flags, source membership, command tags. Add or refine commands here.
  - `vocab.rs`, `coreutils.rs`, `dynamic.rs`, `budget.rs`: standardized intents/verbs/hints/tags, coreutil families, dynamic-marker handling, synthesis budgets.
- `crates/abalone-scorer/src/lib.rs`: deterministic risk scoring.
- `crates/abalone-policy/src/cedar_engine.rs` (`error.rs`, `lib.rs`): Cedar context/schema construction and syntax/execute evaluation.
- `tests/`: `pipeline.rs` (end-to-end, catalogs, dialects, risk, Cedar), `edge_cases.rs` (parser/IR/lowering/catalog/redirect/wrapper edges), `regressions.rs` (accumulated exact bug rows), `corpus_1000.rs` (deterministic 1000-command corpus + top-250 checks), `pr3_syntax.rs` and `pr5_*.rs` (syntax/review suites), `example_policies.rs`, `policy_corpus.rs`, `hook_binary.rs`, `hostile_hook.rs`, `qemu_harness_coverage.rs` (top-quartile risk manifest + builtin-set invariants).
- `examples/policies/`: runnable Cedar examples (table in `examples/policies/README.md`).
- `tests/fixtures/policies/`: generated/checked policy fixtures; `policy_corpus.rs` asserts exact counts (250 total, 40 per environment, 50 hostile) — update tests/docs deliberately if inventories change.
- `tools/qemu-harness/`: optional isolated QEMU/eBPF audit harness (Nix flake, guest driver, read-only rootfs image plus tiny bootstrap initramfs, generated 806-case/100-policy + top-risk/app-probe corpus, 100-broken corpus, builtin dialect matrix, cache script, and `COVERAGE.md` command/flags table). It executes test commands only inside a disposable no-network guest; never run hostile corpus scripts on the host. See `tools/qemu-harness/README.md`, decisions 0017/0018/0019.
- `docs/`: `architecture.md`, `ir-spec.md`, `permissions-spec.md`, `security-model.md`, `tcb.md`, `known-gaps.md`, `top-250-commands.md`, `command-tags.md`; durable decisions in `docs/decisions/README.md` and numbered entries.
- `lean/`: active Lean 4 formal models (`AbaloneProofs.lean`, `AbaloneProofs/*.lean`, including `CanonicalFlow.lean`; `lean/README.md` for model-to-Rust mapping and limitations; toolchain pinned in `lean/lean-toolchain`).

## Formal specifications (Lean / Quint)

Lean 4 is the active formal spec tree. For new behavior, model the intended rules in Lean **before** implementation: map each requirement to a named rule/theorem, add non-vacuous `decide` witnesses covering allowed and rejected cases, prove invariants, avoid `sorry`/`admit`/custom axioms, and include `#print axioms` for the consistency witness and key theorems. Keep `lean/README.md`'s mapping/limitations current and record proof links in the decision log. For pure refactors, state and check the preserved behavior/invariant; prose/formatting needs no invented theorem. Proofs are model-level and do not mechanically prove Rust compliance—pair them with executable tests and document the mapping.

```sh
cd lean && lake build
# If the elan shim lacks this host package, use the pinned toolchain directly:
PATH="/home/erik/.elan/toolchains/leanprover--lean4---v4.14.0/bin:$PATH" lake build
forge-check lean -- lean/AbaloneProofs/Invariants.lean lean/AbaloneProofs/<Changed>.lean
```

Quint: there are currently no Quint files/spec in this repository. The earlier Quint execution-lifecycle spec was retired with the execution engine (`docs/decisions/0001-safety-checker-only.md`); do not reintroduce it unless explicitly requested. If a Quint spec is added later, keep it aligned with Lean/Rust rules, check it with the project's Quint tooling, and document its mapping and decisions.

## Running checks and tests

Run these from the repository root (focused tests while iterating; full gates after the last edit):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
```

`Cargo.lock` is git-ignored. A clean worktree may lack it, making `--locked` fail: copy the primary checkout's `Cargo.lock` or run once without `--locked`/`cargo generate-lockfile` first. Never commit `Cargo.lock`. Run Lean checks when Lean files or modeled behavior change. Report only commands actually run and their results; surface failures instead of masking them.

Tests must be deterministic and isolated: no network, no execution of analyzed commands, no reliance on test order; use documentation addresses (`example.com`, `192.0.2.0/24`, `2001:db8::/32`) and clean up any temp files. `hook_binary.rs`/`hostile_hook.rs` drive the built hook binary on static hostile command strings only—never execute those strings.

Property tests live in `tests/property_policy.rs` (`cargo test --test property_policy` for a focused run). They use a deterministic in-tree PRNG and map generated cases to Lean invariants; keep seeds/cases deterministic, no external property-test crate, and update the mapping table in `lean/README.md` when adding or renaming a property test.

### Ensuring a variety of commands are tested

For every new or changed command/option behavior:

1. Update `crates/abalone-intent/src/catalog/specs/*` (and `catalog/sources/*` if adding an inventory entry) with intents/tags/common flags; keep `docs/top-250-commands.md`, `docs/ir-spec.md`, and decision records aligned when behavior or counts change.
2. Add/update end-to-end lowering and effect assertions in `tests/pipeline.rs` or `tests/edge_cases.rs`, plus exact bug rows in `tests/regressions.rs`. Cover command families (GNU/BSD/BusyBox/builtin/external top-250), direct and wrapper forms (`env`, `busybox`, qualified paths), option spellings (separated, attached, `=`, clustered, `--`), quoting/variables/dynamic-unresolved operands, redirects, pipelines, and file/network/port/process effects.
3. Exercise Cedar policy behavior for both permits and forbids (including wrapper/delegated contexts), and check `evaluate(...)` as well as `check(...)` when context/effects change. Add or update example policies (`examples/policies/`) and their `example_policies.rs` coverage when demonstrating new policy capabilities.
4. Cover rejection/uncertainty paths explicitly: parser errors deny; unresolved analysis emits `Effect::Unknown` and is visible via `context.has_unknown`; malformed/dynamic input must not silently look safe. For corpus or fixture edits, keep `corpus_1000.rs` and exact-count tests consistent.
5. Confirm the change across dialects/flavors where relevant (sh/bash/zsh and GNU/BSD/BusyBox hints) and update tests that assert catalog counts or descriptions.

## Ground rules

- Keep crate dependency flow one-way (`syntax` → `intent` → `scorer` → `policy` → facade) and preserve facade re-exports/public API unless the change is intentional and documented.
- Prefer existing patterns/helpers; keep pure formatting/refactor churn out of behavior changes; update directly affected callers and tests.
- Record product behavior, constraints, architecture, and consequential tradeoffs in `docs/decisions/` (date, status, context, alternatives, choice, rationale, consequences, decision source, proof/test links).
- Bias toward **false-positive denials over false-negative allowances**: when analysis is uncertain, over-approximate conservatively, emit `Effect::Unknown`/conservative evidence, and let policies fail closed. Keep structured evidence precise enough that known false positives can be documented and tightened later without weakening safety. Never weaken fail-closed defaults, policy precedence (`forbid` overrides `permit`; default-deny), bounded evidence/budgets, or tests merely to make a change pass. Do not commit secrets, private URLs, or real customer data.
