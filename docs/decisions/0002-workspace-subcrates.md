# 0002 — Split the pipeline into workspace sub-crates with a facade

- **Date:** 2026-12-21
- **Status:** Accepted
- **Decision source:** Erik request on 2026-12-21: separate the project into a few sub-crates in a sane, normal Rust way, with the two IR layers in different sub-crates.

## Context

The library was a single crate whose modules mixed four pipeline stages and their dependencies:

- Layer 1 Syntax IR and parser (`ir.rs`, `parser.rs`)
- Layer 2 Intent IR, catalog, coreutils classification, and lowering (`intent.rs`, `coreutils.rs`, `catalog.rs`)
- Risk scoring (`scorer.rs`)
- Cedar policy validation (`cedar_engine.rs`)

This made rebuilds and isolated refactors noisier: Layer 1 and Layer 2 changes shared a crate, the large command catalog recompiled with unrelated edits, and the Cedar policy engine lived in the same crate as parsing and scoring.

## Alternatives considered

1. **Keep a single crate with modules.** Rejected: does not give the requested Layer 1/Layer 2 crate boundary or independent rebuild boundaries.
2. **Two sub-crates only** (for example, syntax vs everything else). Rejected: Layer 1 and Layer 2 are separated, but scoring and Cedar validation remain coupled to intent/catalog compilation.
3. **Virtual workspace with the facade moved into `crates/abalone`.** Rejected: the root package plus workspace keeps root-level `Cargo.toml`, tests, docs, and Lean layout intact while still giving four workspace sub-crates.
4. **Shared error crate to preserve every error type path unchanged.** Rejected: `ParseError` embeds `SourceSpan` from the syntax IR, so a shared error crate would either cycle or need another types crate; crate-local errors plus facade conversions are simpler.
5. **Four stage sub-crates plus the root facade package (chosen).**

## Choice

Convert the repository to a Cargo workspace at the root package:

- `crates/abalone-syntax` — Layer 1 Syntax IR (`ir.rs`), parser (`parser.rs`), `ParseError`.
- `crates/abalone-intent` — Layer 2 Intent IR (`intent.rs`), catalog (`catalog.rs`), coreutils classification (`coreutils.rs`), `lower_to_intent`.
- `crates/abalone-scorer` — deterministic `0..=99` risk scoring (`lib.rs`).
- `crates/abalone-policy` — Cedar validation (`cedar_engine.rs`), `ValidationSpec`, `ValidationViolation`, `PolicyError`.
- Root `abalone` package — facade preserving the existing public module paths and flat re-exports, plus `Abalone`, `AbaloneError`, and the facade error module.

Dependency direction is acyclic: `abalone-syntax` <- `abalone-intent` <- `abalone-scorer` <- `abalone-policy` <- `abalone`; `abalone-policy` also depends on `abalone-syntax` for Layer 1 syntax checks. Shared package metadata and dependencies live in `[workspace.package]` and `[workspace.dependencies]`, and internal path dependencies declare matching versions so the crates remain packageable.

Compatibility details:

- `abalone::ir`, `abalone::parser`, `abalone::intent`, `abalone::coreutils`, `abalone::catalog`, `abalone::scorer`, `abalone::cedar_engine`, and `abalone::error` remain available through the facade, along with the existing flat re-exports and `Abalone` API.
- `CedarValidator` is public in `abalone-policy` for the facade, but is not re-exported publicly through `abalone::cedar_engine`.
- `IrProgram::from_canonical_json` now returns `Result<Self, abalone_syntax::ParseError>` (re-exported as `abalone::ParseError`) instead of `AbaloneError`; the syntax crate owns parse/canonical-IR errors so it does not depend on Cedar.
- `CedarValidator::new` returns `PolicyError` inside `abalone-policy`; the facade converts it to `AbaloneError::CedarSpec` with the same displayed message.

## Consequences

- Layer 1 and Layer 2 are separate crates, and the dependency graph prevents intent/scoring/Cedar code from leaking down into the syntax layer.
- Builds and tests use the workspace: `cargo test --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check`.
- Existing root integration tests remain unchanged and exercise the facade.
- Documentation paths and Lean implementation mapping notes now point at the sub-crate sources; the Lean model itself is unchanged because this is a pure structural refactor.
- No runtime behavior, Cedar evaluation logic, risk scoring logic, or parser/intent logic is changed; the behavioral invariant preserved is that the same source input produces the same facade decisions, effects, scores, and errors (including Cedar error display text).

## Verification

- Behavioral equivalence: existing integration tests `tests/pipeline.rs` and `tests/corpus_1000.rs` are unchanged and pass against the facade.
- Quality gates on the proposed commit: formatting, workspace build/lint/types/test, coverage, dependency/secret scans, and Lean check.
- Formal model: `lean/AbaloneProofs/Invariants.lean` is unchanged; its proofs still pass with warnings as errors and the same axiom list.

## Supersession

Updates the repository/crate layout from [0001](0001-safety-checker-only.md); the static-checker scope and API decisions in 0001 remain in force.
