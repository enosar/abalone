# 0011 — Structured decision reasons and author-defined Cedar explanations

- **Date:** 2026-12-23
- **Status:** Accepted
- **Decision source:** Issue #10 (`feat: structured decision reasons and author-defined Cedar explanations`) and its Lean model in commit `a182dfeb` (`lean/AbaloneProofs/DecisionReasons.lean`).
- **Builds on:** [0004](0004-supported-scope-and-unknown.md), [0006](0006-command-tags.md), [0007](0007-policy-annotations-and-hook-binary.md).
- **Extended by:** [0013](0013-canonical-dataflow-edges.md) (populates the originally reserved `canonical_edges`/`provenance` fields from the canonical graph).

## Context

Denied results previously exposed `ValidationViolation { rule, detail }` plus
matched policy IDs and author explanations. `detail` is mostly rendered action
text, so an LLM or harness could not reliably tell which structured fact or
policy caused a denial, whether it came from a Cedar forbid, missing permit,
Cedar evaluation diagnostic, syntax policy check, or the optional risk
threshold, or how to inspect the relevant evidence. Policy authors could attach
Cedar annotations (`@id`, `@reason`, `@explanation`, `@advice`), but those author
texts were flattened alongside generated metadata without a structured denial
contract.

## Alternatives considered

1. **Extend `ValidationViolation.detail` strings only.** Rejected: forces
   callers to parse human text, cannot distinguish missing-permit from forbid
   cleanly, and loses structured facts.
2. **Replace generated rules/codes with Cedar annotations.** Rejected: author
   text is optional, arbitrary, and must never erase deterministic codes, facts,
   summaries, or policy-ID determination.
3. **Emit reasons for allowed decisions or turn `Unknown` evidence into a denial
   reason.** Rejected: reasons describe actual failed checks; `Unknown` is
   supporting fact unless a policy separately denies it.
4. **Return parser/specification failures as policy reasons.** Rejected:
   `AbaloneError::Parse` and `AbaloneError::CedarSpec` remain errors outside the
   decision-reason model.
5. **Embed raw targets/paths in generated summaries.** Rejected: raw structured
   fields remain policy-visible under existing contracts, but summaries are
   LLM-facing and must follow existing credential-redaction rules.

## Choice

- **Shared contract:** `abalone-policy::reason` defines `ReasonCode`,
  `ReasonCategory`, `DecisionFacts`, `SyntaxFacts`, `NetworkTarget`,
  `CanonicalEdgeFact`, `ProvenanceFact`, `AuthorAnnotations`, `DecisionReason`,
  `normalize_reasons`, and `build_summary`. The facade re-exports all of these
  except `build_summary`, which remains at
  `abalone_policy::reason::build_summary`.
- **Generated codes/categories/order:** Seven codes distinguish syntax forbid
  (`cedar_syntax_deny`, rank 0), syntax missing required permit
  (`cedar_syntax_no_matching_permit`, rank 1), syntax evaluation diagnostic
  (`cedar_syntax_evaluation`, rank 2), execute forbid (`cedar_deny`, rank 3),
  execute missing permit (`cedar_no_matching_permit`, rank 4), execute
  evaluation diagnostic (`cedar_evaluation`, rank 5), and risk threshold
  exceeded (`risk_threshold`, rank 6). Categories are `cedar_forbid`,
  `no_matching_permit`, `cedar_evaluation_diagnostic`, `risk_threshold_exceeded`,
  and `syntax_policy_violation` (evaluation diagnostics use
  `cedar_evaluation_diagnostic`, matching the Lean model).
- **Facts:** `DecisionFacts` captures `program`, `delegated_program`, `intents`,
  `tags`, effect categories `effects`, `affected_paths`, classified `targets`
  (kind/value), `affected_ports`, `domains`, `unknown_evidence`,
  `evaluation_diagnostic`, risk score/threshold, `canonical_edges` and
  `provenance` (originally reserved for issue #7 and populated by it per
  [0013](0013-canonical-dataflow-edges.md)), and optional `syntax`
  (`SyntaxFacts`: dialect, statement count, and `has_*` syntax feature flags).
  Syntax-policy and syntax-evaluation reasons populate structured syntax facts
  so policies blocking a syntax feature expose the triggering evidence; risk
  reasons carry risk score/threshold facts.
- **Summaries:** `DecisionReason.summary` is generated only from code and facts:
  the sanitized, bounded program label (or `<script>`) plus the deterministic
  code description, or the risk-score/threshold sentence. Executable/program
  labels are sanitized with the existing URL/credential display helpers; raw
  target/path/port/domain details and raw Cedar evaluation diagnostic text are
  omitted (raw values remain in `DecisionFacts`). Author annotations never alter
  the summary.
- **Annotations separate:** `AuthorAnnotations` stores non-empty `@reason`,
  `@explanation`, and `@advice` per matched policy; `explanations` flattens them
  in that order. `DecisionReason.matched_policy_ids` is determined from Cedar
  matching and `@id`/generated raw IDs independently of annotations, and
  `annotations` is stored separately. Existing result-level `policy_ids` and
  `explanations` remain populated for allow and deny decisions, and
  `ValidationViolation` keeps `rule`/`detail` display compatibility.
- **Surfaces and aggregation:** `CheckResult.reasons`, `ScriptEvaluation.reasons`,
  `CommandEvaluation.reasons`, and `ValidationViolation.reason` expose the
  contract. Per-command reasons are scoped to the command; overall reasons
  aggregate syntax, per-command, and risk reasons, then stable-sort by code rank
  and deduplicate with hash-backed membership preserving encounter order.
  Allowed decisions have empty reasons.
- **Errors and pre-decision failures:** Parser failures remain
  `AbaloneError::Parse`; Cedar specification/schema/entities/principal failures
  remain `AbaloneError::CedarSpec`; pre-decision Cedar request/context failures
  from validator internals are surfaced as `AbaloneError::CedarSpec` instead of
  fake policy reasons. Cedar policy evaluation diagnostics remain fail-closed
  reasons carrying the raw diagnostic fact while generated summaries omit that
  raw text.
- **No command rewriting:** The library still never suggests replacement
  commands or returns execution feedback; defense-in-depth remains one layer.

## Rationale

A typed reason contract gives harnesses deterministic, machine-readable denial
facts and human-readable summaries without changing Cedar permit/forbid/
diagnostic semantics. Keeping author annotations separate preserves generated
policy-ID determination and lets policy authors enrich results without
weakening deterministic reason generation. Aligning codes/categories/ranking
with `AbaloneProofs/DecisionReasons.lean` keeps the Rust adapter and formal
contract reviewable together.

## Consequences

- `CheckResult`, `CommandEvaluation`, and `ScriptEvaluation` gained `reasons`;
  `ValidationViolation` gained `reason: Option<Box<DecisionReason>>` (boxed to
  keep the error type small for Clippy) and `with_reason`. Existing
  `violations`, `rule`, `detail`, `policy_ids`, and `explanations` remain
  available; `detail` is compatibility display text, not a sanitized rendering
  contract.
- `AuthorAnnotations` collects all supplied explanation annotation values in
  `@reason`, `@explanation`, `@advice` order; `explanations` flattens and
  deduplicates those texts across matched policies.
- Raw structured facts intentionally retain existing policy-visible values,
  including sensitive network target details and raw evaluation diagnostics;
  generated summaries sanitize bounded program labels and omit those details.
  Callers must treat raw facts as sensitive where existing policies do.
- `DecisionFacts.syntax` (`SyntaxFacts`) is an additional Rust fact surface for
  syntax reasons. Lean `DecisionReasons.lean` models `riskScore`/`riskThreshold`
  as bounded `RiskScore` values and `targets` as `List NetworkTarget`; the Rust
  adapter stores `Option<u8>` risk values and additionally exposes explicit
  `affected_paths`, `affected_ports`, and `domains` fact fields, as requested
  by issue #10. The Lean model's `buildSummary` appends diagnostic text
  verbatim; the Rust adapter's summary redaction/sanitization is documented as
  an adapter requirement in `lean/README.md` rather than silently weakening
  the model. Lean `DecisionResult`/`DecisionOutcome` map to the existing
  `CheckResult`/`ScriptEvaluation`/`CommandEvaluation` surfaces and
  `AbaloneError`; canonical edges/provenance were reserved here and are
  populated for execute reasons by issue #7 ([0013](0013-canonical-dataflow-edges.md)).

## Links and verification

- Lean model: [`lean/AbaloneProofs/DecisionReasons.lean`](../../lean/AbaloneProofs/DecisionReasons.lean),
  correspondence in [`lean/README.md`](../../lean/README.md).
- Runtime contract: [`crates/abalone-policy/src/reason.rs`](../../crates/abalone-policy/src/reason.rs),
  [`crates/abalone-policy/src/error.rs`](../../crates/abalone-policy/src/error.rs),
  [`crates/abalone-policy/src/cedar_engine.rs`](../../crates/abalone-policy/src/cedar_engine.rs),
  [`src/lib.rs`](../../src/lib.rs).
- Documentation: [`docs/permissions-spec.md`](../permissions-spec.md),
  [`docs/known-gaps.md`](../known-gaps.md),
  [`docs/security-model.md`](../security-model.md), [`README.md`](../../README.md).
- Tests: `tests/decision_reasons.rs` (annotated/unannotated forbids, missing
  permit, evaluation diagnostics, risk threshold vs boundary, syntax forbid and
  missing required permit with structured `SyntaxFacts`, allowed vs
  policy-denied `Unknown`, parser/spec errors, deterministic ordering/dedup with
  a many-reason scale regression, per-command vs overall aggregation,
  wrapper/delegated facts, and summary redaction including synthetic
  credential-bearing program labels and sensitive Cedar diagnostic facts), plus
  `tests/example_policies.rs`.
- Verification commands: focused `cargo test --test decision_reasons --locked`,
  workspace tests, `cargo fmt`, `cargo clippy -- -D warnings`, and
  `forge-check lean -- lean/AbaloneProofs/DecisionReasons.lean lean/AbaloneProofs/Invariants.lean`.
