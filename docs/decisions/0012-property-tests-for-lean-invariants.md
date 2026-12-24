# 0012 — Deterministic property tests for Lean invariants and Cedar policy evaluation

- **Date:** 2026-12-23
- **Status:** Accepted
- **Decision source:** Erik request on 2026-12-23 to introduce property testing tied to the Lean proofs and to broaden coverage of allowed/denied policy evaluation and unusual shell/policy combinations.
- **Builds on:** [0007](0007-policy-annotations-and-hook-binary.md), [0010](0010-ssh-remote-command-policy.md), [0011](0011-structured-decision-reasons.md).

## Context

The Lean models specify invariants for command decisions, structured decision
reasons, risk thresholds, syntax policy checks, and SSH remote-command policy
evidence. The Rust tests already had targeted examples, but they did not
systematically vary command/policy combinations or tie assertions to the named
Lean rules. Adding a property suite also needed to preserve the repository's
determinism, safety, and dependency constraints.

## Alternatives considered

1. **Add `proptest`/`quickcheck` as a dev-dependency.** Rejected: both add
   transitive dependencies and crypto/random crates, rely on external failure
   persistence tooling by default, and offer little over a small deterministic
   generator for these bounded domain generators.
2. **Add only more fixed example tests.** Rejected: examples cover known paths
   but do not exercise permutations of syntax features, context fields,
   annotations, rules, scripts, and policies that are cheap to sample.
3. **Run an extracted Lean evaluator against the Rust binary.** Rejected: the
   models are abstract specifications with different data shapes (for example,
   raw Cedar diagnostics and structured syntax facts in the Rust adapter), and
   an extraction harness would add substantial build complexity without
   proving refinement.

## Choice

- Add `tests/property_policy.rs` with an in-tree, seedable SplitMix64
  generator. Every failure reports the seed, case index, and generated input;
  runs are deterministic and isolated, with no new dependency or `Cargo.lock`
  change.
- Generate shell scripts and Cedar policies that cover: check/evaluate
  agreement and reason aggregation; normalization/deduplication; forbid and
  annotation separation; multiple permit/forbid rules; syntax feature
  contexts; execute context fields and delegated facts; risk boundaries;
  Cedar evaluation diagnostics and parser/specification errors; SSH
  remote-command host/path/unknown policies with expectations derived
  independently from generator metadata; DNS target classification; direct
  `CedarValidator` methods; and schema/entity builder surfaces.
- Tie each property test to the relevant Lean theorem names in code comments
  and maintain the mapping table in [`lean/README.md`](../../lean/README.md).
- Keep property tests in the normal `cargo test --workspace` run; use
  `cargo test --test property_policy` for focused runs.

## Rationale

The deterministic generator gives broad coverage of policy evaluation and
adapter behavior without external dependencies or nondeterministic test
failures. Assertions are written in terms of the Lean model's observable
invariants (allowed iff no reasons, deny precedence, code/rank ordering,
annotation independence, risk boundary, syntax feature facts, SSH host/path
separation, errors outside the reason model), while remaining grounded in the
public Rust API.

## Consequences

- `tests/property_policy.rs` is the first property-test layer; adding a new
  Lean invariant or policy context surface should extend its generators and
  mapping table.
- Property tests are sampled empirical checks, not a refinement proof; Lean
  proofs remain the exhaustive statements over the abstract models. Adapter
  differences such as summary redaction and structured syntax facts remain
  documented in `lean/README.md`.
- Deterministic seeds keep failures reproducible; changing a generator must
  keep tests deterministic and isolated (no network, no execution of analyzed
  commands).

## Links and verification

- Property tests: `tests/property_policy.rs` (13 tests, including the
  canonical-dataflow property added by [0013](0013-canonical-dataflow-edges.md);
  deterministic generators for scripts, syntax fragments, policies, and SSH
  commands).
- Lean models: `lean/AbaloneProofs/Invariants.lean`,
  `lean/AbaloneProofs/ShellSyntax.lean`,
  `lean/AbaloneProofs/SshRemote.lean`,
  `lean/AbaloneProofs/DecisionReasons.lean`; mapping table in
  [`lean/README.md`](../../lean/README.md).
- Verification commands: `cargo test --test property_policy`,
  `cargo test --workspace --all-targets --locked`,
  `forge-check coverage --report /tmp/abalone-coverage.json -- cargo llvm-cov --workspace --all-targets --locked --json --output-path /tmp/abalone-coverage.json`,
  and Lean/`forge-check` gates recorded in `forge-check status`.
