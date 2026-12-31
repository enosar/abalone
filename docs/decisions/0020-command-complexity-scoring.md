# 0020 — Bounded command-complexity risk scoring

- **Date:** 2026-12-30
- **Status:** Accepted
- **Partially superseded by:** [0021](0021-five-axis-saturating-risk.md) for
  axis attribution and headline aggregation. Syntax count weights remain.
- **Decision source:** Erik requested a scorer that rates complicated or bizarre
  proposed commands more highly, including redirects, multiple commands,
  substitutions, and unusual `/dev` usage, without penalizing simple commands.

## Context

The scorer already used the highest semantic command risk with several Boolean
syntax surcharges. Repeated variable expansions in one command, repeated input
redirects, additional pipeline operators, compound nesting, and unusual device
operands could be invisible or collapse to a single presence flag. Counting
lowered redirect evidence would also overcount inherited compound redirects.

## Alternatives

1. **Source-length, token-count, or punctuation heuristics.** Rejected: ordinary
   filenames, long arguments, and quoted output can resemble hostile syntax
   without being active shell constructs.
2. **Only count lowered intents and Boolean flags.** Rejected: lowering loses
   occurrence counts and execution nesting and can duplicate inherited evidence.
3. **Add a syntax-derived bounded summary to Intent IR.** Chosen: a single
   allocation-free traversal of the already parsed tree preserves syntax
   occurrence counts without changing the scorer API or crate dependency flow.
4. **Replace semantic risk with a complexity score.** Rejected: a simple
   destructive command must retain its existing high risk.

## Choice

Add `IntentProgram.complexity: ShellComplexity`, with eight saturating counters
for commands, pipeline connectors, redirects, advanced redirects, expansions,
substitutions, compound constructs, and maximum execution nesting. Collect once
from the original Syntax IR, not from inherited semantic evidence. The
[architecture weight table](../architecture.md#3-risk-scorer) specifies all
charges and caps. Increase the multi-command cap from 15 to 30; preserve all
other existing semantic/presence contributions and the `0..=99` total bound.

Use actual file-effect paths and redirect targets to identify unusual `/dev`
access. `/dev/null` has no device surcharge. Device and indirect-I/O charges are
mutually exclusive: take only the highest once per script, avoiding duplicate
read/write/redirect evidence charges. No filesystem lookup or command execution
is permitted. Repeated slashes and dot components are ignored; parent traversal
under `/dev` remains conservatively device-like rather than resolving aliases.

Every nonzero charge emits an explanatory `RiskFactor`. Existing Cedar policy
precedence, default-deny, unknown effects, and bounded analysis remain unchanged.

## Consequences and limits

- Ordinary simple commands, ordinary flags/arguments, quoting, and static
  assignments gain no syntax-complexity charges. Decision 0021 attributes
  semantic/target/uncertainty findings separately and replaces the former scalar
  additive total; earlier numeric totals are not a compatibility guarantee.
- More syntax increases DangerousComposition until per-factor/axis saturation.
  Weights are heuristics, not calibrated probabilities or a stand-alone safety
  boundary. Continue using sandboxing, firewall rules, least privilege, and other
  defenses.
- Existing maximum-risk thresholds should be reviewed after 0021. `score`,
  `check`, and `evaluate` use the same unified score and inclusive threshold.
- `IntentProgram` struct-literal consumers must supply the new field. Existing
  scorer/facade method signatures and command catalogs/inventories are unchanged.
- Heredoc bodies, raw arithmetic internals, unstructured parameter suffixes, and
  interpreter payload strings are not reparsed by the new pass. Their enclosing
  syntax counts; existing semantic analysis and unknown effects still apply.
  Embedded commands already discovered by lowering retain the conservative
  lowered-command-count contribution. Symlink/device aliases and dynamic paths
  cannot be resolved by this static checker.

## Proof and executable mapping

The [Lean component model](../../lean/AbaloneProofs/Complexity.lean) was defined
before Rust implementation and was narrowed to DangerousComposition in 0021.
`charge_capped`, `component_capped`, `component_preserves_presence`,
`simple_command_preserves_presence`, and `component_countwise_monotone`
establish boundedness and monotonicity of the count-charge component.
Concrete `decide` witnesses cover growth and saturation; key rules report axioms.

The [five-axis model](../../lean/AbaloneProofs/RiskAxes.lean) now specifies
headline aggregation, axis accounting, inclusive thresholds, and non-vacuous
acceptance/rejection witnesses. These are model-level proofs, not mechanical
proofs of Rust collection, target recognition, or existing semantic weights.
[Lean mapping and limitations](../../lean/README.md) describe that boundary.

Executable coverage:

- [`tests/complexity_scoring.rs`](../../tests/complexity_scoring.rs): unchanged
  simple/wrapper/flavor scores, repeated constructs, nesting, device operands vs
  literal output, saturation/determinism, and Cedar/threshold decisions across
  `score`, `check`, and `evaluate`.
- [`tests/edge_cases.rs`](../../tests/edge_cases.rs): nested word scopes and
  inherited compound redirects counted once.
- [`tests/regressions.rs`](../../tests/regressions.rs): repeated expansions,
  input redirects, and quoted device-path fragments versus literal output.
