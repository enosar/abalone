# 0021 — Five-axis risk assessment with saturating accumulation

- **Date:** 2026-12-30
- **Status:** Accepted
- **Decision source:** Erik requested five separately explained axes suitable for
  a future radar chart, one unified score that is not merely their maximum, and
  selected option 2 (saturating accumulation). Option 3 (evidence-aware scoring)
  is a documented long-term issue, not the current aggregation rule.
- **Builds on / partially supersedes:** [0020](0020-command-complexity-scoring.md).
  Syntax counts and their weights remain; axis attribution and the scalar
  additive headline are replaced.

## Context and alternatives

The previous scalar scorer selected the highest total command risk and added
syntax/device charges. It could not distinguish damage, disclosure, uncertainty,
sensitive targets, and dangerous composition, or explain the contribution of
independent command risks on different dimensions.

A maximum of the five axes was rejected by Erik because other axes would not
contribute. A weighted average can dilute a severe axis. Root-sum-square was
considered, but Erik selected saturating accumulation. An evidence-aware model
with overlap groups, diminishing returns, calibrated weights, and canonical-flow
interactions remains the long-term goal in
[issue #44](https://github.com/enosar/abalone/issues/44).

## Choice

Keep five independent `0..=99` axes in fixed `RiskAxis::ALL` order: Damage,
Disclosure, Uncertainty, TargetSensitivity, DangerousComposition. `RiskAxes`
encapsulates bounded values and exposes `get`, `iter`, and `overall_score`.
`RiskScore::axes()` and `axis_score(...)` expose the breakdown; existing `score()`
and `RiskLevel` describe the headline. No radar-chart UI is added.

For axis values `a1..a5`, compute:

```text
ceil(99 * (1 - product(1 - ai/99)))
= 99 - product(99 - ai) / 99^4
```

The second line uses floor integer division once, after the complete `u64`
product. Clamp axis inputs before multiplication. `99^5 = 9,509,900,499` fits
`u64`; no floating point, intermediate rounding, scalar additive floor, or
maximum-axis fallback is used. Upward rounding avoids under-reporting fractional
combined risk. The rule is symmetric, monotone, bounded, retains a single active
axis exactly, and cannot fall below any axis. Multiple axes can increase the
headline above their maximum. Scores are ordinal heuristics, not probabilities or
an assertion of statistical independence.

Within an axis, command contributions add with saturation. The script keeps the
maximum command subtotal independently on each axis; ties retain the first
command. Then add program syntax/complexity to DangerousComposition, the highest
recognized target finding once to TargetSensitivity, and incomplete-graph
uncertainty once globally. Existing command and syntax factor weights remain.
The [architecture scoring rules](../architecture.md#3-risk-scorer) specify base
routing, uncertainty weights, and the initial bounded static target classes.
Known syntax complexity is not itself unknown analysis.

## Explanation contract

Every `RiskFactor` retains `category`, raw observed `points`, and `reason`, and
adds a typed `axis`, `applied_points`, and `RiskEvidence`. Command, effect, and
redirect evidence identifies actual indices in the supplied/retained Intent IR;
syntax and canonical-graph evidence identifies program-level analysis. No source
span or runtime evidence is invented.

Retain observations from losing command subtotals with zero applied points.
Apply only remaining capacity when an axis is near 99. Applied points therefore
sum exactly to each final axis. They are **not** additive contributions to the
nonlinear headline; consumers must not present them that way. The fixed axis
order/scale and reasons support future radar charts without coupling the scorer
to visualization.

## Consequences and limits

- Scorer/facade signatures and Cedar's `context.risk_score`/maximum-risk threshold
  remain unified. New public types are facade re-exports. `RiskFactor` struct
  literal consumers must supply the added fields; no legacy aggregation shim is
  retained.
- Ordinary single-axis simple commands retain their scores. Cross-axis results
  can be lower or higher than previous scalar totals, so existing thresholds
  require review. Rounding and saturation intentionally allow ties.
- Existing `Effect::Unknown` evidence now increases uncertainty. In particular,
  expansion-looking text in a literal file operand can already be classified as
  unknown by conservative semantic lowering. That evidence must not be hidden
  to make a simple-command score look safe; literal output text is not treated
  as active shell syntax or a sensitive target.
- The target recognizer considers actual file effects/redirects, not arbitrary
  output arguments or filesystem state. Its explicit path classes are not
  exhaustive secret detection. Parent traversal conservatively retains lexical
  sensitivity; symlinks, dynamic aliases, and runtime destinations remain outside
  its guarantee. Explanations do not copy raw sensitive target values.
- DangerousComposition currently measures existing structural/substitution
  evidence. No new canonical secret-to-upload or download-to-execution detector
  is claimed here. Cross-axis correlations can inflate saturating accumulation;
  issue #44 explicitly tracks the evidence-aware replacement rather than hiding
  that limitation.
- Trust/authorization remain harness-supplied policy decisions, never a
  proposing model's self-attestation. Cedar forbid precedence, default-deny,
  parser rejection, unknown visibility, and bounded static analysis remain.
  Sandboxing, firewall rules, least privilege, and other defenses are still
  required; no command execution engine or host command execution is introduced.

## Proof and executable mapping

The rules in [`RiskAxes.lean`](../../lean/AbaloneProofs/RiskAxes.lean) were defined
before Rust implementation. `overall_bounds`, `residualProduct_capped`,
`overall_monotone`, `singleton_exact`, `axis_le_overall`, and
`full_axis_forces_full` establish bounds, safe product size, monotonicity, and
severity preservation. Residual-product equality, swap, and rotation rules cover
order independence. `appliedContribution_accounting` and
`appliedTotal_from_zero` establish capped axis accounting; inclusive threshold
rules and non-vacuous witnesses cover both acceptance and rejection. Numeric
witnesses include 60/40 -> 76, all-40 -> 92, 1/1 -> 2, and 99 saturation. Key
rules and consistency witnesses print axioms.

[`Complexity.lean`](../../lean/AbaloneProofs/Complexity.lean) now models only the
DangerousComposition count-charge component; obsolete cross-device/scalar-total
rules were removed. These are model-level proofs, not a mechanical Rust
refinement or proof of syntax collection, catalog attribution, winner selection,
path classification, or evidence indices. The
[Lean mapping](../../lean/README.md) records those limits.

Executable coverage in [`tests/five_axis_scoring.rs`](../../tests/five_axis_scoring.rs)
checks exact rounding examples, single-axis identity, bounded monotonic and
order-independent aggregation, independent command-axis preservation, applied
point accounting/capping, actual effect/redirect evidence, sensitive targets
versus output text, and unified Cedar/facade threshold decisions. Existing
[`tests/complexity_scoring.rs`](../../tests/complexity_scoring.rs) preserves
ordinary commands and exercises repetition, nesting, wrappers/flavors, devices,
and saturation under the selected aggregation rule.

The existing [SSH remote-deletion regression](../../tests/ssh_remote_policy.rs)
now checks equal complete axis assessments across command orderings and higher
Damage for recursive/force deletion than plain deletion. It no longer pins the
former scalar cutoff of 90: threshold enforcement is tested against the selected
formula's actual headline instead of repinning an incidental historical number.
