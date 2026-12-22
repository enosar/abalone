# Abalone Lean 4 Safety-Check Model

This directory contains the Lean 4 formal specification of the retained
`abalone` static safety-check pipeline. It models only the check path:

`parse_script` -> `lower_to_intent` -> `score_intent_program` -> Cedar
validation of `Action::"syntax"` and each `Action::"execute"`, plus the optional
maximum risk threshold.

The removed command-generation and execution-plan model
(`ExecutionPlan`, `AuthorizationReceipt`, receipt verification, and contract
rules) is not part of this specification.

## Model

`AbaloneProofs/Invariants.lean` defines:

- `RiskScore` as `Fin 100`, representing the deterministic `0..=99` score from
  `score_intent_program`.
- `IntentKind` and `CommandIntent`, mirroring the lowered intent IR in
  `crates/abalone-intent/src/intent.rs` (`program` plus semantic intent kind).
- `IrPipeline`, a simplified command sequence; the Rust library's full syntax
  IR and multi-statement program are abstracted into one pipeline per script.
- `Policy`, the static policy abstraction:
  - `allowCommands` / `denyCommands`: permit/forbid decisions on the
    `Abalone::Command::"<program>"` resource for `Action::"execute"`;
  - `allowIntents`: allowed `context.intent` kinds;
  - `allowPipe`: whether multi-command pipelines are permitted, abstracting the
    `has_pipe` condition in Cedar execute/syntax policies;
  - `maxRiskScore`: optional threshold from
    `ValidationSpec::max_risk_score` (clamped to `0..=99` by
    `with_max_risk_score`).
  `Policy.empty` is fail-closed (default-deny), and `denyCommands` overrides
  `allowCommands`.
- `commandAllowed`, `pipelineAllowed`, and `riskWithinThreshold`, combined by
  `checkScript`. `checkScript` returns `true` exactly when syntax is valid,
  every command intent is permitted (with pipe permission for multi-command
  pipelines), and risk is within the optional threshold. This corresponds to
  `Abalone::check` returning `allowed = violations.is_empty()` and to
  `Abalone::evaluate`'s `syntax_violations.is_empty() && !any_cmd_denied &&
  risk_ok` decision.

## Theorems

- `empty_policy_denies_all`: an empty policy denies every command.
- `deny_overrides_allow`: an explicit command deny makes the command denied.
- `invalid_syntax_denied`: an invalid-syntax script is denied unconditionally.
- `pipeline_allowed_implies_every_command_allowed` and
  `validated_pipeline_commands_allowed`: every command in a permitted pipeline
  is allowed.
- `multi_command_pipeline_requires_allow_pipe`: a multi-command pipeline is
  only permitted when `allowPipe` is true.
- `check_allowed_implies`: an allowed script has valid syntax, every command
  permitted, and risk within the threshold.
- `risk_above_threshold_denied`: a risk score above the configured threshold is
  denied.
- `risk_at_threshold_permitted`: a risk score exactly at the threshold is
  permitted when syntax and pipeline checks pass.
- `consistency_witness`: concrete non-vacuous allowed and rejected scripts under
  the same witness policy, checked by `decide`.

Each key theorem and the consistency witness has `#print axioms` output printed
during the build, and the development uses no `sorry`, custom axioms, or
disabled warnings.

## Assumptions and limitations

- Cedar policies are abstracted to static command/intent/pipe allow-deny rules
  and a risk threshold; arbitrary Cedar policy expressions, entities, schemas,
  effects, paths, ports, and network context are outside this model.
- Syntax validity is an abstract Boolean gate covering parser acceptance and
  Cedar syntax-policy denial; the Lean model does not formalize shell parsing.
- The risk score is an abstract `0..=99` value; the Lean model does not
  formalize `score_intent_program`'s command-specific scoring heuristics.
- Correspondences to the Rust implementation are stated by mapping definitions
  to the retained source (`src/lib.rs`, `crates/abalone-policy/src/cedar_engine.rs`,
  `crates/abalone-intent/src/intent.rs`, `crates/abalone-scorer/src/lib.rs`); they are not mechanically extracted or
  verified end-to-end against the Rust code.

## Building

From `lean/`:

```sh
lake build
```

`elan` selects the repository's pinned Lean 4.14.0 toolchain from `lean-toolchain`.
