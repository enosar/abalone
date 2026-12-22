/-!
# Abalone Safety-Check Model (Lean 4)

This module deterministically specifies the retained static safety-check
pipeline of `abalone`:

`parse_script` -> `lower_to_intent` -> `score_intent_program` -> Cedar
validation of the syntax action and each execute action, plus the optional
maximum risk threshold.  `Abalone::check` allows a script exactly when the
combined check has no violations.

The specification is deliberately abstract: Cedar policies are represented by
an explicit allow/deny command list, an allowed intent-kind set, a pipe
permission, and a risk threshold.  This is the static decision model, not the
removed command generation or execution stack.
-/

namespace AbaloneProofs

/-- Risk score in the inclusive range `0..=99`, matching `RiskScore::score()`. -/
abbrev RiskScore := Fin 100

namespace RiskScore

/-- Construct a risk score from a natural number proved to be at most `99`. -/
def ofNat (score : Nat) (h : score ≤ 99) : RiskScore :=
  ⟨score, Nat.lt_succ_of_le h⟩

end RiskScore

/-- Semantic command intent kinds lowered from syntax IR, matching `IntentKind`. -/
inductive IntentKind where
  | readFiles
  | writeFiles
  | deleteFiles
  | changePermissions
  | processControl
  | privilegeEscalation
  | arbitraryExec
  | systemInspect
  | textOutput
  | controlFlowCheck
  | variableAssignment
  | externalCommand
  deriving Repr, DecidableEq

/-- A lowered command intent: its program name and semantic intent kind. -/
structure CommandIntent where
  program : String
  kind : IntentKind
  deriving Repr, DecidableEq

/-- A simplified command sequence representing one pipeline in a script. -/
structure IrPipeline where
  commands : List CommandIntent
  deriving Repr, DecidableEq

/--
Static safety policy abstraction.

- `allowCommands` / `denyCommands` model Cedar permit/forbid decisions on
  `Action::"execute"` for a command's program resource.
- `allowIntents` models the allowed `context.intent` set.
- `allowPipe` models permission for multi-command pipelines (`has_pipe`).
- `maxRiskScore` models `ValidationSpec::max_risk_score`.
- An empty policy denies every command: evaluation is default-deny.
-/
structure Policy where
  allowCommands : List String
  denyCommands : List String
  allowIntents : List IntentKind
  allowPipe : Bool
  maxRiskScore : Option RiskScore
  deriving Repr

/-- Fail-closed empty policy. -/
def Policy.empty : Policy :=
  { allowCommands := [],
    denyCommands := [],
    allowIntents := [],
    allowPipe := false,
    maxRiskScore := none }

/-- Attach a maximum risk threshold in `0..=99` to a policy. -/
def Policy.withMaxRiskScore (p : Policy) (max : RiskScore) : Policy :=
  { p with maxRiskScore := some max }

/--
A command intent is permitted only when its program is explicitly allowed and
not explicitly denied, and its intent kind is in the allowed intent set.
-/
def commandAllowed (p : Policy) (c : CommandIntent) : Bool :=
  !(p.denyCommands.contains c.program) &&
    p.allowCommands.contains c.program &&
    p.allowIntents.contains c.kind

/-- Every command in the pipeline must be permitted; multi-command pipelines
also require `allowPipe`. -/
def pipelineAllowed (p : Policy) (pl : IrPipeline) : Bool :=
  let pipeOk := if pl.commands.length > 1 then p.allowPipe else true
  pipeOk && pl.commands.all (commandAllowed p)

/-- The script's `0..=99` risk score must not exceed the optional threshold. -/
def riskWithinThreshold (p : Policy) (risk : RiskScore) : Bool :=
  match p.maxRiskScore with
  | none => true
  | some max => decide (risk.val ≤ max.val)

/-- A script as seen by the static checker: syntax validity, command pipeline,
and risk score. -/
structure Script where
  syntaxValid : Bool
  pipeline : IrPipeline
  risk : RiskScore
  deriving Repr

/--
Deterministic combined safety-check predicate: syntax validity gate, pipeline
and intent policy, and risk threshold.
-/
def checkScript (p : Policy) (s : Script) : Bool :=
  s.syntaxValid &&
    (pipelineAllowed p s.pipeline && riskWithinThreshold p s.risk)

/-- An empty policy denies every command (fail-closed default-deny). -/
theorem empty_policy_denies_all (c : CommandIntent) :
    commandAllowed Policy.empty c = false := by
  simp [commandAllowed, Policy.empty]

/-- Explicit deny always overrides allow. -/
theorem deny_overrides_allow (p : Policy) (c : CommandIntent)
    (hDeny : p.denyCommands.contains c.program = true) :
    commandAllowed p c = false := by
  unfold commandAllowed
  rw [hDeny]
  simp

/-- A script rejected by the syntax validity gate is denied regardless of
policy or risk score. -/
theorem invalid_syntax_denied (p : Policy) (s : Script)
    (hInvalid : s.syntaxValid = false) :
    checkScript p s = false := by
  unfold checkScript
  rw [hInvalid]
  simp

/-- Any permitted pipeline permits each of its commands. -/
theorem pipeline_allowed_implies_every_command_allowed
    (p : Policy) (pl : IrPipeline)
    (hAllowed : pipelineAllowed p pl = true) :
    ∀ c ∈ pl.commands, commandAllowed p c = true := by
  intro c hMem
  simp only [pipelineAllowed, Bool.and_eq_true, List.all_eq_true] at hAllowed
  exact hAllowed.2 c hMem

/-- A validated pipeline has every command permitted by policy. -/
theorem validated_pipeline_commands_allowed
    (p : Policy) (pl : IrPipeline)
    (hAllowed : pipelineAllowed p pl = true)
    (c : CommandIntent) (hMem : c ∈ pl.commands) :
    commandAllowed p c = true :=
  pipeline_allowed_implies_every_command_allowed p pl hAllowed c hMem

/-- Multi-command pipelines are rejected unless pipe permission is enabled. -/
theorem multi_command_pipeline_requires_allow_pipe
    (p : Policy) (pl : IrPipeline)
    (hLen : pl.commands.length > 1)
    (hAllowed : pipelineAllowed p pl = true) :
    p.allowPipe = true := by
  simp only [pipelineAllowed, Bool.and_eq_true] at hAllowed
  have hGate := hAllowed.1
  rw [if_pos hLen] at hGate
  exact hGate

/-- An allowed check implies syntax validity, every command permitted, and a
risk score within threshold. -/
theorem check_allowed_implies (p : Policy) (s : Script)
    (hAllowed : checkScript p s = true) :
    s.syntaxValid = true ∧
      (∀ c ∈ s.pipeline.commands, commandAllowed p c = true) ∧
      riskWithinThreshold p s.risk = true := by
  simp only [checkScript, Bool.and_eq_true] at hAllowed
  have hSyntax := hAllowed.1
  have hPipeline := hAllowed.2.1
  have hRisk := hAllowed.2.2
  exact
    ⟨hSyntax,
      pipeline_allowed_implies_every_command_allowed p s.pipeline hPipeline,
      hRisk⟩

/-- A risk score above the configured threshold is denied. -/
theorem risk_above_threshold_denied (p : Policy) (s : Script) (max : RiskScore)
    (hThreshold : p.maxRiskScore = some max)
    (hAbove : max.val < s.risk.val) :
    checkScript p s = false := by
  unfold checkScript riskWithinThreshold
  rw [hThreshold]
  have hNot : ¬ s.risk.val ≤ max.val := Nat.not_le.mpr hAbove
  have hRisk : decide (s.risk.val ≤ max.val) = false :=
    decide_eq_false hNot
  simp [hRisk]

/-- A risk score exactly at the configured threshold is permitted when syntax
and pipeline checks pass. -/
theorem risk_at_threshold_permitted
    (p : Policy) (s : Script) (max : RiskScore)
    (hThreshold : p.maxRiskScore = some max)
    (hAt : s.risk.val = max.val)
    (hSyntax : s.syntaxValid = true)
    (hPipeline : pipelineAllowed p s.pipeline = true) :
    checkScript p s = true := by
  unfold checkScript riskWithinThreshold
  rw [hThreshold]
  have hRisk : decide (s.risk.val ≤ max.val) = true :=
    decide_eq_true (Nat.le_of_eq hAt)
  simp [hSyntax, hPipeline, hRisk]

/-! ## Consistency witness -/

/--
Concrete policy used by the executable witness: allows `echo`, `cat`, and `rm`
by name, but explicitly denies `rm`; allows the corresponding intent kinds,
permits pipelines, and sets the risk threshold to `50`.
-/
def witnessPolicy : Policy :=
  { allowCommands := ["echo", "cat", "rm"],
    denyCommands := ["rm"],
    allowIntents := [.textOutput, .readFiles, .deleteFiles],
    allowPipe := true,
    maxRiskScore := some (RiskScore.ofNat 50 (by decide)) }

/-- Reachable allowed script: a permitted two-command pipeline at the threshold. -/
def witnessAllowedScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands :=
          [ { program := "echo", kind := .textOutput },
            { program := "cat", kind := .readFiles } ] },
    risk := RiskScore.ofNat 50 (by decide) }

/-- Rejected script: `rm` is in the allow lists but explicitly denied. -/
def witnessDeniedScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands := [ { program := "rm", kind := .deleteFiles } ] },
    risk := RiskScore.ofNat 10 (by decide) }

/-- Non-vacuous consistency witness: one concrete script is allowed and another
concrete script is rejected by the same policy. -/
theorem consistency_witness :
    checkScript witnessPolicy witnessAllowedScript = true ∧
      checkScript witnessPolicy witnessDeniedScript = false := by
  decide

#print axioms empty_policy_denies_all
#print axioms deny_overrides_allow
#print axioms invalid_syntax_denied
#print axioms pipeline_allowed_implies_every_command_allowed
#print axioms validated_pipeline_commands_allowed
#print axioms multi_command_pipeline_requires_allow_pipe
#print axioms check_allowed_implies
#print axioms risk_above_threshold_denied
#print axioms risk_at_threshold_permitted
#print axioms consistency_witness

end AbaloneProofs
