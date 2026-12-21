/-!
# Abalone Formal Requirements (Lean 4)

This module deterministically specifies the core requirements that `abalone`
must satisfy:
1. Default-deny / fail-closed policy evaluation.
2. Deny-overrides-allow precedence.
3. Pipeline & command validation soundness.
-/

namespace AbaloneProofs

structure PermissionPolicy where
  allowCommands : List String
  denyCommands  : List String
  allowPipe     : Bool
  deriving Repr, DecidableEq

def PermissionPolicy.empty : PermissionPolicy :=
  { allowCommands := [], denyCommands := [], allowPipe := false }

def PermissionPolicy.isCommandAllowed (p : PermissionPolicy) (cmd : String) : Bool :=
  !(p.denyCommands.contains cmd) && p.allowCommands.contains cmd

structure IrCommand where
  program : String
  args    : List String
  deriving Repr, DecidableEq

structure IrPipeline where
  commands : List IrCommand
  deriving Repr, DecidableEq

def validateCommand (p : PermissionPolicy) (c : IrCommand) : Bool :=
  p.isCommandAllowed c.program

def validatePipeline (p : PermissionPolicy) (pl : IrPipeline) : Bool :=
  let pipeOk := if pl.commands.length > 1 then p.allowPipe else true
  pipeOk && pl.commands.all (validateCommand p)

/-- Requirement 1: An empty policy denies every command (fail-closed). -/
theorem empty_policy_denies_all (c : IrCommand) :
    validateCommand PermissionPolicy.empty c = false := by
  simp [validateCommand, PermissionPolicy.isCommandAllowed, PermissionPolicy.empty]

/-- Requirement 2: Explicit deny always overrides allow. -/
theorem deny_overrides_allow (p : PermissionPolicy) (cmd : String)
    (hDeny : p.denyCommands.contains cmd = true) :
    p.isCommandAllowed cmd = false := by
  simp [PermissionPolicy.isCommandAllowed, hDeny]

/-- Requirement 3: A validated pipeline has every command permitted by policy. -/
theorem validated_pipeline_commands_allowed (p : PermissionPolicy) (pl : IrPipeline)
    (hValid : validatePipeline p pl = true) (c : IrCommand) (hMem : c ∈ pl.commands) :
    p.isCommandAllowed c.program = true := by
  simp only [validatePipeline, Bool.and_eq_true, List.all_eq_true] at hValid
  exact hValid.2 c hMem

/-- Requirement 4: Multi-command pipelines are rejected unless `allowPipe` is true. -/
theorem multi_command_pipeline_requires_allow_pipe (p : PermissionPolicy) (pl : IrPipeline)
    (hLen : pl.commands.length > 1) (hValid : validatePipeline p pl = true) :
    p.allowPipe = true := by
  simp [validatePipeline, hLen] at hValid
  exact hValid.1

/-- Execution plan with digest binding and authorization receipt. -/
structure ExecutionPlan where
  digest : String
  deriving Repr, DecidableEq

structure AuthorizationReceipt where
  planDigest : String
  allowed    : Bool
  deriving Repr, DecidableEq

def verifyReceipt (plan : ExecutionPlan) (receipt : AuthorizationReceipt) : Bool :=
  receipt.allowed && (receipt.planDigest == plan.digest)

/-- Requirement 5 (Execution Fidelity): A modified plan cannot verify against an old receipt. -/
theorem modified_plan_rejected (p1 p2 : ExecutionPlan) (r : AuthorizationReceipt)
    (hBound : r.planDigest = p1.digest) (hNeq : p1.digest ≠ p2.digest) :
    verifyReceipt p2 r = false := by
  simp [verifyReceipt, hBound, beq_false_of_ne hNeq]

/-- Requirement 6 (Verification): Mandatory postconditions cannot be weakened by agent rules. -/
structure ContractRule where
  mandatory : Bool
  passed    : Bool
  deriving Repr, DecidableEq

def allMandatoryPassed (rules : List ContractRule) : Bool :=
  rules.all (fun r => !r.mandatory || r.passed)

theorem appending_agent_rule_preserves_mandatory_check
    (mandatoryRules : List ContractRule) (agentRule : ContractRule)
    (hFail : allMandatoryPassed mandatoryRules = false) :
    allMandatoryPassed (mandatoryRules ++ [agentRule]) = false := by
  simp only [allMandatoryPassed, List.all_append, Bool.and_eq_false_iff]
  left
  exact hFail

end AbaloneProofs
