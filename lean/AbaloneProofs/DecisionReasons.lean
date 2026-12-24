import AbaloneProofs.Invariants

/-!
# Structured decision reasons (issue #10)

This module models the shared structured decision-reason contract exposed on
overall check/evaluation results and per-command evaluations.  It is a
specification, not extracted code: the Rust adapters map each evaluator result
onto these definitions later.

The model separates:

- generated reason codes and categories (`ReasonCode`, `ReasonCategory`);
- structured facts (`DecisionFacts`), including optional canonical edge and
  provenance facts;
- deterministically determined matched policy IDs (`matchedPolicyIds`);
- author-supplied Cedar annotations (`AuthorAnnotations`), which enrich a
  decision but never erase or replace generated codes, facts, summaries, or
  policy IDs;
- parser/API failures (`AnalysisError`), which live outside the reason model.

Collected reasons are normalized by a stable sort on reason-code rank followed
by deterministic deduplication (`normalizeReasons`).
-/

namespace AbaloneProofs

/-! ## Generated reason codes and categories -/

/-- Generated decision-reason codes.  The constructors distinguish the phase
(syntax versus execute) and the actual failing check. -/
inductive ReasonCode where
  | executeForbid
  | executeNoMatchingPermit
  | executeEvaluationDiagnostic
  | riskThresholdExceeded
  | syntaxForbid
  | syntaxNoMatchingPermit
  | syntaxEvaluationDiagnostic
  deriving Repr, DecidableEq

/-- Stable generated codes matching the current Rust `ValidationViolation` rule
surface.  The current Rust `cedar_deny` code covers both explicit forbids and
missing permits; the structured model separates the missing-permit category. -/
def ReasonCode.code : ReasonCode → String
  | .executeForbid => "cedar_deny"
  | .executeNoMatchingPermit => "cedar_no_matching_permit"
  | .executeEvaluationDiagnostic => "cedar_evaluation"
  | .riskThresholdExceeded => "risk_threshold"
  | .syntaxForbid => "cedar_syntax_deny"
  | .syntaxNoMatchingPermit => "cedar_syntax_no_matching_permit"
  | .syntaxEvaluationDiagnostic => "cedar_syntax_evaluation"

/-- Human-facing reason categories requested by the issue. -/
inductive ReasonCategory where
  | cedarForbid
  | noMatchingPermit
  | cedarEvaluationDiagnostic
  | riskThresholdExceeded
  | syntaxPolicyViolation
  deriving Repr, DecidableEq

/-- Deterministic category classification for each generated code. -/
def ReasonCode.category : ReasonCode → ReasonCategory
  | .executeForbid => .cedarForbid
  | .executeNoMatchingPermit => .noMatchingPermit
  | .executeEvaluationDiagnostic => .cedarEvaluationDiagnostic
  | .riskThresholdExceeded => .riskThresholdExceeded
  | .syntaxForbid => .syntaxPolicyViolation
  | .syntaxNoMatchingPermit => .syntaxPolicyViolation
  | .syntaxEvaluationDiagnostic => .cedarEvaluationDiagnostic

/-- Deterministic ordering rank: syntax checks, then execute checks (forbid,
missing permit, evaluation diagnostic), then the risk threshold. -/
def ReasonCode.rank : ReasonCode → Nat
  | .syntaxForbid => 0
  | .syntaxNoMatchingPermit => 1
  | .syntaxEvaluationDiagnostic => 2
  | .executeForbid => 3
  | .executeNoMatchingPermit => 4
  | .executeEvaluationDiagnostic => 5
  | .riskThresholdExceeded => 6

/-- All generated reason codes in canonical rank order. -/
def allReasonCodes : List ReasonCode :=
  [ .syntaxForbid,
    .syntaxNoMatchingPermit,
    .syntaxEvaluationDiagnostic,
    .executeForbid,
    .executeNoMatchingPermit,
    .executeEvaluationDiagnostic,
    .riskThresholdExceeded ]

/-! ## Structured facts and author annotations -/

/-- Canonical dataflow edge fact (issue #7).  Fields mirror the Rust
`CanonicalEdgeFact` surface.  Occurrence/command indices are deliberately
excluded from reason-fact equality so repeated identical commands deduplicate
their reasons, while operator, program, delegated program, flags, args, raw
target, access mode, append, unresolved, certainty, and remote evidence remain
policy- and reason-visible. -/
structure CanonicalEdgeFact where
  source : String
  relation : String
  target : String
  operator : String := ""
  program : String := ""
  delegatedProgram : Option String := none
  flags : List String := []
  args : List String := []
  rawTarget : String := ""
  access : String := ""
  append : Bool := false
  unresolved : Bool := false
  certainty : String := ""
  remote : Bool := false
  deriving Repr, DecidableEq

/-- Provenance witness fact (issue #7), retaining the producing construct
(`origin`) and exact provenance detail. -/
structure ProvenanceFact where
  origin : String
  detail : String
  deriving Repr, DecidableEq

/-! ## Canonical fact limits

Occurrence and command indices are excluded from `CanonicalEdgeFact` equality
to preserve repeated-command reason deduplication; exact ordering occurrence
identity lives on the canonical flow edge `Provenance` model
(`AbaloneProofs.CanonicalFlow`), not on the deduplicated reason fact.  The Rust
adapter populates `canonicalEdges` and `provenance` for execute reasons from
canonical graph edges without changing generated reason construction. -/

/-- Structured facts relevant to a failing check.  Fields are extensible and
default to absent/empty; the Rust adapter populates canonical edge and
provenance facts for execute reasons without altering generated reason
construction. -/
structure DecisionFacts where
  program : Option String := none
  delegatedProgram : Option String := none
  intents : List IntentKind := []
  tags : List CommandTag := []
  effects : List String := []
  targets : List NetworkTarget := []
  canonicalEdges : Option (List CanonicalEdgeFact) := none
  provenance : Option (List ProvenanceFact) := none
  unknownEvidence : List String := []
  riskScore : Option RiskScore := none
  riskThreshold : Option RiskScore := none
  evaluationDiagnostic : Option String := none
  deriving Repr, DecidableEq

/-- Facts for a concrete command intent.  Canonical edge and provenance facts
default to absent here; the Rust adapter populates them for execute reasons. -/
def DecisionFacts.forCommand (c : CommandIntent) : DecisionFacts :=
  { program := some c.program,
    intents := c.intents,
    tags := c.tags,
    targets := c.networkTargets }

/-- Whether the facts carry unknown evidence (which is supporting context, not a
reason code by itself). -/
def DecisionFacts.hasUnknown (f : DecisionFacts) : Bool :=
  !f.unknownEvidence.isEmpty

/-- Author-supplied Cedar explanation annotations (`@reason`, `@explanation`,
`@advice`).  These are kept separate from generated codes, facts, summaries,
and deterministically determined policy IDs. -/
structure AuthorAnnotations where
  reason : Option String := none
  explanation : Option String := none
  advice : Option String := none
  deriving Repr, DecidableEq

/-- Ordered explanation texts for one annotation set (`@reason`, then
`@explanation`, then `@advice`). -/
def AuthorAnnotations.texts (a : AuthorAnnotations) : List String :=
  [a.reason, a.explanation, a.advice].filterMap id

/-- Whether any author explanation text is present. -/
def AuthorAnnotations.hasText (a : AuthorAnnotations) : Bool :=
  a.reason.isSome || a.explanation.isSome || a.advice.isSome

/-! ## Deterministic list deduplication -/

/-- Order-preserving deduplication with a seen accumulator. -/
def dedupAux {α : Type} [DecidableEq α] (seen : List α) : List α → List α
  | [] => []
  | x :: xs =>
      if x ∈ seen then dedupAux seen xs else x :: dedupAux (x :: seen) xs

/-- Deterministic order-preserving deduplication. -/
def dedup {α : Type} [DecidableEq α] (xs : List α) : List α :=
  dedupAux [] xs

theorem mem_dedupAux {α : Type} [DecidableEq α] (a : α) :
    ∀ (xs seen : List α), a ∈ dedupAux seen xs ↔ a ∈ xs ∧ a ∉ seen := by
  intro xs
  induction xs with
  | nil =>
      intro seen
      simp [dedupAux]
  | cons x xs ih =>
      intro seen
      unfold dedupAux
      by_cases hx : x ∈ seen
      · simp only [if_pos hx]
        rw [ih seen, List.mem_cons]
        constructor
        · intro h
          exact ⟨Or.inr h.1, h.2⟩
        · rintro ⟨hax | hxs, hnot⟩
          · exact absurd (hax ▸ hx) hnot
          · exact ⟨hxs, hnot⟩
      · simp only [if_neg hx]
        by_cases hax : a = x
        · rw [hax]
          simp [ih (x :: seen), hx, List.mem_cons]
        · have hne : x ≠ a := fun h => hax h.symm
          have hcons : a ∈ x :: seen ↔ a ∈ seen := by
            simp [hax]
          rw [List.mem_cons, ih (x :: seen), hcons]
          simp [hax]

theorem nodup_dedupAux {α : Type} [DecidableEq α] :
    ∀ (xs seen : List α), seen.Nodup → (dedupAux seen xs).Nodup := by
  intro xs
  induction xs with
  | nil =>
      intro seen _
      simp [dedupAux]
  | cons x xs ih =>
      intro seen hseen
      unfold dedupAux
      by_cases hx : x ∈ seen
      · simp only [if_pos hx]
        exact ih seen hseen
      · simp only [if_neg hx]
        rw [List.nodup_cons]
        constructor
        · intro hmem
          have h := (mem_dedupAux x xs (x :: seen)).mp hmem
          have hxmem : x ∈ x :: seen := by simp
          exact h.2 hxmem
        · apply ih (x :: seen)
          rw [List.nodup_cons]
          exact ⟨hx, hseen⟩

theorem pairwise_dedupAux {α : Type} [DecidableEq α] {R : α → α → Prop} :
    ∀ (xs seen : List α), xs.Pairwise R → (dedupAux seen xs).Pairwise R := by
  intro xs
  induction xs with
  | nil =>
      intro seen _
      simp [dedupAux]
  | cons x xs ih =>
      intro seen hp
      unfold dedupAux
      by_cases hx : x ∈ seen
      · simp only [if_pos hx]
        exact ih seen (List.Pairwise.of_cons hp)
      · simp only [if_neg hx]
        rw [List.pairwise_cons]
        constructor
        · intro y hy
          have hmem := (mem_dedupAux y xs (x :: seen)).mp hy
          exact List.rel_of_pairwise_cons hp hmem.1
        · exact ih (x :: seen) (List.Pairwise.of_cons hp)

theorem mem_dedup {α : Type} [DecidableEq α] (a : α) (xs : List α) :
    a ∈ dedup xs ↔ a ∈ xs := by
  simp [dedup, mem_dedupAux]

theorem nodup_dedup {α : Type} [DecidableEq α] (xs : List α) :
    (dedup xs).Nodup :=
  nodup_dedupAux xs [] (by simp)

theorem pairwise_dedup {α : Type} [DecidableEq α] {R : α → α → Prop}
    (xs : List α) (h : xs.Pairwise R) : (dedup xs).Pairwise R :=
  pairwise_dedupAux xs [] h

/-! ## Decision reasons and normalization -/

/-- Structured facts of a generated reason that author annotations must never
change. -/
structure DecisionReasonCore where
  code : ReasonCode
  facts : DecisionFacts
  summary : String
  matchedPolicyIds : List String
  deriving Repr, DecidableEq

/-- A structured decision reason: generated code, structured facts, a summary
derived from the code and facts, deterministically determined matched policy
IDs, and separately stored author annotations. -/
structure DecisionReason where
  code : ReasonCode
  facts : DecisionFacts
  summary : String
  matchedPolicyIds : List String := []
  annotations : List AuthorAnnotations := []
  deriving Repr, DecidableEq

namespace DecisionReason

/-- Short deterministic description of a reason code. -/
def describe : ReasonCode → String
  | .executeForbid => "denied by Cedar forbid"
  | .executeNoMatchingPermit => "denied (no matching permit policy)"
  | .executeEvaluationDiagnostic => "denied by Cedar evaluation diagnostic"
  | .riskThresholdExceeded => "denied (risk threshold exceeded)"
  | .syntaxForbid => "syntax denied by Cedar policy"
  | .syntaxNoMatchingPermit => "syntax denied (no matching permit policy)"
  | .syntaxEvaluationDiagnostic => "syntax denied by Cedar evaluation diagnostic"

/-- Summary derived only from the generated code and structured facts. -/
def buildSummary (code : ReasonCode) (facts : DecisionFacts) : String :=
  match code with
  | .riskThresholdExceeded =>
      let score := facts.riskScore.map (fun r => toString r.val) |>.getD "?"
      let max := facts.riskThreshold.map (fun r => toString r.val) |>.getD "?"
      "risk score " ++ score ++ " exceeds maximum allowed " ++ max
  | _ =>
      let program := facts.program.getD "<script>"
      match facts.evaluationDiagnostic with
      | some diagnostic =>
          "`" ++ program ++ "` " ++ describe code ++ ": " ++ diagnostic
      | none => "`" ++ program ++ "` " ++ describe code

/-- The annotation-independent generated core of a reason. -/
def core (r : DecisionReason) : DecisionReasonCore :=
  { code := r.code,
    facts := r.facts,
    summary := r.summary,
    matchedPolicyIds := r.matchedPolicyIds }

/-- Ordered author explanation texts attached to a reason. -/
def explanationTexts (r : DecisionReason) : List String :=
  r.annotations.flatMap AuthorAnnotations.texts

/-- Attach author annotations while preserving every generated field. -/
def attachAnnotations (r : DecisionReason)
    (annotations : List AuthorAnnotations) : DecisionReason :=
  { r with annotations := dedup (r.annotations ++ annotations) }

end DecisionReason

/-- Construct a reason whose summary is derived from the generated code and
facts. -/
def mkReason (code : ReasonCode) (facts : DecisionFacts)
    (matchedPolicyIds : List String := [])
    (annotations : List AuthorAnnotations := []) : DecisionReason :=
  { code := code,
    facts := facts,
    summary := DecisionReason.buildSummary code facts,
    matchedPolicyIds := dedup matchedPolicyIds,
    annotations := dedup annotations }

theorem mkReason_code (code facts ids annotations) :
    (mkReason code facts ids annotations).code = code := rfl

theorem mkReason_facts (code facts ids annotations) :
    (mkReason code facts ids annotations).facts = facts := rfl

theorem mkReason_summary (code facts ids annotations) :
    (mkReason code facts ids annotations).summary =
      DecisionReason.buildSummary code facts := rfl

/-- Insert a reason into a list sorted by generated-code rank, preserving the
relative order of equal-rank reasons. -/
def insertReason (r : DecisionReason) : List DecisionReason → List DecisionReason
  | [] => [r]
  | x :: xs =>
      if r.code.rank ≤ x.code.rank then r :: x :: xs
      else x :: insertReason r xs

/-- Stable insertion sort by generated-code rank. -/
def sortReasons : List DecisionReason → List DecisionReason
  | [] => []
  | x :: xs => insertReason x (sortReasons xs)

theorem mem_insertReason (r z : DecisionReason) (xs : List DecisionReason) :
    z ∈ insertReason r xs ↔ z = r ∨ z ∈ xs := by
  induction xs with
  | nil => simp [insertReason]
  | cons x xs ih =>
      by_cases h : r.code.rank ≤ x.code.rank
      · simp [insertReason, h]
      · simp [insertReason, h, ih, List.mem_cons]
        constructor
        · rintro (rfl | rfl | hmem)
          · exact Or.inr (Or.inl rfl)
          · exact Or.inl rfl
          · exact Or.inr (Or.inr hmem)
        · rintro (rfl | rfl | hmem)
          · exact Or.inr (Or.inl rfl)
          · exact Or.inl rfl
          · exact Or.inr (Or.inr hmem)

theorem insertReason_bound (r x : DecisionReason) (xs : List DecisionReason) :
    (∀ y ∈ xs, x.code.rank ≤ y.code.rank) →
    x.code.rank ≤ r.code.rank →
    ∀ z ∈ insertReason r xs, x.code.rank ≤ z.code.rank := by
  induction xs with
  | nil =>
      intro _ hxr z hz
      simp [insertReason] at hz
      subst hz
      exact hxr
  | cons y ys ih =>
      intro hbound hxr z hz
      have hxy : x.code.rank ≤ y.code.rank := hbound y (by simp)
      have hbound' : ∀ w ∈ ys, x.code.rank ≤ w.code.rank := by
        intro w hw
        exact hbound w (by simp [hw])
      by_cases h : r.code.rank ≤ y.code.rank
      · simp [insertReason, h] at hz
        rcases hz with rfl | rfl | hmem
        · exact hxr
        · exact hxy
        · exact hbound' z hmem
      · simp [insertReason, h] at hz
        rcases hz with rfl | hmem
        · exact hxy
        · exact ih hbound' hxr z hmem

theorem insertReason_sorted (r : DecisionReason) (xs : List DecisionReason)
    (h : xs.Pairwise (fun a b => a.code.rank ≤ b.code.rank)) :
    (insertReason r xs).Pairwise (fun a b => a.code.rank ≤ b.code.rank) := by
  induction xs with
  | nil => simp [insertReason]
  | cons x xs ih =>
      by_cases hle : r.code.rank ≤ x.code.rank
      · simp only [insertReason, if_pos hle]
        rw [List.pairwise_cons]
        constructor
        · intro y hy
          rcases List.mem_cons.mp hy with rfl | hy'
          · exact hle
          · exact Nat.le_trans hle (List.rel_of_pairwise_cons h hy')
        · exact h
      · simp only [insertReason, if_neg hle]
        have hxr : x.code.rank ≤ r.code.rank :=
          Nat.le_of_lt (Nat.lt_of_not_le hle)
        rw [List.pairwise_cons]
        constructor
        · intro z hz
          exact insertReason_bound r x xs
            (fun y hy => List.rel_of_pairwise_cons h hy) hxr z hz
        · exact ih (List.Pairwise.of_cons h)

theorem sortReasons_sorted (xs : List DecisionReason) :
    (sortReasons xs).Pairwise (fun a b => a.code.rank ≤ b.code.rank) := by
  induction xs with
  | nil => simp [sortReasons]
  | cons x xs ih =>
      simp only [sortReasons]
      exact insertReason_sorted x (sortReasons xs) ih

theorem mem_sortReasons (z : DecisionReason) (xs : List DecisionReason) :
    z ∈ sortReasons xs ↔ z ∈ xs := by
  induction xs with
  | nil => simp [sortReasons]
  | cons x xs ih =>
      simp only [sortReasons]
      rw [mem_insertReason]
      simp [ih, List.mem_cons]

/-- Collect reasons deterministically: stable sort by generated-code rank, then
order-preserving deduplication. -/
def normalizeReasons (rs : List DecisionReason) : List DecisionReason :=
  dedup (sortReasons rs)

theorem normalizeReasons_mem (r : DecisionReason) (rs : List DecisionReason) :
    r ∈ normalizeReasons rs ↔ r ∈ rs := by
  simp [normalizeReasons, mem_dedup, mem_sortReasons]

theorem normalizeReasons_nodup (rs : List DecisionReason) :
    (normalizeReasons rs).Nodup := by
  unfold normalizeReasons
  exact nodup_dedup _

theorem normalizeReasons_sorted (rs : List DecisionReason) :
    (normalizeReasons rs).Pairwise (fun a b => a.code.rank ≤ b.code.rank) := by
  unfold normalizeReasons
  exact pairwise_dedup _ (sortReasons_sorted rs)

theorem normalizeReasons_ordered (rs : List DecisionReason) :
    (normalizeReasons rs).Pairwise (fun a b => a.code.rank ≤ b.code.rank) :=
  normalizeReasons_sorted rs

theorem normalizeReasons_eq_nil_iff (rs : List DecisionReason) :
    normalizeReasons rs = [] ↔ rs = [] := by
  constructor
  · intro h
    cases rs with
    | nil => rfl
    | cons x xs =>
        have hmem : x ∈ normalizeReasons (x :: xs) := by
          rw [normalizeReasons_mem]
          exact List.mem_cons_self ..
        rw [h] at hmem
        exact absurd hmem (by simp)
  · intro h
    subst h
    simp [normalizeReasons, sortReasons, dedup, dedupAux]

/-! ## Decision and error results -/

/-- Parser/API/schema failures remain errors, never structured policy reasons. -/
inductive ErrorKind where
  | parseError
  | policyApiError
  | schemaError
  deriving Repr, DecidableEq

/-- Error value kept outside the decision-reason model. -/
structure AnalysisError where
  kind : ErrorKind
  message : String
  deriving Repr, DecidableEq

/-- Shared decision result surface: allowed flag, collected reasons, and
separately determined matched policy IDs and author annotations. -/
structure DecisionResult where
  allowed : Bool
  reasons : List DecisionReason
  matchedPolicyIds : List String := []
  annotations : List AuthorAnnotations := []
  deriving Repr, DecidableEq

/-- Build a normalized decision result; `allowed` is true exactly when no
reason remains after collection. -/
def mkDecisionResult (reasons : List DecisionReason)
    (matchedPolicyIds : List String := [])
    (annotations : List AuthorAnnotations := []) : DecisionResult :=
  let normalized := normalizeReasons reasons
  { allowed := normalized.isEmpty,
    reasons := normalized,
    matchedPolicyIds := dedup matchedPolicyIds,
    annotations := dedup annotations }

/-- Structural consistency of a decision result. -/
def DecisionResult.WellFormed (r : DecisionResult) : Prop :=
  r.allowed = true ↔ r.reasons = []

theorem mkDecisionResult_invariant (reasons matchedPolicyIds annotations) :
    (mkDecisionResult reasons matchedPolicyIds annotations).WellFormed := by
  simp [DecisionResult.WellFormed, mkDecisionResult]

theorem mkDecisionResult_allowed_iff_no_reasons
    (reasons matchedPolicyIds annotations) :
    (mkDecisionResult reasons matchedPolicyIds annotations).allowed = true ↔
      (mkDecisionResult reasons matchedPolicyIds annotations).reasons = [] :=
  mkDecisionResult_invariant reasons matchedPolicyIds annotations

theorem mkDecisionResult_denied_has_reason
    (reasons matchedPolicyIds annotations)
    (hDenied : (mkDecisionResult reasons matchedPolicyIds annotations).allowed = false) :
    (mkDecisionResult reasons matchedPolicyIds annotations).reasons ≠ [] := by
  intro hNil
  have hAllowed :=
    (mkDecisionResult_allowed_iff_no_reasons reasons matchedPolicyIds annotations).mpr hNil
  rw [hDenied] at hAllowed
  exact Bool.noConfusion hAllowed

/-- A denial decision always has at least one generated reason and an allowed
decision has none, for every result satisfying the result invariant. -/
theorem decision_result_denial_has_reason (r : DecisionResult)
    (hWF : r.WellFormed) (hDenied : r.allowed = false) :
    r.reasons ≠ [] := by
  intro hNil
  have hAllowed : r.allowed = true := hWF.mpr hNil
  rw [hDenied] at hAllowed
  exact Bool.noConfusion hAllowed

theorem decision_result_allowed_has_no_reasons (r : DecisionResult)
    (hWF : r.WellFormed) (hAllowed : r.allowed = true) :
    r.reasons = [] :=
  hWF.mp hAllowed

/-! ## Policy rules, Cedar decisions, and author feedback -/

/-- Cedar rule effect. -/
inductive PolicyEffect where
  | permit
  | forbid
  deriving Repr, DecidableEq

/-- A Cedar policy rule abstracted for the reason model.  `policyId` is the
deterministically determined human policy ID (`@id` or generated fallback);
`annotations` are author explanation annotations kept separate from matching
and ID determination. -/
structure PolicyRule where
  policyId : String
  effect : PolicyEffect
  annotations : AuthorAnnotations := {}
  matchesFacts : DecisionFacts → Bool

namespace PolicyRule

/-- Replace only the author annotations of a rule, preserving its ID, effect,
and match predicate. -/
def withAnnotations (r : PolicyRule) (annotations : AuthorAnnotations) : PolicyRule :=
  { r with annotations := annotations }

end PolicyRule

/-- Cedar decision outcome for one action. -/
inductive CedarDecision where
  | permit
  | forbid
  | noMatchingPermit
  | evaluationError
  deriving Repr, DecidableEq

def isForbidRule (facts : DecisionFacts) (r : PolicyRule) : Bool :=
  r.matchesFacts facts && decide (r.effect = .forbid)

def isPermitRule (facts : DecisionFacts) (r : PolicyRule) : Bool :=
  r.matchesFacts facts && decide (r.effect = .permit)

def matchedForbidRules (facts : DecisionFacts) (rules : List PolicyRule) : List PolicyRule :=
  rules.filter (isForbidRule facts)

def matchedPermitRules (facts : DecisionFacts) (rules : List PolicyRule) : List PolicyRule :=
  rules.filter (isPermitRule facts)

def hasForbid (facts : DecisionFacts) (rules : List PolicyRule) : Bool :=
  !(matchedForbidRules facts rules).isEmpty

def hasPermit (facts : DecisionFacts) (rules : List PolicyRule) : Bool :=
  !(matchedPermitRules facts rules).isEmpty

/-- Deterministic deduplicated policy IDs for a rule list. -/
def policyIdsOf (rules : List PolicyRule) : List String :=
  dedup (rules.map (fun r => r.policyId))

/-- Deterministic deduplicated author annotation sets with text. -/
def annotationList (rules : List PolicyRule) : List AuthorAnnotations :=
  dedup ((rules.map (fun r => r.annotations)).filter (fun a => a.hasText))

/-- Cedar deny-overrides-allow decision; evaluation diagnostics fail closed even
alongside a matching permit. -/
def cedarDecision (facts : DecisionFacts) (rules : List PolicyRule) : CedarDecision :=
  match facts.evaluationDiagnostic with
  | some _ => .evaluationError
  | none =>
      if hasForbid facts rules then .forbid
      else if hasPermit facts rules then .permit
      else .noMatchingPermit

theorem cedarDecision_evaluationError_iff (facts : DecisionFacts)
    (rules : List PolicyRule) :
    cedarDecision facts rules = .evaluationError ↔
      facts.evaluationDiagnostic.isSome = true := by
  unfold cedarDecision
  cases h : facts.evaluationDiagnostic with
  | none =>
      by_cases hf : (hasForbid facts rules) = true
      · simp [h, hf]
      · have hf' : (hasForbid facts rules) = false := by
          cases h' : hasForbid facts rules <;> simp_all
        by_cases hp : (hasPermit facts rules) = true
        · simp [h, hf', hp]
        · have hp' : (hasPermit facts rules) = false := by
            cases h' : hasPermit facts rules <;> simp_all
          simp [h, hf', hp']
  | some diagnostic => simp

theorem cedarDecision_forbid_iff (facts : DecisionFacts) (rules : List PolicyRule) :
    cedarDecision facts rules = .forbid ↔
      facts.evaluationDiagnostic = none ∧ hasForbid facts rules = true := by
  unfold cedarDecision
  cases h : facts.evaluationDiagnostic with
  | some diagnostic => simp
  | none =>
      by_cases hf : (hasForbid facts rules) = true
      · simp [h, hf]
      · have hf' : (hasForbid facts rules) = false := by
          cases h' : hasForbid facts rules <;> simp_all
        by_cases hp : (hasPermit facts rules) = true
        · simp [h, hf', hp]
        · have hp' : (hasPermit facts rules) = false := by
            cases h' : hasPermit facts rules <;> simp_all
          simp [h, hf', hp']

theorem cedarDecision_noMatchingPermit_iff (facts : DecisionFacts)
    (rules : List PolicyRule) :
    cedarDecision facts rules = .noMatchingPermit ↔
      facts.evaluationDiagnostic = none ∧ hasForbid facts rules = false ∧
        hasPermit facts rules = false := by
  unfold cedarDecision
  cases h : facts.evaluationDiagnostic with
  | some diagnostic => simp
  | none =>
      by_cases hf : (hasForbid facts rules) = true
      · simp [h, hf]
      · have hf' : (hasForbid facts rules) = false := by
          cases h' : hasForbid facts rules <;> simp_all
        by_cases hp : (hasPermit facts rules) = true
        · simp [h, hf', hp]
        · have hp' : (hasPermit facts rules) = false := by
            cases h' : hasPermit facts rules <;> simp_all
          simp [h, hf', hp']

theorem cedarDecision_permit_iff (facts : DecisionFacts) (rules : List PolicyRule) :
    cedarDecision facts rules = .permit ↔
      facts.evaluationDiagnostic = none ∧ hasForbid facts rules = false ∧
        hasPermit facts rules = true := by
  unfold cedarDecision
  cases h : facts.evaluationDiagnostic with
  | some diagnostic => simp
  | none =>
      by_cases hf : (hasForbid facts rules) = true
      · simp [h, hf]
      · have hf' : (hasForbid facts rules) = false := by
          cases h' : hasForbid facts rules <;> simp_all
        by_cases hp : (hasPermit facts rules) = true
        · simp [h, hf', hp]
        · have hp' : (hasPermit facts rules) = false := by
            cases h' : hasPermit facts rules <;> simp_all
          simp [h, hf', hp']

/-! ## Execute reasons -/

/-- Reasons generated for one execute/Cedar decision. -/
def executeReasons (facts : DecisionFacts) (rules : List PolicyRule) :
    List DecisionReason :=
  match cedarDecision facts rules with
  | .permit => []
  | .forbid =>
      [ mkReason .executeForbid facts
          (policyIdsOf (matchedForbidRules facts rules))
          (annotationList (matchedForbidRules facts rules)) ]
  | .noMatchingPermit =>
      [ mkReason .executeNoMatchingPermit facts [] [] ]
  | .evaluationError =>
      [ mkReason .executeEvaluationDiagnostic facts [] [] ]

/-- Policy feedback rules for an execute decision: forbid rules when denied by
forbid, permit rules when allowed, and none when no permit matched or Cedar
evaluation failed. -/
def executeFeedbackRules (facts : DecisionFacts) (rules : List PolicyRule) :
    List PolicyRule :=
  match cedarDecision facts rules with
  | .permit => matchedPermitRules facts rules
  | .forbid => matchedForbidRules facts rules
  | .noMatchingPermit => []
  | .evaluationError => []

/-- Evaluate one command's Cedar decision into the shared result shape. -/
def evaluateCommand (facts : DecisionFacts) (rules : List PolicyRule) : DecisionResult :=
  let feedback := executeFeedbackRules facts rules
  mkDecisionResult
    (executeReasons facts rules)
    (policyIdsOf feedback)
    (annotationList feedback)

theorem executeReasons_eq_nil_iff_permit (facts : DecisionFacts)
    (rules : List PolicyRule) :
    executeReasons facts rules = [] ↔ cedarDecision facts rules = .permit := by
  unfold executeReasons
  cases h : cedarDecision facts rules <;> simp [h]

theorem executeReasons_nonempty_iff_denied (facts : DecisionFacts)
    (rules : List PolicyRule) :
    executeReasons facts rules ≠ [] ↔ cedarDecision facts rules ≠ .permit := by
  rw [Ne, executeReasons_eq_nil_iff_permit]

theorem executeReasons_of_forbid (facts : DecisionFacts) (rules : List PolicyRule)
    (h : cedarDecision facts rules = .forbid) :
    executeReasons facts rules =
      [ mkReason .executeForbid facts
          (policyIdsOf (matchedForbidRules facts rules))
          (annotationList (matchedForbidRules facts rules)) ] := by
  simp [executeReasons, h]

theorem executeReasons_of_noMatchingPermit (facts : DecisionFacts)
    (rules : List PolicyRule) (h : cedarDecision facts rules = .noMatchingPermit) :
    executeReasons facts rules = [mkReason .executeNoMatchingPermit facts [] []] := by
  simp [executeReasons, h]

theorem executeReasons_of_evaluationError (facts : DecisionFacts)
    (rules : List PolicyRule) (h : cedarDecision facts rules = .evaluationError) :
    executeReasons facts rules =
      [mkReason .executeEvaluationDiagnostic facts [] []] := by
  simp [executeReasons, h]

/-- Every generated execute reason code corresponds to the actual Cedar
decision, and a permit produces no reason. -/
theorem execute_reason_corresponds (facts : DecisionFacts) (rules : List PolicyRule)
    (r : DecisionReason) (hr : r ∈ executeReasons facts rules) :
    (r.code = .executeForbid ∧ cedarDecision facts rules = .forbid) ∨
      (r.code = .executeNoMatchingPermit ∧
        cedarDecision facts rules = .noMatchingPermit) ∨
      (r.code = .executeEvaluationDiagnostic ∧
        cedarDecision facts rules = .evaluationError) := by
  cases h : cedarDecision facts rules with
  | permit =>
      simp [executeReasons, h] at hr
  | forbid =>
      rw [executeReasons_of_forbid facts rules h] at hr
      have hrEq : r =
          mkReason .executeForbid facts
            (policyIdsOf (matchedForbidRules facts rules))
            (annotationList (matchedForbidRules facts rules)) := by
        simpa using hr
      rw [hrEq]
      exact Or.inl ⟨rfl, rfl⟩
  | noMatchingPermit =>
      rw [executeReasons_of_noMatchingPermit facts rules h] at hr
      have hrEq : r = mkReason .executeNoMatchingPermit facts [] [] := by
        simpa using hr
      rw [hrEq]
      exact Or.inr (Or.inl ⟨rfl, rfl⟩)
  | evaluationError =>
      rw [executeReasons_of_evaluationError facts rules h] at hr
      have hrEq : r = mkReason .executeEvaluationDiagnostic facts [] [] := by
        simpa using hr
      rw [hrEq]
      exact Or.inr (Or.inr ⟨rfl, rfl⟩)

theorem evaluateCommand_invariant (facts : DecisionFacts) (rules : List PolicyRule) :
    (evaluateCommand facts rules).WellFormed := by
  unfold evaluateCommand
  exact mkDecisionResult_invariant _ _ _

/-! ## Syntax reasons -/

/-- Whether the syntax action is permitted.  Syntax is forbid-only unless
`requirePermit` is enabled. -/
def syntaxAllowed (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool) : Bool :=
  (!facts.evaluationDiagnostic.isSome) &&
    (!hasForbid facts rules && (!requirePermit || hasPermit facts rules))

/-- Reasons generated for the syntax action. -/
def syntaxReasons (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool) : List DecisionReason :=
  if facts.evaluationDiagnostic.isSome then
    [mkReason .syntaxEvaluationDiagnostic facts [] []]
  else if hasForbid facts rules then
    [mkReason .syntaxForbid facts
      (policyIdsOf (matchedForbidRules facts rules))
      (annotationList (matchedForbidRules facts rules))]
  else if requirePermit && !hasPermit facts rules then
    [mkReason .syntaxNoMatchingPermit facts [] []]
  else []

/-- Policy feedback rules for the syntax action. -/
def syntaxFeedbackRules (facts : DecisionFacts) (rules : List PolicyRule) :
    List PolicyRule :=
  if facts.evaluationDiagnostic.isSome then []
  else if hasForbid facts rules then matchedForbidRules facts rules
  else matchedPermitRules facts rules

/-- Evaluate the syntax action into the shared result shape. -/
def evaluateSyntax (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool := false) : DecisionResult :=
  let feedback := syntaxFeedbackRules facts rules
  mkDecisionResult
    (syntaxReasons facts rules requirePermit)
    (policyIdsOf feedback)
    (annotationList feedback)

theorem evaluateSyntax_invariant (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool) :
    (evaluateSyntax facts rules requirePermit).WellFormed := by
  unfold evaluateSyntax
  exact mkDecisionResult_invariant _ _ _

theorem syntax_diagnostic_reason (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool) (h : facts.evaluationDiagnostic.isSome = true) :
    syntaxReasons facts rules requirePermit =
      [mkReason .syntaxEvaluationDiagnostic facts [] []] := by
  simp [syntaxReasons, h]

theorem syntax_forbid_reason (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool) (hdiag : facts.evaluationDiagnostic.isSome = false)
    (hforbid : hasForbid facts rules = true) :
    syntaxReasons facts rules requirePermit =
      [mkReason .syntaxForbid facts
        (policyIdsOf (matchedForbidRules facts rules))
        (annotationList (matchedForbidRules facts rules))] := by
  simp [syntaxReasons, hdiag, hforbid]

theorem syntax_noMatchingPermit_reason (facts : DecisionFacts)
    (rules : List PolicyRule) (requirePermit : Bool)
    (hdiag : facts.evaluationDiagnostic.isSome = false)
    (hforbid : hasForbid facts rules = false)
    (hreq : requirePermit = true) (hperm : hasPermit facts rules = false) :
    syntaxReasons facts rules requirePermit =
      [mkReason .syntaxNoMatchingPermit facts [] []] := by
  simp [syntaxReasons, hdiag, hforbid, hreq, hperm]

/-- Syntax reasons are empty exactly when the syntax action is allowed. -/
theorem syntaxReasons_eq_nil_iff_allowed (facts : DecisionFacts)
    (rules : List PolicyRule) (requirePermit : Bool) :
    syntaxReasons facts rules requirePermit = [] ↔
      syntaxAllowed facts rules requirePermit = true := by
  unfold syntaxReasons syntaxAllowed
  by_cases hdiag : facts.evaluationDiagnostic.isSome = true
  · simp [hdiag]
  · have hdiag' : facts.evaluationDiagnostic.isSome = false := by
      cases h : facts.evaluationDiagnostic.isSome <;> simp_all
    by_cases hforbid : hasForbid facts rules = true
    · simp [hdiag', hforbid]
    · have hforbid' : hasForbid facts rules = false := by
        cases h : hasForbid facts rules <;> simp_all
      by_cases hreq : requirePermit = true
      · by_cases hperm : hasPermit facts rules = true
        · simp [hdiag', hforbid', hreq, hperm]
        · have hperm' : hasPermit facts rules = false := by
            cases h : hasPermit facts rules <;> simp_all
          simp [hdiag', hforbid', hreq, hperm']
      · have hreq' : requirePermit = false := by
          cases h : requirePermit <;> simp_all
        simp [hdiag', hforbid', hreq']

/-- Every generated syntax reason code corresponds to the actual syntax failure
condition. -/
theorem syntax_reason_corresponds (facts : DecisionFacts) (rules : List PolicyRule)
    (requirePermit : Bool) (r : DecisionReason)
    (hr : r ∈ syntaxReasons facts rules requirePermit) :
    (r.code = .syntaxEvaluationDiagnostic ∧
        facts.evaluationDiagnostic.isSome = true) ∨
      (r.code = .syntaxForbid ∧ facts.evaluationDiagnostic.isSome = false ∧
        hasForbid facts rules = true) ∨
      (r.code = .syntaxNoMatchingPermit ∧
        facts.evaluationDiagnostic.isSome = false ∧
        hasForbid facts rules = false ∧ requirePermit = true ∧
        hasPermit facts rules = false) := by
  unfold syntaxReasons at hr
  by_cases hdiag : facts.evaluationDiagnostic.isSome = true
  · simp [hdiag] at hr
    have hrEq : r = mkReason .syntaxEvaluationDiagnostic facts [] [] := by
      simpa using hr
    rw [hrEq]
    exact Or.inl ⟨rfl, hdiag⟩
  · have hdiag' : facts.evaluationDiagnostic.isSome = false := by
      cases h : facts.evaluationDiagnostic.isSome <;> simp_all
    simp only [hdiag, if_false] at hr
    by_cases hforbid : hasForbid facts rules = true
    · simp [hforbid] at hr
      have hrEq : r =
          mkReason .syntaxForbid facts
            (policyIdsOf (matchedForbidRules facts rules))
            (annotationList (matchedForbidRules facts rules)) := by
        simpa using hr
      rw [hrEq]
      exact Or.inr (Or.inl ⟨rfl, hdiag', hforbid⟩)
    · have hforbid' : hasForbid facts rules = false := by
        cases h : hasForbid facts rules <;> simp_all
      simp only [hforbid, if_false] at hr
      by_cases hreq : requirePermit = true
      · by_cases hperm : hasPermit facts rules = true
        · simp [hreq, hperm] at hr
        · have hperm' : hasPermit facts rules = false := by
            cases h : hasPermit facts rules <;> simp_all
          simp [hreq, hperm'] at hr
          have hrEq : r = mkReason .syntaxNoMatchingPermit facts [] [] := by
            simpa using hr
          rw [hrEq]
          exact Or.inr (Or.inr ⟨rfl, hdiag', hforbid', hreq, hperm'⟩)
      · have hreq' : requirePermit = false := by
          cases h : requirePermit <;> simp_all
        simp [hreq'] at hr

/-! ## Risk threshold reasons -/

/-- Reasons generated for the optional maximum risk threshold. -/
def riskReasons (facts : DecisionFacts) : List DecisionReason :=
  match facts.riskScore, facts.riskThreshold with
  | some score, some max =>
      if decide (max.val < score.val) then
        [mkReason .riskThresholdExceeded facts [] []]
      else []
  | _, _ => []

/-- Whether the risk threshold check passes. -/
def riskAllowed (facts : DecisionFacts) : Bool :=
  match facts.riskScore, facts.riskThreshold with
  | some score, some max => decide (score.val ≤ max.val)
  | _, _ => true

/-- Evaluate the risk threshold check into the shared result shape. -/
def evaluateRisk (facts : DecisionFacts) : DecisionResult :=
  mkDecisionResult (riskReasons facts) [] []

theorem evaluateRisk_invariant (facts : DecisionFacts) :
    (evaluateRisk facts).WellFormed := by
  unfold evaluateRisk
  exact mkDecisionResult_invariant _ _ _

theorem riskReasons_eq_nil_iff_allowed (facts : DecisionFacts) :
    riskReasons facts = [] ↔ riskAllowed facts = true := by
  unfold riskReasons riskAllowed
  cases hscore : facts.riskScore with
  | none => simp
  | some score =>
      cases hmax : facts.riskThreshold with
      | none => simp
      | some max =>
          by_cases h : max.val < score.val
          · have hnot : ¬ score.val ≤ max.val := Nat.not_le.mpr h
            simp [h, hnot]
          · have hle : score.val ≤ max.val := Nat.le_of_not_lt h
            simp [h, hle]

theorem risk_reason_corresponds (facts : DecisionFacts) (r : DecisionReason)
    (hr : r ∈ riskReasons facts) :
    r.code = .riskThresholdExceeded ∧
      ∃ score max, facts.riskScore = some score ∧
        facts.riskThreshold = some max ∧ max.val < score.val := by
  unfold riskReasons at hr
  cases hscore : facts.riskScore with
  | none => simp [hscore] at hr
  | some score =>
      cases hmax : facts.riskThreshold with
      | none => simp [hscore, hmax] at hr
      | some max =>
          by_cases h : max.val < score.val
          · simp [hscore, hmax, h] at hr
            have hrEq : r = mkReason .riskThresholdExceeded facts [] [] := by
              simpa using hr
            rw [hrEq]
            exact ⟨rfl, score, max, rfl, rfl, h⟩
          · simp [hscore, hmax, h] at hr

/-! ## Overall script aggregation (per-command and overall results) -/

structure CommandCheck where
  facts : DecisionFacts
  rules : List PolicyRule

structure ScriptCheck where
  syntaxFacts : DecisionFacts
  syntaxRules : List PolicyRule
  requireSyntaxPermit : Bool := false
  commands : List CommandCheck
  riskFacts : DecisionFacts

structure ScriptDecisionResult where
  syntaxResult : DecisionResult
  commandResults : List DecisionResult
  riskResult : DecisionResult
  overallResult : DecisionResult
  deriving Repr, DecidableEq

/-- Evaluate syntax, every command, and the risk threshold, collecting all
reasons into a normalized per-command-and-overall result. -/
def evaluateScript (input : ScriptCheck) : ScriptDecisionResult :=
  let syntaxRes := evaluateSyntax input.syntaxFacts input.syntaxRules input.requireSyntaxPermit
  let commandRes := input.commands.map (fun c => evaluateCommand c.facts c.rules)
  let riskRes := evaluateRisk input.riskFacts
  let allReasons :=
    syntaxRes.reasons ++ commandRes.flatMap (fun r => r.reasons) ++ riskRes.reasons
  let allPolicyIds :=
    syntaxRes.matchedPolicyIds ++
      commandRes.flatMap (fun r => r.matchedPolicyIds) ++ riskRes.matchedPolicyIds
  let allAnnotations :=
    syntaxRes.annotations ++
      commandRes.flatMap (fun r => r.annotations) ++ riskRes.annotations
  { syntaxResult := syntaxRes,
    commandResults := commandRes,
    riskResult := riskRes,
    overallResult := mkDecisionResult allReasons allPolicyIds allAnnotations }

theorem evaluateScript_overall_invariant (input : ScriptCheck) :
    (evaluateScript input).overallResult.WellFormed := by
  unfold evaluateScript
  exact mkDecisionResult_invariant _ _ _

/-- Overall collected reasons are empty exactly when syntax, each command, and
the risk threshold produced no reasons. -/
theorem evaluateScript_overall_reasons_eq_nil_iff (input : ScriptCheck) :
    (evaluateScript input).overallResult.reasons = [] ↔
      (evaluateScript input).syntaxResult.reasons = [] ∧
      (∀ r ∈ (evaluateScript input).commandResults, r.reasons = []) ∧
      (evaluateScript input).riskResult.reasons = [] := by
  unfold evaluateScript
  simp [mkDecisionResult, normalizeReasons_eq_nil_iff, List.append_eq_nil,
    List.flatMap_eq_nil_iff]

theorem forall_mem_map_allowed_iff_reasons {α : Type} (l : List α)
    (f : α → DecisionResult)
    (hInv : ∀ a ∈ l, (f a).WellFormed) :
    (∀ r ∈ l.map f, r.allowed = true) ↔
      (∀ r ∈ l.map f, r.reasons = []) := by
  constructor
  · intro h r hr
    rw [List.mem_map] at hr
    obtain ⟨a, ha, rfl⟩ := hr
    exact (hInv a ha).mp (h (f a) (List.mem_map.mpr ⟨a, ha, rfl⟩))
  · intro h r hr
    rw [List.mem_map] at hr
    obtain ⟨a, ha, rfl⟩ := hr
    exact (hInv a ha).mpr (h (f a) (List.mem_map.mpr ⟨a, ha, rfl⟩))

/-- The overall decision is allowed exactly when syntax, every per-command
evaluation, and the risk threshold check are allowed. -/
theorem evaluateScript_overall_allowed_iff (input : ScriptCheck) :
    (evaluateScript input).overallResult.allowed = true ↔
      (evaluateScript input).syntaxResult.allowed = true ∧
      (∀ r ∈ (evaluateScript input).commandResults, r.allowed = true) ∧
      (evaluateScript input).riskResult.allowed = true := by
  have hCommandsInv :
      ∀ a ∈ input.commands,
        (evaluateCommand a.facts a.rules).WellFormed := by
    intro a _
    exact evaluateCommand_invariant a.facts a.rules
  have hOverall := evaluateScript_overall_invariant input
  have hSyntax := evaluateSyntax_invariant input.syntaxFacts input.syntaxRules
    input.requireSyntaxPermit
  have hRisk := evaluateRisk_invariant input.riskFacts
  have hCommandsMap :
      (evaluateScript input).commandResults =
        input.commands.map (fun c => evaluateCommand c.facts c.rules) := rfl
  unfold DecisionResult.WellFormed at hOverall hSyntax hRisk
  rw [hOverall]
  rw [evaluateScript_overall_reasons_eq_nil_iff input]
  constructor
  · rintro ⟨hsyntax, hcommands, hrisk⟩
    refine ⟨?_, ?_, ?_⟩
    · exact hSyntax.mpr hsyntax
    · rw [hCommandsMap]
      exact (forall_mem_map_allowed_iff_reasons input.commands
        (fun c => evaluateCommand c.facts c.rules) hCommandsInv).mpr hcommands
    · exact hRisk.mpr hrisk
  · rintro ⟨hsyntax, hcommands, hrisk⟩
    refine ⟨?_, ?_, ?_⟩
    · exact hSyntax.mp hsyntax
    · rw [hCommandsMap] at hcommands ⊢
      exact (forall_mem_map_allowed_iff_reasons input.commands
        (fun c => evaluateCommand c.facts c.rules) hCommandsInv).mp hcommands
    · exact hRisk.mp hrisk

/-- A denied overall result has at least one generated reason. -/
theorem evaluateScript_overall_denied_has_reason (input : ScriptCheck)
    (hDenied : (evaluateScript input).overallResult.allowed = false) :
    (evaluateScript input).overallResult.reasons ≠ [] :=
  mkDecisionResult_denied_has_reason _ _ _ hDenied

/-! ## Author annotations: structural separation from generated fields -/

/-- Attaching author annotations preserves the generated reason code. -/
theorem attachAnnotations_preserves_code (r : DecisionReason)
    (annotations : List AuthorAnnotations) :
    (r.attachAnnotations annotations).code = r.code := rfl

/-- Attaching author annotations preserves structured facts. -/
theorem attachAnnotations_preserves_facts (r : DecisionReason)
    (annotations : List AuthorAnnotations) :
    (r.attachAnnotations annotations).facts = r.facts := rfl

/-- Attaching author annotations preserves the summary derived from facts. -/
theorem attachAnnotations_preserves_summary (r : DecisionReason)
    (annotations : List AuthorAnnotations) :
    (r.attachAnnotations annotations).summary = r.summary := rfl

/-- Attaching author annotations preserves deterministically determined matched
policy IDs. -/
theorem attachAnnotations_preserves_matchedPolicyIds (r : DecisionReason)
    (annotations : List AuthorAnnotations) :
    (r.attachAnnotations annotations).matchedPolicyIds = r.matchedPolicyIds := rfl

/-- Author annotations never erase or replace generated code, facts, summary,
or matched policy IDs. -/
theorem annotations_preserve_generated_reason_core (r : DecisionReason)
    (annotations : List AuthorAnnotations) :
    (r.attachAnnotations annotations).core = r.core := by
  simp [DecisionReason.attachAnnotations, DecisionReason.core]

/-- Rules re-annotated with a given annotation set. -/
def reannotateRules (rules : List PolicyRule) (annotation : AuthorAnnotations) :
    List PolicyRule :=
  rules.map (fun r => r.withAnnotations annotation)

theorem filter_map_reannotate (p : PolicyRule → Bool)
    (annotation : AuthorAnnotations)
    (h : ∀ r : PolicyRule, p (r.withAnnotations annotation) = p r)
    (rules : List PolicyRule) :
    (rules.map (fun r => r.withAnnotations annotation)).filter p =
      (rules.filter p).map (fun r => r.withAnnotations annotation) := by
  induction rules with
  | nil => rfl
  | cons r rs ih =>
      simp only [List.map, List.filter, h r]
      by_cases hp : p r = true
      · simp [hp, ih]
      · have hp' : p r = false := by
          cases h' : p r <;> simp_all
        simp [hp', ih]

theorem matchedForbidRules_reannotate (facts : DecisionFacts)
    (rules : List PolicyRule) (annotation : AuthorAnnotations) :
    matchedForbidRules facts (reannotateRules rules annotation) =
      reannotateRules (matchedForbidRules facts rules) annotation := by
  unfold matchedForbidRules reannotateRules
  apply filter_map_reannotate (isForbidRule facts) annotation
  intro r
  simp [isForbidRule, PolicyRule.withAnnotations]

theorem matchedPermitRules_reannotate (facts : DecisionFacts)
    (rules : List PolicyRule) (annotation : AuthorAnnotations) :
    matchedPermitRules facts (reannotateRules rules annotation) =
      reannotateRules (matchedPermitRules facts rules) annotation := by
  unfold matchedPermitRules reannotateRules
  apply filter_map_reannotate (isPermitRule facts) annotation
  intro r
  simp [isPermitRule, PolicyRule.withAnnotations]

theorem policyIdsOf_reannotate (rules : List PolicyRule)
    (annotation : AuthorAnnotations) :
    policyIdsOf (reannotateRules rules annotation) = policyIdsOf rules := by
  unfold policyIdsOf reannotateRules
  have hmap :
      (rules.map (fun r => r.withAnnotations annotation)).map (fun r => r.policyId) =
        rules.map (fun r => r.policyId) := by
    induction rules with
    | nil => rfl
    | cons r rs ih =>
        simp [PolicyRule.withAnnotations, ih]
  rw [hmap]

theorem matchedForbidPolicyIds_reannotate (facts : DecisionFacts)
    (rules : List PolicyRule) (annotation : AuthorAnnotations) :
    policyIdsOf (matchedForbidRules facts (reannotateRules rules annotation)) =
      policyIdsOf (matchedForbidRules facts rules) := by
  rw [matchedForbidRules_reannotate]
  exact policyIdsOf_reannotate (matchedForbidRules facts rules) annotation

/-- Matched policy IDs are determined from rule IDs and matching, not from
author annotations. -/
theorem matched_policy_ids_annotation_independent (facts : DecisionFacts)
    (rules : List PolicyRule) (annotation : AuthorAnnotations) :
    policyIdsOf (matchedForbidRules facts (reannotateRules rules annotation)) =
      policyIdsOf (matchedForbidRules facts rules) ∧
    policyIdsOf (matchedPermitRules facts (reannotateRules rules annotation)) =
      policyIdsOf (matchedPermitRules facts rules) := by
  constructor
  · exact matchedForbidPolicyIds_reannotate facts rules annotation
  · rw [matchedPermitRules_reannotate]
    exact policyIdsOf_reannotate (matchedPermitRules facts rules) annotation

/-! ## Parser and API errors outside the reason model -/

/-- Outcome wrapper keeping parser/API/schema errors outside the decision-reason
model. -/
abbrev DecisionOutcome := Except AnalysisError DecisionResult

/-- Evaluate a decision when an optional pre-decision parser/API error is
present.  Errors produce `Except.error` and never a policy reason. -/
def decisionOutcome (error? : Option AnalysisError) (reasons : List DecisionReason)
    (matchedPolicyIds : List String := [])
    (annotations : List AuthorAnnotations := []) : DecisionOutcome :=
  match error? with
  | some error => .error error
  | none => .ok (mkDecisionResult reasons matchedPolicyIds annotations)

theorem decisionOutcome_error_is_error (error : AnalysisError)
    (reasons : List DecisionReason) (ids : List String)
    (annotations : List AuthorAnnotations) :
    decisionOutcome (some error) reasons ids annotations = .error error := rfl

theorem decisionOutcome_none_is_wellFormed_decision (reasons : List DecisionReason)
    (ids : List String) (annotations : List AuthorAnnotations) :
    ∃ result : DecisionResult,
      decisionOutcome none reasons ids annotations = .ok result ∧
        result.WellFormed := by
  refine ⟨mkDecisionResult reasons ids annotations, rfl,
    mkDecisionResult_invariant _ _ _⟩

/-- An error outcome carries no decision reasons. -/
theorem error_outcome_has_no_reasons (error : AnalysisError)
    (reasons : List DecisionReason) (ids : List String)
    (annotations : List AuthorAnnotations) :
    decisionOutcome (some error) reasons ids annotations ≠
      .ok (mkDecisionResult reasons ids annotations) := by
  rw [decisionOutcome_error_is_error]
  simp

/-! ## Unknown evidence is a supporting fact unless policy denies it -/

/-- A permit decision produces no reason, regardless of unknown evidence in the
facts. -/
theorem unknown_evidence_permit_has_no_reason (facts : DecisionFacts)
    (rules : List PolicyRule) (hPermit : cedarDecision facts rules = .permit) :
    (evaluateCommand facts rules).reasons = [] ∧
      (evaluateCommand facts rules).allowed = true := by
  have hreasons : executeReasons facts rules = [] :=
    (executeReasons_eq_nil_iff_permit facts rules).mpr hPermit
  unfold evaluateCommand
  simp [hreasons, mkDecisionResult, normalizeReasons, dedup, dedupAux]

/-- A policy forbid decision produces a forbid reason carrying the matched
policy IDs, even when unknown evidence is present. -/
theorem policy_forbid_unknown_has_forbid_reason (facts : DecisionFacts)
    (rules : List PolicyRule) (hForbid : cedarDecision facts rules = .forbid) :
    ∃ r ∈ (evaluateCommand facts rules).reasons,
      r.code = .executeForbid ∧ r.facts = facts := by
  have hreasons : executeReasons facts rules =
      [ mkReason .executeForbid facts
          (policyIdsOf (matchedForbidRules facts rules))
          (annotationList (matchedForbidRules facts rules)) ] :=
    executeReasons_of_forbid facts rules hForbid
  have hmem : mkReason .executeForbid facts
      (policyIdsOf (matchedForbidRules facts rules))
      (annotationList (matchedForbidRules facts rules)) ∈
      (evaluateCommand facts rules).reasons := by
    unfold evaluateCommand
    simp [hreasons, mkDecisionResult, normalizeReasons_mem]
  refine ⟨mkReason .executeForbid facts
      (policyIdsOf (matchedForbidRules facts rules))
      (annotationList (matchedForbidRules facts rules)), hmem, rfl, rfl⟩

/-! ## Executable decision-reason witnesses -/

/-- Concrete `rm` intent with delete-file intent and file-operations tag. -/
def witnessRmIntent : CommandIntent :=
  { program := "rm",
    intents := [.deleteFiles],
    tags := [.FileOperations] }

def witnessRmFacts : DecisionFacts :=
  DecisionFacts.forCommand witnessRmIntent

/-- Concrete `cat` intent with read-file intent and file-operations tag. -/
def witnessCatIntent : CommandIntent :=
  { program := "cat",
    intents := [.readFiles],
    tags := [.FileOperations] }

def witnessCatFacts : DecisionFacts :=
  DecisionFacts.forCommand witnessCatIntent

/-- Facts with unknown evidence (`Effect::Unknown` style supporting context). -/
def witnessUnknownFacts : DecisionFacts :=
  { program := some "curl",
    intents := [.networkSend],
    effects := ["unknown"],
    unknownEvidence := ["unresolved host: example.com"] }

/-- Forbid rule with author annotations (`@reason`/`@explanation`/`@advice`). -/
def witnessRmForbidAnnotated : PolicyRule :=
  { policyId := "no-delete",
    effect := .forbid,
    annotations :=
      { reason := some "Deleting files is blocked",
        explanation := some "Use an approved archive workflow",
        advice := some "Request an exception from the operator" },
    matchesFacts := fun f => f.program == some "rm" }

/-- The same forbid decision without author annotations. -/
def witnessRmForbidPlain : PolicyRule :=
  { policyId := "no-delete",
    effect := .forbid,
    matchesFacts := fun f => f.program == some "rm" }

/-- Permit rule matching `cat` only. -/
def witnessCatPermit : PolicyRule :=
  { policyId := "allow-cat",
    effect := .permit,
    annotations := { reason := some "Read-only inspection is allowed" },
    matchesFacts := fun f => f.program == some "cat" }

/-- Permit rule matching `rm`. -/
def witnessRmPermit : PolicyRule :=
  { policyId := "allow-rm",
    effect := .permit,
    matchesFacts := fun f => f.program == some "rm" }

/-- Permit rule matching `curl`. -/
def witnessCurlPermit : PolicyRule :=
  { policyId := "allow-curl",
    effect := .permit,
    matchesFacts := fun f => f.program == some "curl" }

/-- Policy author rule denying unknown evidence. -/
def witnessDenyUnknown : PolicyRule :=
  { policyId := "deny-unknown",
    effect := .forbid,
    annotations := { reason := some "Unknown effects are forbidden" },
    matchesFacts := fun f => !f.unknownEvidence.isEmpty }

/-- Syntax policy rule denying syntax involving `rm`. -/
def witnessSyntaxForbidRule : PolicyRule :=
  { policyId := "syntax-no-rm",
    effect := .forbid,
    annotations := { reason := some "Shell syntax may not invoke rm" },
    matchesFacts := fun f => f.program == some "rm" }

def witnessForbidAnnotatedResult : DecisionResult :=
  evaluateCommand witnessRmFacts [witnessRmForbidAnnotated]

def witnessForbidPlainResult : DecisionResult :=
  evaluateCommand witnessRmFacts [witnessRmForbidPlain]

def witnessNoPermitResult : DecisionResult :=
  evaluateCommand witnessRmFacts [witnessCatPermit]

def witnessDiagnosticResult : DecisionResult :=
  evaluateCommand
    { witnessRmFacts with
        evaluationDiagnostic := some "missing entity: Abalone::Command::\"rm\"" }
    [witnessRmPermit]

def witnessRiskExceededResult : DecisionResult :=
  evaluateRisk
    { riskScore := some (RiskScore.ofNat 80 (by decide)),
      riskThreshold := some (RiskScore.ofNat 50 (by decide)) }

def witnessRiskBoundaryResult : DecisionResult :=
  evaluateRisk
    { riskScore := some (RiskScore.ofNat 50 (by decide)),
      riskThreshold := some (RiskScore.ofNat 50 (by decide)) }

def witnessSyntaxForbidResult : DecisionResult :=
  evaluateSyntax witnessRmFacts [witnessSyntaxForbidRule] false

def witnessSyntaxNoPermitResult : DecisionResult :=
  evaluateSyntax witnessRmFacts [] true

def witnessUnknownAllowedResult : DecisionResult :=
  evaluateCommand witnessUnknownFacts [witnessCurlPermit]

def witnessUnknownDeniedResult : DecisionResult :=
  evaluateCommand witnessUnknownFacts [witnessCurlPermit, witnessDenyUnknown]

/-- Per-command versus overall aggregation witness: one forbidden command and
one allowed command plus an all-allowed script. -/
def witnessAggregationScript : ScriptCheck :=
  { syntaxFacts := {},
    syntaxRules := [],
    commands :=
      [ { facts := witnessRmFacts,
          rules := [witnessRmForbidAnnotated, witnessCatPermit] },
        { facts := witnessCatFacts,
          rules := [witnessCatPermit] } ],
    riskFacts := {} }

/-- Multiple failures across syntax, commands, and risk threshold. -/
def witnessMultiReasonScript : ScriptCheck :=
  { syntaxFacts := witnessRmFacts,
    syntaxRules := [witnessSyntaxForbidRule],
    requireSyntaxPermit := false,
    commands :=
      [ { facts := witnessRmFacts, rules := [witnessCatPermit] },
        { facts := witnessCatFacts, rules := [witnessCatPermit] },
        { facts := witnessRmFacts,
          rules := [witnessRmForbidAnnotated, witnessCatPermit] } ],
    riskFacts :=
      { riskScore := some (RiskScore.ofNat 80 (by decide)),
        riskThreshold := some (RiskScore.ofNat 50 (by decide)) } }

/-- Two identical denied per-command results that deduplicate in the overall
collected reason list. -/
def witnessDuplicateReasonScript : ScriptCheck :=
  { syntaxFacts := {},
    syntaxRules := [],
    commands :=
      [ { facts := witnessRmFacts,
          rules := [witnessRmForbidAnnotated] },
        { facts := witnessRmFacts,
          rules := [witnessRmForbidAnnotated] } ],
    riskFacts := {} }

/-- Allowed script witness with no reasons. -/
def witnessAllAllowedScript : ScriptCheck :=
  { syntaxFacts := {},
    syntaxRules := [],
    commands :=
      [ { facts := witnessCatFacts, rules := [witnessCatPermit] } ],
    riskFacts :=
      { riskScore := some (RiskScore.ofNat 10 (by decide)),
        riskThreshold := some (RiskScore.ofNat 50 (by decide)) } }

/-- Forbid with annotations: generated code, facts, and policy IDs remain
present; annotations order deterministically by `@reason`, `@explanation`,
`@advice`. -/
theorem forbid_with_annotations_witness :
    witnessForbidAnnotatedResult.allowed = false ∧
      witnessForbidAnnotatedResult.reasons.length = 1 ∧
      witnessForbidAnnotatedResult.reasons.map (fun r => r.code) = [.executeForbid] ∧
      witnessForbidAnnotatedResult.reasons.map (fun r => r.facts.program) = [some "rm"] ∧
      witnessForbidAnnotatedResult.reasons.map (fun r => r.matchedPolicyIds) =
        [["no-delete"]] ∧
      witnessForbidAnnotatedResult.matchedPolicyIds = ["no-delete"] ∧
      witnessForbidAnnotatedResult.reasons.map (fun r => r.explanationTexts) =
        [["Deleting files is blocked", "Use an approved archive workflow",
          "Request an exception from the operator"]] := by decide

/-- Forbid without annotations keeps the same generated core and policy ID;
only author annotations differ. -/
theorem forbid_without_annotations_witness :
    witnessForbidPlainResult.allowed = false ∧
      witnessForbidPlainResult.reasons.map (fun r => r.code) = [.executeForbid] ∧
      witnessForbidPlainResult.reasons.map (fun r => r.explanationTexts) = [[]] ∧
      witnessForbidPlainResult.reasons.map (fun r => r.core) =
        witnessForbidAnnotatedResult.reasons.map (fun r => r.core) ∧
      witnessForbidPlainResult.matchedPolicyIds =
        witnessForbidAnnotatedResult.matchedPolicyIds ∧
      witnessForbidPlainResult.annotations ≠
        witnessForbidAnnotatedResult.annotations := by decide

/-- No matching permit: denied with a no-matching-permit reason and no matched
policy ID. -/
theorem no_matching_permit_witness :
    witnessNoPermitResult.allowed = false ∧
      witnessNoPermitResult.reasons.map (fun r => r.code) =
        [.executeNoMatchingPermit] ∧
      witnessNoPermitResult.reasons.map (fun r => r.facts.program) = [some "rm"] ∧
      witnessNoPermitResult.reasons.map (fun r => r.matchedPolicyIds) = [[]] ∧
      witnessNoPermitResult.matchedPolicyIds = [] := by decide

/-- Cedar evaluation diagnostic fails closed even alongside a matching permit,
producing an evaluation-diagnostic reason carrying the diagnostic fact. -/
theorem cedar_evaluation_diagnostic_witness :
    witnessDiagnosticResult.allowed = false ∧
      witnessDiagnosticResult.reasons.map (fun r => r.code) =
        [.executeEvaluationDiagnostic] ∧
      witnessDiagnosticResult.reasons.map (fun r => r.facts.evaluationDiagnostic) =
        [some "missing entity: Abalone::Command::\"rm\""] ∧
      witnessDiagnosticResult.matchedPolicyIds = [] := by decide

/-- Risk threshold exceeded produces a risk reason; a score exactly at the
threshold is allowed with no reasons. -/
theorem risk_threshold_witness :
    witnessRiskExceededResult.allowed = false ∧
      witnessRiskExceededResult.reasons.map (fun r => r.code) =
        [.riskThresholdExceeded] ∧
      witnessRiskExceededResult.reasons.map (fun r => r.summary) =
        ["risk score 80 exceeds maximum allowed 50"] ∧
      witnessRiskBoundaryResult.allowed = true ∧
      witnessRiskBoundaryResult.reasons = [] := by decide

/-- Syntax policy denial: explicit forbid and required-permit missing permit. -/
theorem syntax_policy_violation_witness :
    witnessSyntaxForbidResult.allowed = false ∧
      witnessSyntaxForbidResult.reasons.map (fun r => r.code) = [.syntaxForbid] ∧
      witnessSyntaxForbidResult.reasons.map (fun r => r.explanationTexts) =
        [["Shell syntax may not invoke rm"]] ∧
      witnessSyntaxNoPermitResult.allowed = false ∧
      witnessSyntaxNoPermitResult.reasons.map (fun r => r.code) =
        [.syntaxNoMatchingPermit] ∧
      witnessSyntaxNoPermitResult.matchedPolicyIds = [] := by decide

/-- Unknown evidence is allowed as supporting fact under a permit, and denied
only when a policy separately forbids it; the denial remains a Cedar forbid
reason, not an unknown-evidence reason code. -/
theorem unknown_evidence_witness :
    witnessUnknownAllowedResult.allowed = true ∧
      witnessUnknownAllowedResult.reasons = [] ∧
      witnessUnknownDeniedResult.allowed = false ∧
      witnessUnknownDeniedResult.reasons.map (fun r => r.code) =
        [.executeForbid] ∧
      witnessUnknownDeniedResult.reasons.map (fun r => r.matchedPolicyIds) =
        [["deny-unknown"]] ∧
      witnessUnknownDeniedResult.reasons.map (fun r => r.facts.unknownEvidence) =
        [["unresolved host: example.com"]] ∧
      witnessUnknownDeniedResult.reasons.map (fun r => r.facts.effects) =
        [["unknown"]] := by decide

/-- Multiple violations across syntax, execute, and risk are collected in
deterministic code-rank order for the overall result while per-command results
stay scoped to their command. -/
theorem multiple_reasons_deterministic_order_witness :
    let out := evaluateScript witnessMultiReasonScript
    out.syntaxResult.allowed = false ∧
      out.commandResults.map (fun r => r.allowed) = [false, true, false] ∧
      out.commandResults.map (fun r => r.reasons.length) = [1, 0, 1] ∧
      out.overallResult.allowed = false ∧
      out.overallResult.reasons.map (fun r => r.code) =
        [.syntaxForbid, .executeForbid, .executeNoMatchingPermit,
          .riskThresholdExceeded] ∧
      out.overallResult.reasons.length = 4 ∧
      out.overallResult.matchedPolicyIds =
        ["syntax-no-rm", "allow-cat", "no-delete"] := by decide

/-- Identical reasons are deduplicated in the overall collection while each
per-command result still retains its own reason. -/
theorem duplicate_reason_dedup_witness :
    let out := evaluateScript witnessDuplicateReasonScript
    out.commandResults.map (fun r => r.reasons.length) = [1, 1] ∧
      out.overallResult.allowed = false ∧
      out.overallResult.reasons.length = 1 ∧
      out.overallResult.reasons.map (fun r => r.code) = [.executeForbid] := by decide

/-- Per-command versus overall aggregation: syntax and risk are allowed, one
command is denied and one allowed, and the overall result contains only the
denied command's reason. -/
theorem per_command_vs_overall_witness :
    let out := evaluateScript witnessAggregationScript
    out.syntaxResult.allowed = true ∧
      out.syntaxResult.reasons = [] ∧
      out.riskResult.allowed = true ∧
      out.riskResult.reasons = [] ∧
      out.commandResults.map (fun r => r.allowed) = [false, true] ∧
      out.commandResults.map (fun r => r.reasons.length) = [1, 0] ∧
      out.overallResult.allowed = false ∧
      out.overallResult.reasons.length = 1 ∧
      out.overallResult.reasons.map (fun r => r.code) = [.executeForbid] ∧
      out.overallResult.matchedPolicyIds = ["no-delete", "allow-cat"] := by decide

/-- Allowed overall script has no reasons. -/
theorem allowed_script_witness :
    let out := evaluateScript witnessAllAllowedScript
    out.overallResult.allowed = true ∧
      out.overallResult.reasons = [] ∧
      out.commandResults.map (fun r => r.allowed) = [true] := by decide

/-- Parser/API errors remain errors outside the reason model. -/
def witnessParseError : AnalysisError :=
  { kind := .parseError, message := "unexpected token near ';'" }

theorem parser_api_error_outside_reasons_witness :
    decisionOutcome (some witnessParseError)
        [mkReason .executeForbid witnessRmFacts [] []] [] [] =
      .error witnessParseError ∧
      (match decisionOutcome (some witnessParseError) [] [] [] with
        | .error e => e = witnessParseError
        | .ok _ => False) := by
  constructor <;> rfl

/-- Non-vacuous consistency witness spanning allow, all denial families,
unknown evidence, and aggregation. -/
theorem decision_reasons_consistency_witness :
    witnessForbidAnnotatedResult.allowed = false ∧
      witnessForbidPlainResult.allowed = false ∧
      witnessNoPermitResult.allowed = false ∧
      witnessDiagnosticResult.allowed = false ∧
      witnessRiskExceededResult.allowed = false ∧
      witnessRiskBoundaryResult.allowed = true ∧
      witnessSyntaxForbidResult.allowed = false ∧
      witnessUnknownAllowedResult.allowed = true ∧
      witnessUnknownDeniedResult.allowed = false ∧
      (evaluateScript witnessAllAllowedScript).overallResult.allowed = true ∧
      (evaluateScript witnessAllAllowedScript).overallResult.reasons = [] ∧
      (evaluateScript witnessMultiReasonScript).overallResult.allowed = false := by
  decide

/-- Every generated code appears in the canonical ordering list. -/
theorem all_reason_codes_complete (code : ReasonCode) : code ∈ allReasonCodes := by
  cases code <;> simp [allReasonCodes]

/-! ## Axiom audit -/

#print axioms mem_dedup
#print axioms nodup_dedup
#print axioms pairwise_dedup
#print axioms normalizeReasons_mem
#print axioms normalizeReasons_nodup
#print axioms normalizeReasons_ordered
#print axioms normalizeReasons_eq_nil_iff
#print axioms mkReason_summary
#print axioms mkDecisionResult_invariant
#print axioms decision_result_denial_has_reason
#print axioms decision_result_allowed_has_no_reasons
#print axioms cedarDecision_evaluationError_iff
#print axioms cedarDecision_forbid_iff
#print axioms cedarDecision_noMatchingPermit_iff
#print axioms cedarDecision_permit_iff
#print axioms execute_reason_corresponds
#print axioms evaluateCommand_invariant
#print axioms syntaxReasons_eq_nil_iff_allowed
#print axioms syntax_reason_corresponds
#print axioms evaluateSyntax_invariant
#print axioms riskReasons_eq_nil_iff_allowed
#print axioms risk_reason_corresponds
#print axioms evaluateRisk_invariant
#print axioms evaluateScript_overall_invariant
#print axioms evaluateScript_overall_reasons_eq_nil_iff
#print axioms evaluateScript_overall_allowed_iff
#print axioms evaluateScript_overall_denied_has_reason
#print axioms annotations_preserve_generated_reason_core
#print axioms attachAnnotations_preserves_code
#print axioms attachAnnotations_preserves_facts
#print axioms attachAnnotations_preserves_summary
#print axioms attachAnnotations_preserves_matchedPolicyIds
#print axioms matched_policy_ids_annotation_independent
#print axioms decisionOutcome_error_is_error
#print axioms decisionOutcome_none_is_wellFormed_decision
#print axioms error_outcome_has_no_reasons
#print axioms unknown_evidence_permit_has_no_reason
#print axioms policy_forbid_unknown_has_forbid_reason
#print axioms all_reason_codes_complete
#print axioms forbid_with_annotations_witness
#print axioms forbid_without_annotations_witness
#print axioms no_matching_permit_witness
#print axioms cedar_evaluation_diagnostic_witness
#print axioms risk_threshold_witness
#print axioms syntax_policy_violation_witness
#print axioms unknown_evidence_witness
#print axioms multiple_reasons_deterministic_order_witness
#print axioms duplicate_reason_dedup_witness
#print axioms per_command_vs_overall_witness
#print axioms allowed_script_witness
#print axioms parser_api_error_outside_reasons_witness
#print axioms decision_reasons_consistency_witness

end AbaloneProofs
