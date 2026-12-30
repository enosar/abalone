/-!
# DangerousComposition count-charge component

Counts describe parsed syntax, not source length or punctuation in literal text.
The Rust collector caps each count at 99, which preserves all contributions.
All charges here belong only to DangerousComposition. Target sensitivity and
the cross-axis headline are specified separately by RiskAxes, not added here.
-/
namespace AbaloneProofs.Complexity

structure Counts where
  commands : Nat := 0
  pipes : Nat := 0
  redirects : Nat := 0
  advancedRedirects : Nat := 0
  expansions : Nat := 0
  substitutions : Nat := 0
  controlFlow : Nat := 0
  maxNesting : Nat := 0
  deriving Repr, DecidableEq

/-- Multiply only after clamping in Rust, avoiding input-size overflow. -/
def charge (count weight cap : Nat) : Nat := min (count * weight) cap

/-- Additional commands contribute to DangerousComposition, capped at 30. -/
def commandCharge (c : Counts) : Nat := charge (c.commands - 1) 3 30

/-- The existing first-pipe presence charge is supplied on this same axis. -/
def syntaxCharge (c : Counts) : Nat :=
  charge (c.pipes - 1) 3 12 +
  charge c.redirects 3 15 +
  charge c.advancedRedirects 5 15 +
  charge c.expansions 2 12 +
  charge c.substitutions 5 20 +
  charge c.controlFlow 4 20 +
  charge (c.maxNesting - 1) 4 16

/-- The bounded DangerousComposition subtotal after adding supplied presence
contributions. This is one axis component, never the overall risk score. -/
def component (presence : Nat) (c : Counts) : Nat :=
  min (presence + commandCharge c + syntaxCharge c) 99


/-! ## Bounds and monotonicity -/

/-- Coordinatewise order includes every syntax counter, including depth. -/
structure Counts.Le (a b : Counts) : Prop where
  commands : a.commands ≤ b.commands
  pipes : a.pipes ≤ b.pipes
  redirects : a.redirects ≤ b.redirects
  advancedRedirects : a.advancedRedirects ≤ b.advancedRedirects
  expansions : a.expansions ≤ b.expansions
  substitutions : a.substitutions ≤ b.substitutions
  controlFlow : a.controlFlow ≤ b.controlFlow
  maxNesting : a.maxNesting ≤ b.maxNesting

private theorem min_mono {a b c d : Nat} (hab : a ≤ b) (hcd : c ≤ d) :
    min a c ≤ min b d :=
  Nat.le_min_of_le_of_le
    (Nat.le_trans (Nat.min_le_left a c) hab)
    (Nat.le_trans (Nat.min_le_right a c) hcd)

/-- Saturating a weighted count never exceeds the specified cap. -/
theorem charge_capped (count weight cap : Nat) : charge count weight cap ≤ cap :=
  Nat.min_le_right _ _

/-- Raising a count cannot decrease its charge, even after saturation. -/
theorem charge_monotone {a b : Nat} (weight cap : Nat) (h : a ≤ b) :
    charge a weight cap ≤ charge b weight cap :=
  min_mono (Nat.mul_le_mul_right weight h) (Nat.le_refl cap)

theorem commandCharge_capped (c : Counts) : commandCharge c ≤ 30 :=
  charge_capped _ _ _

theorem commandCharge_monotone {a b : Counts} (h : Counts.Le a b) :
    commandCharge a ≤ commandCharge b :=
  charge_monotone 3 30 (Nat.sub_le_sub_right h.commands 1)

/-- Each summand is monotone; the first-pipe/depth allowances use saturating
natural subtraction and therefore remain monotone at zero and one. -/
theorem syntaxCharge_monotone {a b : Counts} (h : Counts.Le a b) :
    syntaxCharge a ≤ syntaxCharge b := by
  unfold syntaxCharge
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add
          (Nat.add_le_add
            (Nat.add_le_add
              (charge_monotone 3 12 (Nat.sub_le_sub_right h.pipes 1))
              (charge_monotone 3 15 h.redirects))
            (charge_monotone 5 15 h.advancedRedirects))
          (charge_monotone 2 12 h.expansions))
        (charge_monotone 5 20 h.substitutions))
      (charge_monotone 4 20 h.controlFlow))
    (charge_monotone 4 16 (Nat.sub_le_sub_right h.maxNesting 1))

theorem component_capped (presence : Nat) (c : Counts) :
    component presence c ≤ 99 :=
  Nat.min_le_right _ _

/-- Count charges never discount the supplied DangerousComposition presence. -/
theorem component_preserves_presence (presence : Nat) (c : Counts) :
    min presence 99 ≤ component presence c := by
  apply min_mono _ (Nat.le_refl 99)
  exact Nat.le_trans
    (Nat.le_add_right presence (commandCharge c))
    (Nat.le_add_right (presence + commandCharge c) (syntaxCharge c))

theorem simple_command_preserves_presence (presence : Nat) :
    component presence { commands := 1 } = min presence 99 := by
  simp [component, commandCharge, syntaxCharge, charge]

/-- Both presence and syntax counters increase only this component. -/
theorem component_monotone {presence₁ presence₂ : Nat} {a b : Counts}
    (hpresence : presence₁ ≤ presence₂) (hcounts : Counts.Le a b) :
    component presence₁ a ≤ component presence₂ b :=
  min_mono
    (Nat.add_le_add
      (Nat.add_le_add hpresence (commandCharge_monotone hcounts))
      (syntaxCharge_monotone hcounts))
    (Nat.le_refl 99)

theorem component_countwise_monotone (presence : Nat)
    {a b : Counts} (h : Counts.Le a b) :
    component presence a ≤ component presence b :=
  component_monotone (Nat.le_refl presence) h

/-! ## Executable count-charge witnesses (not overall command scores) -/

theorem simple_component_witness :
    component 0 { commands := 1 } = 0 ∧
    component 2 { commands := 1 } = 2 := by decide

theorem redirect_growth_witness :
    component 0 { commands := 1, redirects := 1 } = 3 ∧
    component 0 { commands := 1, redirects := 2 } = 6 ∧
    component 0 { commands := 1, redirects := 3 } = 9 := by decide

theorem expansion_growth_witness :
    component 0 { commands := 1, expansions := 1 } = 2 ∧
    component 0 { commands := 1, expansions := 3 } = 6 ∧
    component 0 { commands := 1, expansions := 99 } = 12 := by decide

theorem substitution_nesting_witness :
    component 0 { commands := 1, substitutions := 1, maxNesting := 1 } = 5 ∧
    component 0 { commands := 1, substitutions := 2, maxNesting := 2 } = 14 ∧
    component 0 { commands := 1, substitutions := 3, maxNesting := 3 } = 23 ∧
    component 0 { commands := 1, substitutions := 99, maxNesting := 99 } = 36 := by
  decide

theorem command_charge_saturation_witness :
    commandCharge { commands := 1 } = 0 ∧
    commandCharge { commands := 2 } = 3 ∧
    commandCharge { commands := 10 } = 27 ∧
    commandCharge { commands := 11 } = 30 ∧
    commandCharge { commands := 99 } = 30 ∧
    component 0 { commands := 11 } = 30 := by decide

theorem syntax_charge_witness :
    component 0 { commands := 1, pipes := 1 } = 0 ∧
    component 0 { commands := 1, pipes := 2 } = 3 ∧
    component 0 { commands := 1, advancedRedirects := 1 } = 5 ∧
    component 0 { commands := 1, controlFlow := 1 } = 4 := by decide

theorem saturated_component_witness :
    component 0
      { commands := 99, pipes := 99, redirects := 99, advancedRedirects := 99,
        expansions := 99, substitutions := 99, controlFlow := 99, maxNesting := 99 } =
      99 := by decide

#print axioms charge_capped
#print axioms charge_monotone
#print axioms commandCharge_capped
#print axioms commandCharge_monotone
#print axioms syntaxCharge_monotone
#print axioms component_capped
#print axioms component_preserves_presence
#print axioms simple_command_preserves_presence
#print axioms component_monotone
#print axioms component_countwise_monotone
#print axioms simple_component_witness
#print axioms redirect_growth_witness
#print axioms expansion_growth_witness
#print axioms substitution_nesting_witness
#print axioms command_charge_saturation_witness
#print axioms syntax_charge_witness
#print axioms saturated_component_witness
end AbaloneProofs.Complexity
