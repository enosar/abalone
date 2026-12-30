/-!
# Bounded shell-complexity scoring

Counts describe parsed syntax, not source length or punctuation in literal text.
The Rust collector caps each count at 99, which preserves all contributions.
Semantic command risk and existing presence penalties are supplied separately.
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

/-- Replaces the old capped multi-command contribution. -/
def commandCharge (c : Counts) : Nat := charge (c.commands - 1) 3 30

/-- The existing first-pipe charge remains in the semantic baseline. -/
def syntaxCharge (c : Counts) : Nat :=
  charge (c.pipes - 1) 3 12 +
  charge c.redirects 3 15 +
  charge c.advancedRedirects 5 15 +
  charge c.expansions 2 12 +
  charge c.substitutions 5 20 +
  charge c.controlFlow 4 20 +
  charge (c.maxNesting - 1) 4 16

/-- Null sink has no device surcharge; unusual devices use 15, shell network
and descriptor pseudo-files use 20. The maximum is charged once per script. -/
inductive Device where
  | ordinary | unusual | indirect
  deriving Repr, DecidableEq

def deviceCharge : Device → Nat
  | .ordinary => 0
  | .unusual => 15
  | .indirect => 20

/-- Existing semantic/structural contributions are never discounted. -/
def score (base : Nat) (c : Counts) (device : Device) : Nat :=
  min (base + commandCharge c + syntaxCharge c + deviceCharge device) 99

/-- The optional threshold is inclusive; a higher score is denied. -/
def allowed (base : Nat) (c : Counts) (device : Device) (threshold : Nat) : Bool :=
  decide (score base c device ≤ threshold)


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

theorem deviceCharge_capped (device : Device) : deviceCharge device ≤ 20 := by
  cases device <;> decide

/-- The abstract device classes are ordered by their surcharge, not by paths. -/
theorem deviceCharge_order :
    deviceCharge .ordinary ≤ deviceCharge .unusual ∧
      deviceCharge .unusual ≤ deviceCharge .indirect := by
  decide

theorem score_capped (base : Nat) (c : Counts) (device : Device) :
    score base c device ≤ 99 :=
  Nat.min_le_right _ _

/-- Complexity cannot discount the existing semantic/presence baseline. -/
theorem score_preserves_baseline (base : Nat) (c : Counts) (device : Device) :
    min base 99 ≤ score base c device := by
  apply min_mono _ (Nat.le_refl 99)
  exact Nat.le_trans
    (Nat.le_trans (Nat.le_add_right base (commandCharge c))
      (Nat.le_add_right (base + commandCharge c) (syntaxCharge c)))
    (Nat.le_add_right (base + commandCharge c + syntaxCharge c) (deviceCharge device))

/-- A single literal command with no counted syntax and an ordinary (including
null-sink) device leaves the baseline exactly unchanged. -/
theorem simple_command_preserves_baseline (base : Nat) :
    score base { commands := 1 } .ordinary = min base 99 := by
  simp [score, commandCharge, syntaxCharge, charge, deviceCharge]

/-- Monotonicity allows the semantic baseline and device surcharge to increase
alongside all eight counters. No path-classification property is assumed. -/
theorem score_monotone {base₁ base₂ : Nat} {a b : Counts} {d e : Device}
    (hbase : base₁ ≤ base₂) (hcounts : Counts.Le a b)
    (hdevice : deviceCharge d ≤ deviceCharge e) :
    score base₁ a d ≤ score base₂ b e :=
  min_mono
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.add_le_add hbase (commandCharge_monotone hcounts))
        (syntaxCharge_monotone hcounts))
      hdevice)
    (Nat.le_refl 99)

theorem score_countwise_monotone (base : Nat) (device : Device)
    {a b : Counts} (h : Counts.Le a b) :
    score base a device ≤ score base b device :=
  score_monotone (Nat.le_refl base) h (Nat.le_refl _)

theorem score_device_monotone (base : Nat) (c : Counts) {d e : Device}
    (h : deviceCharge d ≤ deviceCharge e) :
    score base c d ≤ score base c e := by
  apply min_mono _ (Nat.le_refl 99)
  exact Nat.add_le_add_left h _

/-! ## Inclusive threshold -/

theorem allowed_iff_within_threshold
    (base : Nat) (c : Counts) (device : Device) (threshold : Nat) :
    allowed base c device threshold = true ↔ score base c device ≤ threshold := by
  simp [allowed]

theorem score_at_threshold_allowed
    (base : Nat) (c : Counts) (device : Device) (threshold : Nat)
    (h : score base c device = threshold) :
    allowed base c device threshold = true :=
  decide_eq_true (Nat.le_of_eq h)

theorem score_above_threshold_denied
    (base : Nat) (c : Counts) (device : Device) (threshold : Nat)
    (h : threshold < score base c device) :
    allowed base c device threshold = false :=
  decide_eq_false (Nat.not_le.mpr h)

/-! ## Executable, nonzero witnesses -/

theorem simple_baseline_witness :
    score 2 { commands := 1 } .ordinary = 2 := by decide

theorem redirect_growth_witness :
    score 2 { commands := 1, redirects := 1 } .ordinary = 5 ∧
    score 2 { commands := 1, redirects := 2 } .ordinary = 8 ∧
    score 2 { commands := 1, redirects := 3 } .ordinary = 11 := by decide

theorem expansion_growth_witness :
    score 2 { commands := 1, expansions := 1 } .ordinary = 4 ∧
    score 2 { commands := 1, expansions := 3 } .ordinary = 8 ∧
    score 2 { commands := 1, expansions := 99 } .ordinary = 14 := by decide

theorem substitution_nesting_witness :
    score 2 { commands := 1, substitutions := 1, maxNesting := 1 } .ordinary = 7 ∧
    score 2 { commands := 1, substitutions := 2, maxNesting := 2 } .ordinary = 16 ∧
    score 2 { commands := 1, substitutions := 3, maxNesting := 3 } .ordinary = 25 ∧
    score 2 { commands := 1, substitutions := 99, maxNesting := 99 } .ordinary = 38 := by
  decide

theorem command_charge_saturation_witness :
    commandCharge { commands := 1 } = 0 ∧
    commandCharge { commands := 2 } = 3 ∧
    commandCharge { commands := 10 } = 27 ∧
    commandCharge { commands := 11 } = 30 ∧
    commandCharge { commands := 99 } = 30 ∧
    score 2 { commands := 11 } .ordinary = 32 := by decide

theorem syntax_charge_witness :
    score 2 { commands := 1, pipes := 1 } .ordinary = 2 ∧
    score 2 { commands := 1, pipes := 2 } .ordinary = 5 ∧
    score 2 { commands := 1, advancedRedirects := 1 } .ordinary = 7 ∧
    score 2 { commands := 1, controlFlow := 1 } .ordinary = 6 := by decide

/-- Null and other ordinary destinations share the abstract ordinary class. -/
theorem device_charge_witness :
    deviceCharge .ordinary = 0 ∧
    score 2 { commands := 1 } .ordinary = 2 ∧
    score 2 { commands := 1 } .unusual = 17 ∧
    score 2 { commands := 1 } .indirect = 22 := by decide

theorem saturated_score_witness :
    score 2
      { commands := 99, pipes := 99, redirects := 99, advancedRedirects := 99,
        expansions := 99, substitutions := 99, controlFlow := 99, maxNesting := 99 }
      .ordinary = 99 := by decide

theorem threshold_boundary_witness :
    allowed 2 { commands := 1, redirects := 3 } .ordinary 11 = true ∧
    allowed 2 { commands := 1, redirects := 3 } .ordinary 10 = false := by decide

/-- Under one threshold both a permitted simple command and a denied complex
command exist, ruling out a vacuous always-allow/always-deny specification. -/
theorem consistency_witness :
    allowed 2 { commands := 1 } .ordinary 10 = true ∧
    allowed 2 { commands := 1, redirects := 3 } .ordinary 10 = false ∧
    score 2 { commands := 1 } .ordinary <
      score 2 { commands := 1, redirects := 3 } .ordinary := by decide

#print axioms charge_capped
#print axioms charge_monotone
#print axioms commandCharge_capped
#print axioms commandCharge_monotone
#print axioms syntaxCharge_monotone
#print axioms deviceCharge_capped
#print axioms deviceCharge_order
#print axioms score_capped
#print axioms score_preserves_baseline
#print axioms simple_command_preserves_baseline
#print axioms score_monotone
#print axioms score_countwise_monotone
#print axioms score_device_monotone
#print axioms allowed_iff_within_threshold
#print axioms score_at_threshold_allowed
#print axioms score_above_threshold_denied
#print axioms simple_baseline_witness
#print axioms redirect_growth_witness
#print axioms expansion_growth_witness
#print axioms substitution_nesting_witness
#print axioms command_charge_saturation_witness
#print axioms syntax_charge_witness
#print axioms device_charge_witness
#print axioms saturated_score_witness
#print axioms threshold_boundary_witness
#print axioms consistency_witness
end AbaloneProofs.Complexity
