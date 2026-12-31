import Lean.Elab.Tactic.Omega

/-!
# Five-axis saturating risk accumulation

The five bounded axes remain separate. Their headline score is the upward-rounded
saturating union, computed once with exact integer arithmetic, not a probability.
Rust uses a u64 product (99^5 fits) and divides only once by 99^4.
-/
namespace AbaloneProofs.RiskAxes

inductive Axis where
  | damage | disclosure | uncertainty | targetSensitivity | dangerousComposition
  deriving Repr, DecidableEq

abbrev AxisScore := Fin 100

structure Scores where
  damage : AxisScore := ⟨0, by decide⟩
  disclosure : AxisScore := ⟨0, by decide⟩
  uncertainty : AxisScore := ⟨0, by decide⟩
  targetSensitivity : AxisScore := ⟨0, by decide⟩
  dangerousComposition : AxisScore := ⟨0, by decide⟩
  deriving Repr, DecidableEq

def residualProduct (s : Scores) : Nat :=
  (99 - s.damage.val) * (99 - s.disclosure.val) *
  (99 - s.uncertainty.val) * (99 - s.targetSensitivity.val) *
  (99 - s.dangerousComposition.val)

/-- Ceiling of 99 * (1 - product (1 - axis / 99)). No intermediate rounding. -/
def overall (s : Scores) : Nat := 99 - residualProduct s / 99^4

/-- Contributions within an axis saturate additively before cross-axis merging. -/
def addContribution (score points : Nat) : Nat := min (score + points) 99

/-- Model the applied (rather than merely observed) points used in explanations. -/
def appliedContribution (score points : Nat) : Nat := min points (99 - score)

/-- The configured threshold remains inclusive and does not override Cedar. -/
def allowed (s : Scores) (threshold : Nat) : Bool := decide (overall s ≤ threshold)

/-- Initial static evidence weights. Other existing catalog weights remain an
external baseline; evidence is assigned one primary axis per factor. -/
inductive NewEvidence where
  | unknownEffect | incompleteGraph | unusualDevice | indirectDevice
  | credentialPath | repositoryMetadata | systemConfiguration | filesystemRoot
  deriving Repr, DecidableEq

def NewEvidence.axis : NewEvidence → Axis
  | .unknownEffect | .incompleteGraph => .uncertainty
  | _ => .targetSensitivity

def NewEvidence.points : NewEvidence → Nat
  | .unknownEffect => 15
  | .incompleteGraph => 20
  | .unusualDevice => 15
  | .indirectDevice => 20
  | .credentialPath => 35
  | .repositoryMetadata => 20
  | .systemConfiguration => 25
  | .filesystemRoot => 35

/-! ## Fixed public axis order and bounded inputs -/

def allAxes : List Axis :=
  [.damage, .disclosure, .uncertainty, .targetSensitivity, .dangerousComposition]

def Axis.asString : Axis → String
  | .damage => "damage"
  | .disclosure => "disclosure"
  | .uncertainty => "uncertainty"
  | .targetSensitivity => "target_sensitivity"
  | .dangerousComposition => "dangerous_composition"

def Scores.get (s : Scores) : Axis → AxisScore
  | .damage => s.damage
  | .disclosure => s.disclosure
  | .uncertainty => s.uncertainty
  | .targetSensitivity => s.targetSensitivity
  | .dangerousComposition => s.dangerousComposition

def singleton (axis : Axis) (value : AxisScore) : Scores :=
  match axis with
  | .damage => { damage := value }
  | .disclosure => { disclosure := value }
  | .uncertainty => { uncertainty := value }
  | .targetSensitivity => { targetSensitivity := value }
  | .dangerousComposition => { dangerousComposition := value }

structure Scores.Le (a b : Scores) : Prop where
  damage : a.damage.val ≤ b.damage.val
  disclosure : a.disclosure.val ≤ b.disclosure.val
  uncertainty : a.uncertainty.val ≤ b.uncertainty.val
  targetSensitivity : a.targetSensitivity.val ≤ b.targetSensitivity.val
  dangerousComposition : a.dangerousComposition.val ≤ b.dangerousComposition.val

theorem axis_capped (s : Scores) (axis : Axis) : (s.get axis).val ≤ 99 := by
  have h := (s.get axis).isLt
  omega

theorem overall_bounds (s : Scores) : 0 ≤ overall s ∧ overall s ≤ 99 :=
  ⟨Nat.zero_le _, Nat.sub_le _ _⟩

/-- This also bounds the exact Rust u64 numerator before its only division. -/
theorem residualProduct_capped (s : Scores) : residualProduct s ≤ 99^5 := by
  change (99 - s.damage.val) * (99 - s.disclosure.val) *
    (99 - s.uncertainty.val) * (99 - s.targetSensitivity.val) *
    (99 - s.dangerousComposition.val) ≤ 99 * 99 * 99 * 99 * 99
  exact Nat.mul_le_mul
    (Nat.mul_le_mul
      (Nat.mul_le_mul
        (Nat.mul_le_mul (Nat.sub_le _ _) (Nat.sub_le _ _))
        (Nat.sub_le _ _))
      (Nat.sub_le _ _))
    (Nat.sub_le _ _)

theorem exact_product_fits_u64_witness : 99^5 = 9509900499 ∧ 99^5 < 2^64 := by
  decide

theorem residualProduct_antitone {a b : Scores} (h : Scores.Le a b) :
    residualProduct b ≤ residualProduct a := by
  unfold residualProduct
  exact Nat.mul_le_mul
    (Nat.mul_le_mul
      (Nat.mul_le_mul
        (Nat.mul_le_mul
          (Nat.sub_le_sub_left h.damage 99)
          (Nat.sub_le_sub_left h.disclosure 99))
        (Nat.sub_le_sub_left h.uncertainty 99))
      (Nat.sub_le_sub_left h.targetSensitivity 99))
    (Nat.sub_le_sub_left h.dangerousComposition 99)

/-- Increasing any subset of the five axes cannot decrease the headline. -/
theorem overall_monotone {a b : Scores} (h : Scores.Le a b) :
    overall a ≤ overall b := by
  have hp := residualProduct_antitone h
  unfold overall
  omega

/-- In particular, the upward rounding does not inflate a lone active axis. -/
theorem singleton_exact (axis : Axis) (value : AxisScore) :
    overall (singleton axis value) = value.val := by
  have hp : residualProduct (singleton axis value) = (99 - value.val) * 99^4 := by
    cases axis <;>
      simp [residualProduct, singleton, Nat.pow_succ, Nat.mul_assoc,
        Nat.mul_comm, Nat.mul_left_comm] <;> omega
  rw [overall, hp, Nat.mul_div_cancel _ (by decide)]
  have h := value.isLt
  exact Nat.sub_sub_self (by omega)

theorem singleton_le (s : Scores) (axis : Axis) :
    Scores.Le (singleton axis (s.get axis)) s := by
  cases axis <;> constructor <;> simp [singleton, Scores.get]

theorem axis_le_overall (s : Scores) (axis : Axis) :
    (s.get axis).val ≤ overall s := by
  rw [← singleton_exact axis (s.get axis)]
  exact overall_monotone (singleton_le s axis)

theorem full_axis_forces_full (s : Scores) (axis : Axis)
    (h : (s.get axis).val = 99) : overall s = 99 := by
  have hlo := axis_le_overall s axis
  have hhi := (overall_bounds s).2
  omega

/-- A zero coordinate cancels with one denominator factor, without rounding
the remaining product first. Other positions follow by residual-product order
independence. -/
theorem zero_axis_neutral (s : Scores) (h : s.damage.val = 0) :
    overall s =
      99 - ((99 - s.disclosure.val) * (99 - s.uncertainty.val) *
        (99 - s.targetSensitivity.val) * (99 - s.dangerousComposition.val)) / 99^3 := by
  unfold overall residualProduct
  rw [h]
  simp only [Nat.sub_zero]
  have hp (a b c d : Nat) :
      99 * a * b * c * d = (a * b * c * d) * 99 := by
    simp [Nat.mul_assoc, Nat.mul_comm, Nat.mul_left_comm]
  rw [hp]
  change 99 - (_ * 99) / (99^3 * 99) = _
  rw [Nat.mul_div_mul_right _ _ (by decide)]

/-- This is sufficient for every permutation: the score depends only on the
commutative residual product, never on the order in which axes are visited. -/
theorem overall_eq_of_residualProduct_eq {a b : Scores}
    (h : residualProduct a = residualProduct b) : overall a = overall b := by
  simp only [overall, h]

theorem swap_damage_disclosure (s : Scores) :
    overall { s with damage := s.disclosure, disclosure := s.damage } = overall s := by
  apply overall_eq_of_residualProduct_eq
  simp [residualProduct, Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc]

theorem rotate_axes (s : Scores) :
    overall
      { damage := s.disclosure, disclosure := s.uncertainty,
        uncertainty := s.targetSensitivity, targetSensitivity := s.dangerousComposition,
        dangerousComposition := s.damage } = overall s := by
  apply overall_eq_of_residualProduct_eq
  simp [residualProduct, Nat.mul_comm, Nat.mul_left_comm, Nat.mul_assoc]

/-! ## Explanation accounting within one capped axis -/

theorem addContribution_capped (score points : Nat) :
    addContribution score points ≤ 99 := Nat.min_le_right _ _

theorem appliedContribution_le_observed (score points : Nat) :
    appliedContribution score points ≤ points := Nat.min_le_left _ _

theorem appliedContribution_accounting (score points : Nat) (h : score ≤ 99) :
    score + appliedContribution score points = addContribution score points := by
  unfold appliedContribution addContribution
  omega

theorem capped_observations_apply_zero (points : Nat) :
    appliedContribution 99 points = 0 := by
  simp [appliedContribution]

def accumulate (initial : Nat) : List Nat → Nat
  | [] => initial
  | points :: rest => accumulate (addContribution initial points) rest

def appliedTotal (initial : Nat) : List Nat → Nat
  | [] => 0
  | points :: rest =>
      appliedContribution initial points + appliedTotal (addContribution initial points) rest

/-- With zero initial score, this states exactly that all explained applied
points sum to the final axis; losing command factors can be retained as zeros. -/
theorem appliedTotal_accounting (initial : Nat) (points : List Nat) (h : initial ≤ 99) :
    initial + appliedTotal initial points = accumulate initial points := by
  induction points generalizing initial with
  | nil => simp [appliedTotal, accumulate]
  | cons point rest ih =>
      simp only [appliedTotal, accumulate]
      rw [← ih (addContribution initial point) (addContribution_capped initial point)]
      have hstep := appliedContribution_accounting initial point h
      omega

theorem appliedTotal_from_zero (points : List Nat) :
    appliedTotal 0 points = accumulate 0 points := by
  simpa using appliedTotal_accounting 0 points (by decide)

/-! ## Inclusive threshold and executable consistency witnesses -/

theorem allowed_iff_within_threshold (s : Scores) (threshold : Nat) :
    allowed s threshold = true ↔ overall s ≤ threshold := by
  simp [allowed]

theorem at_threshold_allowed (s : Scores) (threshold : Nat)
    (h : overall s = threshold) : allowed s threshold = true :=
  decide_eq_true (Nat.le_of_eq h)

theorem above_threshold_denied (s : Scores) (threshold : Nat)
    (h : threshold < overall s) : allowed s threshold = false :=
  decide_eq_false (Nat.not_le.mpr h)

theorem zero_witness : overall {} = 0 := by decide

theorem simple_two_witness : overall { damage := ⟨2, by decide⟩ } = 2 := by decide

theorem union_above_max_witness :
    overall { damage := ⟨60, by decide⟩, disclosure := ⟨40, by decide⟩ } = 76 ∧
      60 < overall { damage := ⟨60, by decide⟩, disclosure := ⟨40, by decide⟩ } := by
  decide

theorem all_forty_witness :
    overall
      { damage := ⟨40, by decide⟩,
        disclosure := ⟨40, by decide⟩,
        uncertainty := ⟨40, by decide⟩,
        targetSensitivity := ⟨40, by decide⟩,
        dangerousComposition := ⟨40, by decide⟩ } = 92 := by decide

theorem rounding_boundary_witness :
    overall { damage := ⟨1, by decide⟩, disclosure := ⟨1, by decide⟩ } = 2 := by decide

theorem all_full_witness :
    overall
      { damage := ⟨99, by decide⟩,
        disclosure := ⟨99, by decide⟩,
        uncertainty := ⟨99, by decide⟩,
        targetSensitivity := ⟨99, by decide⟩,
        dangerousComposition := ⟨99, by decide⟩ } = 99 := by decide

theorem permutation_witness :
    overall { damage := ⟨60, by decide⟩, disclosure := ⟨40, by decide⟩ } =
      overall { uncertainty := ⟨40, by decide⟩, dangerousComposition := ⟨60, by decide⟩ } ∧
    overall { uncertainty := ⟨40, by decide⟩, dangerousComposition := ⟨60, by decide⟩ } =
      76 := by decide

theorem threshold_boundary_witness :
    allowed { damage := ⟨60, by decide⟩, disclosure := ⟨40, by decide⟩ } 76 = true ∧
    allowed { damage := ⟨60, by decide⟩, disclosure := ⟨40, by decide⟩ } 75 = false := by
  decide

theorem consistency_witness :
    allowed { damage := ⟨2, by decide⟩ } 60 = true ∧
    allowed { damage := ⟨60, by decide⟩, disclosure := ⟨40, by decide⟩ } 60 = false := by
  decide

theorem applied_points_witness :
    appliedTotal 0 [60, 50, 15] = 99 ∧
    appliedContribution 60 50 = 39 ∧ appliedContribution 99 15 = 0 := by decide

theorem evidence_axis_weight_witness :
    NewEvidence.axis .unknownEffect = .uncertainty ∧
    NewEvidence.points .unknownEffect = 15 ∧
    NewEvidence.axis .incompleteGraph = .uncertainty ∧
    NewEvidence.points .incompleteGraph = 20 ∧
    NewEvidence.axis .unusualDevice = .targetSensitivity ∧
    NewEvidence.points .unusualDevice = 15 ∧
    NewEvidence.axis .indirectDevice = .targetSensitivity ∧
    NewEvidence.points .indirectDevice = 20 ∧
    NewEvidence.axis .credentialPath = .targetSensitivity ∧
    NewEvidence.points .credentialPath = 35 ∧
    NewEvidence.axis .repositoryMetadata = .targetSensitivity ∧
    NewEvidence.points .repositoryMetadata = 20 ∧
    NewEvidence.axis .systemConfiguration = .targetSensitivity ∧
    NewEvidence.points .systemConfiguration = 25 ∧
    NewEvidence.axis .filesystemRoot = .targetSensitivity ∧
    NewEvidence.points .filesystemRoot = 35 := by decide

theorem evidence_bounded (evidence : NewEvidence) :
    0 < evidence.points ∧ evidence.points ≤ 35 := by
  cases evidence <;> decide

theorem fixed_axis_order_witness :
    allAxes.map Axis.asString =
      ["damage", "disclosure", "uncertainty", "target_sensitivity", "dangerous_composition"] := by
  decide

#print axioms axis_capped
#print axioms overall_bounds
#print axioms residualProduct_capped
#print axioms exact_product_fits_u64_witness
#print axioms residualProduct_antitone
#print axioms overall_monotone
#print axioms singleton_exact
#print axioms axis_le_overall
#print axioms full_axis_forces_full
#print axioms zero_axis_neutral
#print axioms overall_eq_of_residualProduct_eq
#print axioms swap_damage_disclosure
#print axioms rotate_axes
#print axioms appliedContribution_accounting
#print axioms appliedTotal_accounting
#print axioms appliedTotal_from_zero
#print axioms allowed_iff_within_threshold
#print axioms at_threshold_allowed
#print axioms above_threshold_denied
#print axioms zero_witness
#print axioms simple_two_witness
#print axioms union_above_max_witness
#print axioms all_forty_witness
#print axioms rounding_boundary_witness
#print axioms all_full_witness
#print axioms permutation_witness
#print axioms threshold_boundary_witness
#print axioms consistency_witness
#print axioms applied_points_witness
#print axioms evidence_axis_weight_witness
#print axioms evidence_bounded
#print axioms fixed_axis_order_witness

end AbaloneProofs.RiskAxes
