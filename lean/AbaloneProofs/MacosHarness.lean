/-!
# Native macOS functional harness contract

This is test tooling, not product execution or a macOS sandbox. VM ownership is
an explicit caller attestation; Darwin/APFS/toolchain checks cannot prove VM
isolation. Native file/metadata assertions are not syscall tracing evidence.
-/
namespace AbaloneProofs.MacosHarness

inductive FixtureKind where
  | runtime | analysisOnly | rejected
  deriving DecidableEq, Repr

structure Prerequisites where
  darwin : Bool
  vmAcknowledged : Bool
  unprivileged : Bool
  apfs : Bool
  toolchainReady : Bool
  profileReady : Bool
  deriving DecidableEq, Repr

def mayExecute (p : Prerequisites) (kind : FixtureKind) (parsed : Bool) : Bool :=
  p.darwin && p.vmAcknowledged && p.unprivileged && p.apfs &&
  p.toolchainReady && p.profileReady && parsed && kind == .runtime

structure FunctionalEvidence where
  exitMatches : Bool
  timedOut : Bool
  outputLimited : Bool
  assertions : List Bool
  deriving DecidableEq, Repr

def functionalPass (e : FunctionalEvidence) : Bool :=
  e.exitMatches && !e.timedOut && !e.outputLimited &&
  !e.assertions.isEmpty && e.assertions.all id

structure ReportEvidence where
  native : Bool
  complete : Bool
  identityMatches : Bool
  staticChecks : Bool
  executions : List FunctionalEvidence
  deriving DecidableEq, Repr

def nativePass (r : ReportEvidence) : Bool :=
  r.native && r.complete && r.identityMatches && r.staticChecks &&
  !r.executions.isEmpty && r.executions.all functionalPass


/-! ## Execution gates

`toolchainReady` abstracts an available CLT SDK/toolchain; `profileReady`
additionally abstracts the selected CLT or full-Xcode profile. These are
validated observations, not proofs of Apple tool behavior or VM ownership.
-/

theorem non_darwin_never_executes (p : Prerequisites) (kind : FixtureKind)
    (parsed : Bool) (h : p.darwin = false) :
    mayExecute p kind parsed = false := by
  simp [mayExecute, h]

theorem missing_vm_ack_never_executes (p : Prerequisites) (kind : FixtureKind)
    (parsed : Bool) (h : p.vmAcknowledged = false) :
    mayExecute p kind parsed = false := by
  simp [mayExecute, h]

theorem root_never_executes (p : Prerequisites) (kind : FixtureKind)
    (parsed : Bool) (h : p.unprivileged = false) :
    mayExecute p kind parsed = false := by
  simp [mayExecute, h]

theorem non_apfs_never_executes (p : Prerequisites) (kind : FixtureKind)
    (parsed : Bool) (h : p.apfs = false) :
    mayExecute p kind parsed = false := by
  simp [mayExecute, h]

theorem missing_sdk_never_executes (p : Prerequisites) (kind : FixtureKind)
    (parsed : Bool) (h : p.toolchainReady = false) :
    mayExecute p kind parsed = false := by
  simp [mayExecute, h]

theorem missing_profile_never_executes (p : Prerequisites) (kind : FixtureKind)
    (parsed : Bool) (h : p.profileReady = false) :
    mayExecute p kind parsed = false := by
  simp [mayExecute, h]

theorem unparsed_never_executes (p : Prerequisites) (kind : FixtureKind) :
    mayExecute p kind false = false := by
  simp [mayExecute]

theorem analysis_only_never_executes (p : Prerequisites) (parsed : Bool) :
    mayExecute p .analysisOnly parsed = false := by
  simp [mayExecute]

theorem rejected_never_executes (p : Prerequisites) (parsed : Bool) :
    mayExecute p .rejected parsed = false := by
  simp [mayExecute]

/-! ## Functional and report evidence

An assertion Boolean records a genuine authored content, output, or metadata
oracle result. In particular, successful exit alone cannot establish a pass.
Fixture identity/completeness and static-check Booleans abstract the offline
verifier's comparison against the current authored corpus; they are not
cryptographic attestations.
-/

theorem functional_pass_requirements (e : FunctionalEvidence) :
    functionalPass e = true ↔
      e.exitMatches = true ∧ e.timedOut = false ∧ e.outputLimited = false ∧
      e.assertions.isEmpty = false ∧ e.assertions.all id = true := by
  simp [functionalPass, Bool.and_eq_true, and_assoc]

theorem wrong_exit_fails (e : FunctionalEvidence) (h : e.exitMatches = false) :
    functionalPass e = false := by
  simp [functionalPass, h]

theorem timeout_fails (e : FunctionalEvidence) (h : e.timedOut = true) :
    functionalPass e = false := by
  simp [functionalPass, h]

theorem output_cap_fails (e : FunctionalEvidence) (h : e.outputLimited = true) :
    functionalPass e = false := by
  simp [functionalPass, h]

theorem empty_assertions_fail (e : FunctionalEvidence) (h : e.assertions = []) :
    functionalPass e = false := by
  simp [functionalPass, h]

theorem failed_assertions_fail (e : FunctionalEvidence)
    (h : e.assertions.all id = false) :
    functionalPass e = false := by
  simp [functionalPass, h]

private theorem all_false_of_member {α : Type} (f : α → Bool)
    (xs : List α) (x : α) (hx : x ∈ xs) (hf : f x = false) :
    xs.all f = false := by
  revert hx
  induction xs with
  | nil =>
    intro hx
    simp at hx
  | cons y ys ih =>
    intro hx
    simp only [List.mem_cons] at hx
    rcases hx with h | h
    · subst y
      simp [hf]
    · simp [ih h]

theorem false_assertion_fails (e : FunctionalEvidence)
    (h : false ∈ e.assertions) :
    functionalPass e = false := by
  apply failed_assertions_fail e
  exact all_false_of_member id e.assertions false h rfl

theorem native_pass_requirements (r : ReportEvidence) :
    nativePass r = true ↔
      r.native = true ∧ r.complete = true ∧ r.identityMatches = true ∧
      r.staticChecks = true ∧ r.executions.isEmpty = false ∧
      r.executions.all functionalPass = true := by
  simp [nativePass, Bool.and_eq_true, and_assoc]

theorem static_only_report_fails (r : ReportEvidence) (h : r.native = false) :
    nativePass r = false := by
  simp [nativePass, h]

theorem incomplete_report_fails (r : ReportEvidence) (h : r.complete = false) :
    nativePass r = false := by
  simp [nativePass, h]

theorem fixture_identity_mismatch_fails (r : ReportEvidence)
    (h : r.identityMatches = false) :
    nativePass r = false := by
  simp [nativePass, h]

theorem missing_static_checks_fail (r : ReportEvidence) (h : r.staticChecks = false) :
    nativePass r = false := by
  simp [nativePass, h]

theorem zero_executions_fail (r : ReportEvidence) (h : r.executions = []) :
    nativePass r = false := by
  simp [nativePass, h]

theorem failing_functional_row_fails (r : ReportEvidence)
    (e : FunctionalEvidence) (hm : e ∈ r.executions)
    (hf : functionalPass e = false) :
    nativePass r = false := by
  have h := all_false_of_member functionalPass r.executions e hm hf
  simp [nativePass, h]

/-! ## Concrete, non-vacuous consistency witnesses

`contentCheckedCopy` represents a bounded file-copy fixture with independently
checked destination bytes and metadata. No byte comparison, shell, or Darwin
syscall implementation is modeled by these Boolean observations.
-/

def guardedVm : Prerequisites := {
  darwin := true, vmAcknowledged := true, unprivileged := true,
  apfs := true, toolchainReady := true, profileReady := true
}

def contentCheckedCopy : FunctionalEvidence := {
  exitMatches := true, timedOut := false, outputLimited := false,
  assertions := [true, true]
}

def checkedNativeReport : ReportEvidence := {
  native := true, complete := true, identityMatches := true,
  staticChecks := true, executions := [contentCheckedCopy]
}

theorem guarded_runtime_witness :
    mayExecute guardedVm .runtime true = true ∧
    functionalPass contentCheckedCopy = true := by
  decide

theorem safe_analysis_only_witness :
    mayExecute guardedVm .analysisOnly true = false ∧
    mayExecute guardedVm .rejected false = false := by
  decide

theorem positive_native_report_witness :
    nativePass checkedNativeReport = true := by
  decide

theorem static_report_rejection_witness :
    nativePass { checkedNativeReport with native := false } = false := by
  decide

/-- Correct exit with wrong destination bytes is a failed oracle, not a pass. -/
theorem wrong_result_bytes_witness :
    functionalPass { contentCheckedCopy with assertions := [false, true] } = false ∧
    nativePass { checkedNativeReport with
      executions := [{ contentCheckedCopy with assertions := [false, true] }] } = false := by
  decide

theorem timeout_witness :
    functionalPass { contentCheckedCopy with timedOut := true } = false ∧
    nativePass { checkedNativeReport with
      executions := [{ contentCheckedCopy with timedOut := true }] } = false := by
  decide

theorem missing_toolchain_witness :
    mayExecute { guardedVm with toolchainReady := false } .runtime true = false ∧
    mayExecute { guardedVm with profileReady := false } .runtime true = false := by
  decide

theorem apfs_gate_witness :
    mayExecute { guardedVm with apfs := false } .runtime true = false := by
  decide

theorem macos_harness_consistency_witness :
    nativePass checkedNativeReport = true ∧
    nativePass { checkedNativeReport with complete := false } = false ∧
    nativePass { checkedNativeReport with identityMatches := false } = false ∧
    nativePass { checkedNativeReport with staticChecks := false } = false ∧
    nativePass { checkedNativeReport with executions := [] } = false ∧
    functionalPass { contentCheckedCopy with assertions := [] } = false ∧
    functionalPass { contentCheckedCopy with exitMatches := false } = false ∧
    functionalPass { contentCheckedCopy with outputLimited := true } = false ∧
    mayExecute { guardedVm with darwin := false } .runtime true = false ∧
    mayExecute { guardedVm with vmAcknowledged := false } .runtime true = false ∧
    mayExecute { guardedVm with unprivileged := false } .runtime true = false ∧
    mayExecute guardedVm .runtime false = false := by
  decide

#print axioms non_darwin_never_executes
#print axioms missing_vm_ack_never_executes
#print axioms root_never_executes
#print axioms non_apfs_never_executes
#print axioms missing_sdk_never_executes
#print axioms missing_profile_never_executes
#print axioms unparsed_never_executes
#print axioms analysis_only_never_executes
#print axioms rejected_never_executes
#print axioms functional_pass_requirements
#print axioms wrong_exit_fails
#print axioms timeout_fails
#print axioms output_cap_fails
#print axioms empty_assertions_fail
#print axioms false_assertion_fails
#print axioms native_pass_requirements
#print axioms static_only_report_fails
#print axioms incomplete_report_fails
#print axioms fixture_identity_mismatch_fails
#print axioms missing_static_checks_fail
#print axioms zero_executions_fail
#print axioms failing_functional_row_fails
#print axioms guarded_runtime_witness
#print axioms safe_analysis_only_witness
#print axioms positive_native_report_witness
#print axioms static_report_rejection_witness
#print axioms wrong_result_bytes_witness
#print axioms timeout_witness
#print axioms missing_toolchain_witness
#print axioms apfs_gate_witness
#print axioms macos_harness_consistency_witness

end AbaloneProofs.MacosHarness
