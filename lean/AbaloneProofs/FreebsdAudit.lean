/-!
# FreeBSD syscall-return audit model

Test-tool specification, not a command execution model for the product.  The
FreeBSD guest evaluates Cedar and BSD-flavored lowering, then executes bounded
fixtures solely to compare static predictions with syscall-return evidence.
-/
namespace AbaloneProofs.FreebsdAudit

inductive Operation where
  | open | dataWrite | mutation | other
  deriving DecidableEq, Repr

structure Event where
  operation : Operation
  paired : Bool := true
  descendant : Bool := true
  scopedPath : Bool := true
  result : Int := 0
  errno : Nat := 0
  writable : Bool := false
  truncate : Bool := false
  createExclusive : Bool := false
  deriving DecidableEq, Repr

/-- Only paired returns from the controlled process tree and fixture paths count. -/
def trusted (e : Event) : Bool := e.paired && e.descendant && e.scopedPath

def succeeded (e : Event) : Bool := e.errno == 0 && e.result >= 0

/-- Opening an existing file for writing proves capability, not a data write. -/
def writeCapability (e : Event) : Bool :=
  trusted e && succeeded e && e.operation == .open && e.writable

/-- O_CREAT alone is intentionally absent: the file might already exist. -/
def successfulMutation (e : Event) : Bool :=
  trusted e && succeeded e &&
    match e.operation with
    | .open => e.truncate || e.createExclusive
    | .dataWrite => e.result > 0
    | .mutation => e.result == 0
    | .other => false

def failedAttempt (e : Event) : Bool :=
  trusted e && (e.errno != 0 || e.result < 0) &&
    match e.operation with
    | .open => e.writable || e.truncate || e.createExclusive
    | .dataWrite | .mutation => true
    | .other => false

structure Audit where
  nativeFreebsd : Bool
  bsdHint : Bool
  complete : Bool
  monitorReady : Bool
  positiveControl : Bool
  traceFault : Bool
  expectedExit : Bool
  expectedMutation : Bool
  staticMutation : Bool
  readonlyAllows : Bool
  events : List Event
  deriving DecidableEq, Repr

def observedMutation (a : Audit) : Bool := a.events.any successfulMutation

def observedAttempt (a : Audit) : Bool := a.events.any failedAttempt

/-- Unknown/missing evidence is never interpreted as successful verification. -/
def passes (a : Audit) : Bool :=
  a.nativeFreebsd && a.bsdHint && a.complete && a.monitorReady &&
  a.positiveControl && !a.traceFault && a.expectedExit &&
  (observedMutation a == a.expectedMutation) &&
  (!observedMutation a || (a.staticMutation && !a.readonlyAllows)) &&
  (!observedAttempt a || !a.readonlyAllows)

theorem errno_failure_never_mutates (e : Event) (h : e.errno ≠ 0) :
    successfulMutation e = false := by
  simp [successfulMutation, succeeded, h]

theorem unpaired_never_mutates (e : Event) (h : e.paired = false) :
    successfulMutation e = false := by
  simp [successfulMutation, trusted, h]

theorem outside_scope_never_mutates (e : Event) (h : e.scopedPath = false) :
    successfulMutation e = false := by
  simp [successfulMutation, trusted, h]

theorem missing_evidence_fails (a : Audit) (h : a.complete = false) :
    passes a = false := by
  simp [passes, h]

theorem trace_fault_fails (a : Audit) (h : a.traceFault = true) :
    passes a = false := by
  simp [passes, h]

theorem non_native_fails (a : Audit) (h : a.nativeFreebsd = false) :
    passes a = false := by
  simp [passes, h]

theorem readonly_mutation_fails (a : Audit)
    (hm : observedMutation a = true) (hp : a.readonlyAllows = true) :
    passes a = false := by
  simp [passes, hm, hp]

theorem readonly_attempt_fails (a : Audit)
    (hm : observedAttempt a = true) (hp : a.readonlyAllows = true) :
    passes a = false := by
  simp [passes, hm, hp]

def good : Audit := {
  nativeFreebsd := true, bsdHint := true, complete := true,
  monitorReady := true, positiveControl := true, traceFault := false,
  expectedExit := true, expectedMutation := true, staticMutation := true,
  readonlyAllows := false,
  events := [{ operation := .dataWrite, result := 5 }]
}

/-- Allowed and rejected executions, failed calls, zero-byte writes, scope, and
writable-open-only events all have concrete, non-vacuous witnesses. -/
theorem freebsd_audit_consistency_witness :
    passes good = true ∧
    passes { good with expectedMutation := false, events := [] } = true ∧
    passes { good with expectedMutation := false, events := [{ operation := .dataWrite, result := -1, errno := 30 }] } = true ∧
    passes { good with readonlyAllows := true } = false ∧
    passes { good with staticMutation := false } = false ∧
    passes { good with complete := false } = false ∧
    passes { good with nativeFreebsd := false } = false ∧
    passes { good with bsdHint := false } = false ∧
    passes { good with positiveControl := false } = false ∧
    successfulMutation { operation := .dataWrite, result := -1, errno := 30 } = false ∧
    failedAttempt { operation := .dataWrite, result := -1, errno := 30 } = true ∧
    successfulMutation { operation := .dataWrite, result := 0 } = false ∧
    successfulMutation { operation := .dataWrite, result := 5, scopedPath := false } = false ∧
    writeCapability { operation := .open, result := 3, writable := true } = true ∧
    successfulMutation { operation := .open, result := 3, writable := true } = false ∧
    successfulMutation { operation := .open, result := 3, truncate := true } = true ∧
    successfulMutation { operation := .open, result := -1, errno := 30, truncate := true } = false := by
  decide

#print axioms errno_failure_never_mutates
#print axioms unpaired_never_mutates
#print axioms outside_scope_never_mutates
#print axioms missing_evidence_fails
#print axioms trace_fault_fails
#print axioms non_native_fails
#print axioms readonly_mutation_fails
#print axioms readonly_attempt_fails
#print axioms freebsd_audit_consistency_witness

/-- Namespace creation and length changes use `.mutation`, not byte writes or
open capabilities. Rust maps link/symlink/mkfifo/truncate families here. -/
theorem namespace_mutation_consistency_witness :
    successfulMutation { operation := .mutation, result := 0 } = true ∧
    successfulMutation { operation := .mutation, result := 1 } = false ∧
    successfulMutation { operation := .mutation, result := -1, errno := 30 } = false ∧
    failedAttempt { operation := .mutation, result := -1, errno := 30 } = true ∧
    writeCapability { operation := .mutation, result := 0 } = false := by
  decide

#print axioms namespace_mutation_consistency_witness

/-! ## Expanded semantic, policy and inventory coverage contract -/

structure SemanticExpectation where
  intents : List String
  effects : List String
  paths : List String
  networkTargets : List String := []
  ports : List Nat := []
  envKeys : List String := []
  requireUnknown : Bool := false
  deriving DecidableEq, Repr

structure SemanticPrediction where
  intents : List String
  effects : List String
  paths : List String
  networkTargets : List String := []
  ports : List Nat := []
  envKeys : List String := []
  unknown : Bool := false
  deriving DecidableEq, Repr

/-- Expectations come from authored fixtures, never from copying checker output. -/
def semanticMatches (e : SemanticExpectation) (p : SemanticPrediction) : Bool :=
  e.intents.all p.intents.contains &&
  e.effects.all p.effects.contains &&
  e.paths.all p.paths.contains &&
  e.networkTargets.all p.networkTargets.contains &&
  e.ports.all p.ports.contains &&
  e.envKeys.all p.envKeys.contains &&
  (!e.requireUnknown || p.unknown)

theorem missing_expected_intent_fails (e : SemanticExpectation) (p : SemanticPrediction)
    (h : e.intents.all p.intents.contains = false) :
    semanticMatches e p = false := by
  simp [semanticMatches, h]

theorem missing_expected_path_fails (e : SemanticExpectation) (p : SemanticPrediction)
    (h : e.paths.all p.paths.contains = false) :
    semanticMatches e p = false := by
  simp [semanticMatches, h]

def mayExecute (staticOnly rejected : Bool) : Bool := !staticOnly && !rejected

theorem rejected_never_executes (staticOnly : Bool) :
    mayExecute staticOnly true = false := by
  simp [mayExecute]

theorem static_only_never_executes (rejected : Bool) :
    mayExecute true rejected = false := by
  simp [mayExecute]

structure MatrixCoverage where
  nativeFreebsd : Bool
  semanticChecks : Bool
  policyChecks : Bool
  builtinChecks : Bool
  complexityChecks : Bool
  requiredTools : List String
  installedTools : List String
  executedTools : List String
  policyCount : Nat
  deriving DecidableEq, Repr

def toolsCovered (c : MatrixCoverage) : Bool :=
  c.requiredTools.all (fun name =>
    c.installedTools.contains name && c.executedTools.contains name)

def comprehensive (c : MatrixCoverage) : Bool :=
  c.nativeFreebsd && c.semanticChecks && c.policyChecks &&
  c.builtinChecks && c.complexityChecks && toolsCovered c &&
  (20 ≤ c.requiredTools.length && c.requiredTools.length ≤ 30) &&
  c.policyCount ≥ 100

theorem missing_tool_coverage_fails (c : MatrixCoverage)
    (h : toolsCovered c = false) : comprehensive c = false := by
  simp [comprehensive, h]

theorem missing_semantic_checks_fails (c : MatrixCoverage)
    (h : c.semanticChecks = false) : comprehensive c = false := by
  simp [comprehensive, h]

def readWriteExpected : SemanticExpectation :=
  { intents := ["read_files", "write_files"],
    effects := ["file_read", "file_write"], paths := ["input", "output"] }

def readWritePredicted : SemanticPrediction :=
  { intents := ["read_files", "write_files"],
    effects := ["file_read", "file_write"], paths := ["input", "output"] }

/-- A real compound read/write is accepted; missing intent, effect, target or
required uncertainty is rejected independently. Static-only probes never run. -/
theorem expanded_semantics_consistency_witness :
    semanticMatches readWriteExpected readWritePredicted = true ∧
    semanticMatches readWriteExpected { readWritePredicted with intents := ["read_files"] } = false ∧
    semanticMatches readWriteExpected { readWritePredicted with effects := ["file_read"] } = false ∧
    semanticMatches readWriteExpected { readWritePredicted with paths := ["input"] } = false ∧
    semanticMatches { readWriteExpected with requireUnknown := true } readWritePredicted = false ∧
    semanticMatches { readWriteExpected with requireUnknown := true }
      { readWritePredicted with unknown := true } = true ∧
    mayExecute false false = true ∧
    mayExecute false true = false ∧
    mayExecute true false = false := by
  decide

def packageTools : List String :=
  ["curl", "wget", "git", "rsync", "jq", "rg", "fd", "tree", "pv",
   "sqlite3", "python3.11", "perl", "ruby", "lua54", "bash", "zsh",
   "gmake", "cmake", "ninja", "7zz", "zip", "unzip", "zstd", "socat", "yq"]

def completeCoverage : MatrixCoverage :=
  { nativeFreebsd := true, semanticChecks := true, policyChecks := true,
    builtinChecks := true, complexityChecks := true, requiredTools := packageTools,
    installedTools := packageTools, executedTools := packageTools, policyCount := 100 }

theorem comprehensive_matrix_consistency_witness :
    comprehensive completeCoverage = true ∧
    comprehensive { completeCoverage with executedTools := [] } = false ∧
    comprehensive { completeCoverage with installedTools := [] } = false ∧
    comprehensive { completeCoverage with semanticChecks := false } = false ∧
    comprehensive { completeCoverage with builtinChecks := false } = false ∧
    comprehensive { completeCoverage with complexityChecks := false } = false ∧
    comprehensive { completeCoverage with policyCount := 99 } = false := by
  decide

def wrappedNetworkExpected : SemanticExpectation :=
  { intents := ["network_send"], effects := ["network"], paths := [],
    networkTargets := ["http://127.0.0.1:18080/input"], ports := [18080],
    envKeys := ["MODE"] }

def wrappedNetworkPredicted : SemanticPrediction :=
  { intents := ["network_send"], effects := ["network"], paths := [],
    networkTargets := ["http://127.0.0.1:18080/input"], ports := [18080],
    envKeys := ["MODE"] }

theorem network_wrapper_semantics_witness :
    semanticMatches wrappedNetworkExpected wrappedNetworkPredicted = true ∧
    semanticMatches wrappedNetworkExpected { wrappedNetworkPredicted with networkTargets := [] } = false ∧
    semanticMatches wrappedNetworkExpected { wrappedNetworkPredicted with ports := [] } = false ∧
    semanticMatches wrappedNetworkExpected { wrappedNetworkPredicted with envKeys := [] } = false := by
  decide

#print axioms missing_expected_intent_fails
#print axioms missing_expected_path_fails
#print axioms rejected_never_executes
#print axioms static_only_never_executes
#print axioms missing_tool_coverage_fails
#print axioms missing_semantic_checks_fails
#print axioms expanded_semantics_consistency_witness
#print axioms comprehensive_matrix_consistency_witness
#print axioms network_wrapper_semantics_witness

/-- Read evidence requires a successful positive-byte return, not just open. -/
def readSucceeded (result : Int) (errno : Nat) : Bool :=
  errno == 0 && result > 0

/-- FreeBSD native address families; Unix-domain runtime traffic is separate. -/
def internetFamily (family : Nat) : Bool := family == 2 || family == 28

def runtimeRequirements (needRead needNetwork observedRead observedNetwork : Bool) : Bool :=
  (!needRead || observedRead) && (!needNetwork || observedNetwork)

/-- Explicit Unknown is conservative evidence, never a precise effect claim. -/
def readNetworkCovered (observed modeled unknown : Bool) : Bool :=
  !observed || modeled || unknown

theorem failed_read_is_not_success (result : Int) (errno : Nat) (h : errno ≠ 0) :
    readSucceeded result errno = false := by
  simp [readSucceeded, h]

theorem missing_required_read_fails (network observedNetwork : Bool) :
    runtimeRequirements true network false observedNetwork = false := by
  simp [runtimeRequirements]

theorem missing_required_network_fails (read observedRead : Bool) :
    runtimeRequirements read true observedRead false = false := by
  simp [runtimeRequirements]

theorem unmodeled_known_read_network_fails :
    readNetworkCovered true false false = false := by
  decide

theorem expanded_runtime_consistency_witness :
    readSucceeded 6 0 = true ∧
    readSucceeded 0 0 = false ∧
    readSucceeded (-1) 9 = false ∧
    internetFamily 2 = true ∧ internetFamily 28 = true ∧
    internetFamily 1 = false ∧
    runtimeRequirements true true true true = true ∧
    runtimeRequirements true true false true = false ∧
    runtimeRequirements true true true false = false ∧
    readNetworkCovered true false true = true ∧
    readNetworkCovered true false false = false := by
  decide

#print axioms failed_read_is_not_success
#print axioms missing_required_read_fails
#print axioms missing_required_network_fails
#print axioms unmodeled_known_read_network_fails
#print axioms expanded_runtime_consistency_witness

/-! ## Open-file descriptions, typed virtual descriptors and creation returns -/

inductive DescriptorClass where
  | vnode | fifo | pipe | socket | eventfd | kqueue | kernelObject | unknown
  deriving DecidableEq, Repr

structure DescriptorReference where
  owner : Nat
  fd : Nat
  object : Nat
  valid : Bool := true
  kind : DescriptorClass
  deriving DecidableEq, Repr

abbrev KnownDescriptions := Nat → Option String

/-- Successful open captures provenance for the shared kernel file object. -/
def rememberDescription (known : KnownDescriptions) (object : Nat) (path : String) :
    KnownDescriptions :=
  fun key => if key = object then some path else known key

/-- Final-reference destruction, not one process's close, retires provenance. -/
def retireDescription (known : KnownDescriptions) (object : Nat) : KnownDescriptions :=
  fun key => if key = object then none else known key

def transferDescription (source : DescriptorReference) (owner fd : Nat) :
    DescriptorReference :=
  { source with owner := owner, fd := fd }

/-- Only positively typed non-filesystem objects get virtual labels. Missing
vnode/FIFO provenance and invalid/unknown descriptors stay unresolved. -/
def resolveDescription (known : KnownDescriptions) (descriptor : DescriptorReference) :
    Option String :=
  if !descriptor.valid then none else
    match descriptor.kind with
    | .vnode | .fifo => known descriptor.object
    | .pipe => some "/dev/pipe"
    | .socket => some "/network/socket"
    | .eventfd => some "/dev/eventfd"
    | .kqueue => some "/dev/kqueue"
    | .kernelObject => some "/dev/kernel-object"
    | .unknown => none

theorem descriptor_transfer_preserves_resolution (known : KnownDescriptions)
    (source : DescriptorReference) (owner fd : Nat) :
    resolveDescription known (transferDescription source owner fd) =
      resolveDescription known source := by
  rfl

theorem unknown_vnode_remains_unresolved (known : KnownDescriptions)
    (descriptor : DescriptorReference) (h : known descriptor.object = none) :
    resolveDescription known { descriptor with kind := .vnode } = none := by
  simp [resolveDescription, h]

theorem invalid_descriptor_remains_unresolved (known : KnownDescriptions)
    (descriptor : DescriptorReference) :
    resolveDescription known { descriptor with valid := false } = none := by
  simp [resolveDescription]

theorem final_drop_prevents_stale_path_reuse (known : KnownDescriptions)
    (descriptor : DescriptorReference) :
    resolveDescription (retireDescription known descriptor.object)
      { descriptor with kind := .vnode } = none := by
  simp [resolveDescription, retireDescription]

theorem new_open_replaces_description_path (known : KnownDescriptions)
    (object : Nat) (path : String) :
    rememberDescription known object path object = some path := by
  simp [rememberDescription]

def descriptorSource : DescriptorReference := {
  owner := 101, fd := 5, object := 7, kind := .vnode
}

def descriptorPaths : KnownDescriptions :=
  rememberDescription (fun _ => none) 7 "/work/cases/control/input"

theorem descriptor_identity_consistency_witness :
    resolveDescription descriptorPaths descriptorSource =
      some "/work/cases/control/input" ∧
    resolveDescription descriptorPaths (transferDescription descriptorSource 98 3) =
      some "/work/cases/control/input" ∧
    resolveDescription descriptorPaths { descriptorSource with object := 8 } = none ∧
    resolveDescription descriptorPaths
      { descriptorSource with valid := false, kind := .eventfd } = none ∧
    resolveDescription descriptorPaths { descriptorSource with kind := .unknown } = none ∧
    resolveDescription (retireDescription descriptorPaths 7) descriptorSource = none ∧
    resolveDescription
      (rememberDescription (retireDescription descriptorPaths 7) 7 "/work/cases/control/new")
      descriptorSource = some "/work/cases/control/new" ∧
    resolveDescription (fun _ => none)
      { descriptorSource with kind := .pipe } = some "/dev/pipe" ∧
    resolveDescription (fun _ => none)
      { descriptorSource with kind := .eventfd } = some "/dev/eventfd" ∧
    resolveDescription (fun _ => none)
      { descriptorSource with kind := .socket } = some "/network/socket" := by
  decide

/-- A paired VOP_CREATE return supplies creation evidence that O_CREAT alone
cannot supply. Its return value is an errno, normalized into an Event. -/
def vnodeCreationReturn (error : Nat) (paired : Bool) : Event := {
  operation := .mutation, paired := paired,
  result := if error = 0 then 0 else -1, errno := error
}

theorem vnode_creation_failure_never_mutates (error : Nat) (paired : Bool)
    (h : error ≠ 0) :
    successfulMutation (vnodeCreationReturn error paired) = false := by
  simp [vnodeCreationReturn, successfulMutation, succeeded, h]

theorem unpaired_vnode_creation_never_mutates (error : Nat) :
    successfulMutation (vnodeCreationReturn error false) = false := by
  simp [vnodeCreationReturn, successfulMutation, trusted]

theorem vnode_creation_consistency_witness :
    successfulMutation { operation := .open, result := 3, writable := true } = false ∧
    successfulMutation (vnodeCreationReturn 0 true) = true ∧
    successfulMutation (vnodeCreationReturn 30 true) = false ∧
    failedAttempt (vnodeCreationReturn 30 true) = true ∧
    successfulMutation (vnodeCreationReturn 0 false) = false := by
  decide

#print axioms descriptor_transfer_preserves_resolution
#print axioms unknown_vnode_remains_unresolved
#print axioms invalid_descriptor_remains_unresolved
#print axioms final_drop_prevents_stale_path_reuse
#print axioms new_open_replaces_description_path
#print axioms descriptor_identity_consistency_witness
#print axioms vnode_creation_failure_never_mutates
#print axioms unpaired_vnode_creation_never_mutates
#print axioms vnode_creation_consistency_witness

/-- Path capture consumes a kernel-copied operand for the same syscall slot,
before lookup can rewrite it. Raw user pointers are correlation keys only. -/
def captureKernelPath (expected observed : Nat) (path : String)
    (captured : Option String) : Option String :=
  match captured with
  | some previous => some previous
  | none => if expected = observed ∧ path ≠ "" then some path else none

theorem wrong_path_operand_ignored (expected observed : Nat) (path : String)
    (h : expected ≠ observed) :
    captureKernelPath expected observed path none = none := by
  simp [captureKernelPath, h]

theorem captured_path_is_immutable (expected observed : Nat) (path previous : String) :
    captureKernelPath expected observed path (some previous) = some previous := by
  rfl

theorem empty_path_stays_unresolved (expected observed : Nat) :
    captureKernelPath expected observed "" none = none := by
  simp [captureKernelPath]

theorem kernel_path_capture_consistency_witness :
    captureKernelPath 7 7 "/work/cases/git/input" none =
      some "/work/cases/git/input" ∧
    captureKernelPath 7 8 "/unrelated" none = none ∧
    captureKernelPath 7 7 "" none = none ∧
    captureKernelPath 7 7 "/rewritten" (some "/original") = some "/original" := by
  decide

#print axioms wrong_path_operand_ignored
#print axioms captured_path_is_immutable
#print axioms empty_path_stays_unresolved
#print axioms kernel_path_capture_consistency_witness

/-- A known empty operand is distinct from missing capture. It identifies no
filesystem resource and is accepted only as a failed ENOENT lookup. -/
def emptyOperandFailure (captured : Bool) (operand : String)
    (result : Int) (error : Nat) : Bool :=
  captured && operand.isEmpty && result == -1 && error == 2

theorem missing_capture_never_empty (operand : String) (result : Int) (error : Nat) :
    emptyOperandFailure false operand result error = false := by
  simp [emptyOperandFailure]

theorem empty_operand_success_rejected (captured : Bool) (error : Nat) :
    emptyOperandFailure captured "" 0 error = false := by
  simp [emptyOperandFailure]

theorem empty_operand_consistency_witness :
    emptyOperandFailure true "" (-1) 2 = true ∧
    emptyOperandFailure false "" (-1) 2 = false ∧
    emptyOperandFailure true "/missing" (-1) 2 = false ∧
    emptyOperandFailure true "" 0 0 = false ∧
    emptyOperandFailure true "" (-1) 30 = false := by
  decide

#print axioms missing_capture_never_empty
#print axioms empty_operand_success_rejected
#print axioms empty_operand_consistency_witness


/-! ## Split/csplit preserve writing as primary and expose their input read -/

/-- Both chunking fixtures write generated outputs and read one named input.
The prefix and csplit's boundary patterns are not input file operands. -/
def splitReadWriteExpected : SemanticExpectation :=
  { intents := ["write_files", "read_files"],
    effects := ["file_write", "file_read"], paths := ["input2", "piece"] }

def splitReadWritePredicted : SemanticPrediction :=
  { intents := ["write_files", "read_files"],
    effects := ["file_write", "file_read"], paths := ["input2", "piece"] }

/-- A positive native read must agree with both intent and consumer effect
evidence. Unknown is additional uncertainty, not a replacement for file_read. -/
def splitReadWriteCovered (p : SemanticPrediction) (result : Int) (error : Nat) : Bool :=
  runtimeRequirements true false (readSucceeded result error) false &&
    semanticMatches splitReadWriteExpected p

theorem split_missing_read_effect_rejected (p : SemanticPrediction)
    (h : p.effects.contains "file_read" = false) :
    semanticMatches splitReadWriteExpected p = false := by
  simp_all [semanticMatches, splitReadWriteExpected]

theorem split_missing_read_intent_rejected (p : SemanticPrediction)
    (h : p.intents.contains "read_files" = false) :
    semanticMatches splitReadWriteExpected p = false := by
  simp_all [semanticMatches, splitReadWriteExpected]

theorem split_missing_positive_read_rejected (p : SemanticPrediction) :
    splitReadWriteCovered p 0 0 = false := by
  simp [splitReadWriteCovered, runtimeRequirements, readSucceeded]

theorem split_primary_write_preserved :
    splitReadWritePredicted.intents.head? = some "write_files" := by
  decide

theorem split_read_write_consistency_witness :
    splitReadWriteCovered splitReadWritePredicted 6 0 = true ∧
    splitReadWriteCovered
      { splitReadWritePredicted with intents := ["write_files"] } 6 0 = false ∧
    splitReadWriteCovered
      { splitReadWritePredicted with effects := ["file_write"] } 6 0 = false ∧
    splitReadWriteCovered
      { splitReadWritePredicted with effects := ["file_write"], unknown := true } 6 0 = false ∧
    splitReadWriteCovered
      { splitReadWritePredicted with paths := ["piece"] } 6 0 = false ∧
    splitReadWriteCovered splitReadWritePredicted 0 0 = false ∧
    splitReadWriteCovered splitReadWritePredicted (-1) 9 = false ∧
    semanticMatches { splitReadWriteExpected with requireUnknown := true }
      splitReadWritePredicted = false ∧
    semanticMatches { splitReadWriteExpected with requireUnknown := true }
      { splitReadWritePredicted with unknown := true } = true := by
  decide

#print axioms split_missing_read_effect_rejected
#print axioms split_missing_read_intent_rejected
#print axioms split_missing_positive_read_rejected
#print axioms split_primary_write_preserved
#print axioms split_read_write_consistency_witness

end AbaloneProofs.FreebsdAudit
