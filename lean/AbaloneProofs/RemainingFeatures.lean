import AbaloneProofs.CanonicalFlow

/-!
# Builtin/stream, network request, and history repetition models (#8/#9/#11/#12/#13)

Abstract executable specification models paired with Rust tests. They are not
mechanically extracted from Rust; mapping and limitations live in
`lean/README.md`.
-/

namespace AbaloneProofs.RemainingFeatures

open AbaloneProofs.CanonicalFlow

/-! ## Builtin/stream and execution-sink model (#8/#9) -/

inductive BuiltinKind where
  | echo
  | printf
  | cat
  | tee
  | base64Decode
  | base64Encode
  | exec
  | eval
  | shellInterpreter
  deriving Repr, DecidableEq

/-- Abstract source category for a builtin-produced stream. -/
inductive DataSource where
  | literal
  | file (path : String)
  | stdin
  | substitution
  | priorFile (path : String)
  deriving Repr, DecidableEq

/-- Abstract semantic edge record for builtin/stream lowering. -/
structure SemanticEdge where
  operation : Operation
  source : DataSource
  target : DataSource
  program : String
  deriving Repr, DecidableEq

/-- Builtin stream lowering facts: producers emit stream transfers; stream/file
commands preserve dataflow; decoders/encoders are transformations, not
execution; only explicit execution sinks emit `execute`. -/
def builtinEdges : BuiltinKind → DataSource → List SemanticEdge
  | .echo, src => [{ operation := .streamTransfer, source := src, target := .stdin, program := "echo" }]
  | .printf, src => [{ operation := .streamTransfer, source := src, target := .stdin, program := "printf" }]
  | .cat, src => [{ operation := .streamTransfer, source := src, target := .stdin, program := "cat" }]
  | .tee, src => [
      { operation := .streamTransfer, source := src, target := .stdin, program := "tee" },
      { operation := .write, source := .stdin, target := .file "out", program := "tee" }
    ]
  | .base64Decode, src => [{ operation := .decode, source := src, target := .stdin, program := "base64" }]
  | .base64Encode, src => [{ operation := .encode, source := src, target := .stdin, program := "base64" }]
  | .exec, src => [{ operation := .execute, source := src, target := .stdin, program := "exec" }]
  | .eval, src => [{ operation := .execute, source := src, target := .stdin, program := "eval" }]
  | .shellInterpreter, src => [{ operation := .execute, source := src, target := .stdin, program := "sh" }]

def edgeHasProgram (edges : List SemanticEdge) (program : String) : Bool :=
  edges.any (fun e => e.program == program)

def graphHasOperation (edges : List SemanticEdge) (op : Operation) : Bool :=
  edges.any (fun e => e.operation == op)

def builtinExecutes (b : BuiltinKind) (src : DataSource) : Bool :=
  graphHasOperation (builtinEdges b src) .execute

/-- Every builtin model preserves provenance: emitted program equals the builtin
that produced the fact. -/
theorem builtin_edges_preserve_program (b : BuiltinKind) (src : DataSource) :
    match b with
    | .echo => edgeHasProgram (builtinEdges b src) "echo" = true
    | .printf => edgeHasProgram (builtinEdges b src) "printf" = true
    | .cat => edgeHasProgram (builtinEdges b src) "cat" = true
    | .tee => edgeHasProgram (builtinEdges b src) "tee" = true
    | .base64Decode => edgeHasProgram (builtinEdges b src) "base64" = true
    | .base64Encode => edgeHasProgram (builtinEdges b src) "base64" = true
    | .exec => edgeHasProgram (builtinEdges b src) "exec" = true
    | .eval => edgeHasProgram (builtinEdges b src) "eval" = true
    | .shellInterpreter => edgeHasProgram (builtinEdges b src) "sh" = true := by
  cases b <;> rfl

/-- Decode/encode-only builtins never infer execution; explicit execution sinks do. -/
theorem stream_and_decode_do_not_execute :
    builtinExecutes .echo .literal = false ∧
    builtinExecutes .cat .literal = false ∧
    builtinExecutes .tee .literal = false ∧
    builtinExecutes .base64Decode .literal = false ∧
    builtinExecutes .base64Encode .literal = false ∧
    builtinExecutes .exec .literal = true ∧
    builtinExecutes .eval .literal = true ∧
    builtinExecutes .shellInterpreter .literal = true := by
  decide

/-- The two target base64 forms share the same read → decode → write projection
(input identity, ordered transformations, output access, completeness) while
retaining distinct program/operator provenance on their original edges. -/
def directDecodeEdges : List SemanticEdge :=
  [ { operation := .read, source := .file "in", target := .stdin, program := "base64" },
    { operation := .decode, source := .stdin, target := .stdin, program := "base64" },
    { operation := .write, source := .stdin, target := .file "out", program := "base64" } ]

def substitutionDecodeEdges : List SemanticEdge :=
  [ { operation := .read, source := .file "in", target := .stdin, program := "base64" },
    { operation := .decode, source := .stdin, target := .stdin, program := "base64" },
    { operation := .streamTransfer, source := .substitution, target := .stdin, program := "echo" },
    { operation := .streamTransfer, source := .stdin, target := .stdin, program := "tee" },
    { operation := .write, source := .stdin, target := .file "output", program := "tee" } ]

def projectionTransforms (edges : List SemanticEdge) : List Operation :=
  edges.filterMap (fun e =>
    if e.operation == .decode || e.operation == .encode then some e.operation else none)

def projectionInput (edges : List SemanticEdge) : Option String :=
  edges.findSome? (fun e =>
    match e.operation, e.source with
    | .read, .file path => some path
    | _, _ => none)

theorem base64_projection_equivalence_witness :
    projectionInput directDecodeEdges = projectionInput substitutionDecodeEdges ∧
    projectionTransforms directDecodeEdges = projectionTransforms substitutionDecodeEdges ∧
    projectionTransforms directDecodeEdges = [.decode] ∧
    graphHasOperation directDecodeEdges .execute = false ∧
    graphHasOperation substitutionDecodeEdges .execute = false ∧
    directDecodeEdges.map (fun e => e.program) ≠ substitutionDecodeEdges.map (fun e => e.program) := by
  decide

/-- Literal same-script write followed by shell execution exposes a write edge
to the script and an execute edge from the same file-state endpoint. -/
def sameScriptWriteThenExecEdges : List SemanticEdge :=
  [ { operation := .read, source := .file "blob", target := .stdin, program := "base64" },
    { operation := .decode, source := .stdin, target := .stdin, program := "base64" },
    { operation := .write, source := .stdin, target := .file "script", program := "base64" },
    { operation := .read, source := .file "script", target := .stdin, program := "sh" },
    { operation := .execute, source := .stdin, target := .stdin, program := "sh" } ]

def hasWriteTo (edges : List SemanticEdge) (path : String) : Bool :=
  edges.any (fun e => e.operation == .write && e.target == .file path && e.source != .file "blob")

def hasExecutionEdge (edges : List SemanticEdge) : Bool :=
  edges.any (fun e => e.operation == .execute)

theorem same_script_write_then_execute_witness :
    hasWriteTo sameScriptWriteThenExecEdges "script" = true ∧
    sameScriptWriteThenExecEdges.any (fun e => e.operation == .read && e.source == .file "script") = true ∧
    hasExecutionEdge sameScriptWriteThenExecEdges = true := by
  decide

/-! ## Network request direction, payload, length, and occurrence model (#11) -/

inductive NetDirection where
  | send
  | receive
  | bidirectional
  | listen
  | resolve
  deriving Repr, DecidableEq

inductive PayloadCategory where
  | urlQuery
  | header
  | cookie
  | auth
  | body
  | form
  | file
  | stdin
  | config
  deriving Repr, DecidableEq

structure NetRequest where
  program : String
  host : String
  method : String
  direction : NetDirection
  payloads : List PayloadCategory
  urlBytes : Option Nat
  unresolved : Bool
  deriving Repr, DecidableEq

/-- Signature ignores wrapper spelling and payloads, matching #13 definition. -/
abbrev RequestSignature := String × String × String × NetDirection

def requestSignature (r : NetRequest) : RequestSignature :=
  (r.program, r.host, r.method, r.direction)

def primaryDirection (method : String) (payloads : List PayloadCategory) : NetDirection :=
  if method == "GET" || method == "HEAD" then
    .receive
  else if method == "QUERY" then
    .resolve
  else if method == "SSH" || method == "STREAM" then
    .bidirectional
  else if (payloads.any (fun p => p == .body || p == .form || p == .file || p == .stdin)) then
    .send
  else
    .receive

/-- Literal URL byte length is retained only for static requests. -/
def literalUrlLength (rawDynamic : Bool) (rawBytes : Nat) : Option Nat :=
  if rawDynamic then none else some rawBytes

def withinLengthCap (cap : Nat) (r : NetRequest) : Bool :=
  match r.urlBytes with
  | some length => length <= cap
  | none => false

/-- No request occurrence is fabricated for dynamic/unresolved hosts. -/
def concreteSignature? (r : NetRequest) : Option RequestSignature :=
  if r.unresolved || r.host.isEmpty then none else some (requestSignature r)

def orderedHosts (requests : List NetRequest) : List String :=
  requests.map (fun r => r.host)

theorem network_request_invariants_witness :
    primaryDirection "GET" [] = .receive ∧
    primaryDirection "POST" [.body, .file] = .send ∧
    literalUrlLength true 0 = none ∧
    literalUrlLength false 40 = some 40 ∧
    withinLengthCap 40 ⟨"curl", "example.com", "GET", .receive, [], some 40, false⟩ = true ∧
    withinLengthCap 40 ⟨"curl", "example.com", "GET", .receive, [], some 41, false⟩ = false ∧
    concreteSignature? ⟨"curl", "", "GET", .receive, [], none, true⟩ = none ∧
    orderedHosts
      [ ⟨"curl", "a.example", "GET", .receive, [], some 10, false⟩,
        ⟨"curl", "b.example", "GET", .receive, [], some 11, false⟩,
        ⟨"curl", "a.example", "GET", .receive, [], some 12, false⟩ ] =
      ["a.example", "b.example", "a.example"] := by
  decide

/-- Wrapper-normalized signature equality depends on canonical program, host,
method, and primary direction only. -/
theorem wrapper_signature_equivalence :
    requestSignature ⟨"curl", "example.com", "GET", .receive, [], some 1, false⟩ =
    requestSignature ⟨"curl", "example.com", "GET", .receive, [.header], some 2, false⟩ := by
  rfl

/-! ## Symbolic prior-command state and cross-command facts (#12) -/

inductive Provenance where
  | downloaded
  | decoded
  | encoded
  | fromFile
  | generatedByCommand
  | fromStdin
  | fromNetwork
  | writtenByPriorCommand
  | unknown
  deriving Repr, DecidableEq

structure PathState where
  path : String
  provenance : List Provenance
  untrustedPrior : Bool
  uncertain : Bool
  executable : Bool
  deriving Repr, DecidableEq

/-- Overwrite replaces prior provenance (but preserves executable state). -/
def overwriteState (state : PathState) (_rawPath : String) (newProvenance : List Provenance) : PathState :=
  { path := state.path,
    provenance := newProvenance,
    untrustedPrior := true,
    uncertain := state.uncertain,
    executable := state.executable }

/-- Append keeps existing content provenance and adds new provenance. -/
def appendState (state : PathState) (newProvenance : List Provenance) : PathState :=
  { state with
    provenance := state.provenance ++ newProvenance,
    untrustedPrior := true }

/-- Rename/move transfers provenance to the destination path. -/
def transferState (state : PathState) (destination : String) : PathState :=
  { state with
    path := destination,
    untrustedPrior := true,
    uncertain := state.uncertain || state.provenance.contains .unknown }

inductive HistoryRelation where
  | executionOfPriorFile
  | downloadToExecution
  | decodedToExecution
  | readOfPriorDownloadedFile
  deriving Repr, DecidableEq

/-- Cross-boundary facts for one executed/read path against a prior state. -/
def historyRelations (state : PathState) (executed : Bool) : List HistoryRelation :=
  (if executed && state.path != "" then [.executionOfPriorFile] else []) ++
  (if executed && state.provenance.contains .downloaded then [.downloadToExecution] else []) ++
  (if executed && state.provenance.contains .decoded then [.decodedToExecution] else []) ++
  (if !executed && state.provenance.contains .downloaded then [.readOfPriorDownloadedFile] else [])

theorem listContains_eq_true_iff_mem {α : Type} [BEq α] [LawfulBEq α]
    (values : List α) (value : α) :
    values.contains value = true ↔ value ∈ values := by
  exact List.elem_iff

theorem overwrite_removes_prior_downloaded_provenance
    (state : PathState) (rawPath : String) (_h : state.path = "file") :
    (overwriteState state rawPath [.generatedByCommand, .writtenByPriorCommand]).provenance.contains .downloaded = false := by
  simp [overwriteState]

theorem append_preserves_prior_downloaded_provenance
    (state : PathState) (h : state.provenance.contains .downloaded = true) :
    (appendState state [.generatedByCommand]).provenance.contains .downloaded = true := by
  have hmem : Provenance.downloaded ∈ state.provenance :=
    (listContains_eq_true_iff_mem state.provenance .downloaded).mp h
  exact (listContains_eq_true_iff_mem
    (state.provenance ++ [.generatedByCommand]) .downloaded).mpr
    (List.mem_append_left [.generatedByCommand] hmem)

theorem prior_transition_marks_untrusted_prior (state : PathState) (rawPath : String)
    (newProvenance : List Provenance) :
    (overwriteState state rawPath newProvenance).untrustedPrior = true ∧
    (appendState state newProvenance).untrustedPrior = true ∧
    (transferState state rawPath).untrustedPrior = true := by
  simp [overwriteState, appendState, transferState]

/-- Concrete non-vacuous history witnesses. -/
def downloadedState : PathState :=
  { path := "script", provenance := [.downloaded, .fromNetwork, .writtenByPriorCommand],
    untrustedPrior := true, uncertain := false, executable := false }

def decodedState : PathState :=
  { path := "script", provenance := [.decoded, .writtenByPriorCommand],
    untrustedPrior := true, uncertain := false, executable := false }

def uncertainState : PathState :=
  { path := "script", provenance := [.generatedByCommand, .unknown],
    untrustedPrior := true, uncertain := true, executable := false }

theorem history_execution_facts_witness :
    historyRelations downloadedState true = [.executionOfPriorFile, .downloadToExecution] ∧
    historyRelations decodedState true = [.executionOfPriorFile, .decodedToExecution] ∧
    historyRelations downloadedState false = [.readOfPriorDownloadedFile] ∧
    (overwriteState downloadedState "./script" [.generatedByCommand, .writtenByPriorCommand]).provenance.contains .downloaded = false ∧
    (appendState downloadedState [.generatedByCommand]).provenance.contains .downloaded = true ∧
    uncertainState.uncertain = true := by
  decide

/-- Prior content provenance is retained as untrusted through append/rename;
uncertainty is preserved conservatively. -/
theorem history_state_transition_invariants
    (state : PathState) (rawPath : String)
    (h : state.provenance.contains .downloaded = true) :
    (appendState state [.generatedByCommand]).provenance.contains .downloaded = true ∧
    (transferState state rawPath).provenance.contains .downloaded = true ∧
    (overwriteState state rawPath [.generatedByCommand, .writtenByPriorCommand]).untrustedPrior = true := by
  have hmem : Provenance.downloaded ∈ state.provenance :=
    (listContains_eq_true_iff_mem state.provenance .downloaded).mp h
  constructor
  · exact append_preserves_prior_downloaded_provenance state h
  constructor
  · exact (listContains_eq_true_iff_mem state.provenance .downloaded).mpr hmem
  · rfl

/-! ## Network request history repetition and run recurrence (#13) -/

/-- A command-string unit is the list of concrete signature ids occurring in
that command string. Nonmatching/unknown commands have an empty list. -/
abbrev SignatureId := Nat
abbrev CommandUnit := List SignatureId

def countOccurrences : List CommandUnit → SignatureId → Nat
  | [], _ => 0
  | unit :: rest, signature =>
      (unit.filter (fun x => x == signature)).length + countOccurrences rest signature

def runFromEnd : List CommandUnit → SignatureId → Nat
  | [], _ => 0
  | unit :: rest, signature =>
      if signature ∈ unit then 1 + runFromEnd rest signature else 0

/-- Consecutive command-string run ending at the current command for one
signature. `units` includes prior command strings followed by current. -/
def runEnding (units : List CommandUnit) (signature : SignatureId) : Nat :=
  runFromEnd units.reverse signature

def countIfSupplied (history : Option (List CommandUnit)) (current : CommandUnit)
    (signature : SignatureId) : Option Nat :=
  match history with
  | none => none
  | some prior => some (countOccurrences (prior ++ [current]) signature)

def runIfSupplied (history : Option (List CommandUnit)) (current : CommandUnit)
    (signature : SignatureId) : Option Nat :=
  match history with
  | none => none
  | some prior => some (runEnding (prior ++ [current]) signature)

theorem runEnding_append_nonmatching (units : List CommandUnit) (current : CommandUnit)
    (signature : SignatureId) (h : signature ∉ current) :
    runEnding (units ++ [current]) signature = 0 := by
  unfold runEnding
  rw [List.reverse_append]
  simp [runFromEnd, h]

theorem runEnding_append_matching_first (units : List CommandUnit) (current : CommandUnit)
    (signature : SignatureId) (h : signature ∈ current)
    (hrest : runFromEnd units.reverse signature = 0) :
    runEnding (units ++ [current]) signature = 1 := by
  unfold runEnding at *
  rw [List.reverse_append]
  simp [runFromEnd, h, hrest]

theorem no_history_fields_absent (current : CommandUnit) (signature : SignatureId) :
    countIfSupplied none current signature = none ∧
    runIfSupplied none current signature = none := by
  simp [countIfSupplied, runIfSupplied]

/-- Non-vacuous repetition witnesses: five similar requests reach threshold,
intervening different host resets the run but not the total, and explicit
empty history counts the current occurrence. -/
theorem repetition_facts_witness :
    countOccurrences [[1], [1], [1], [1], [1]] 1 = 5 ∧
    runEnding [[1], [1], [1], [1], [1]] 1 = 5 ∧
    countOccurrences [[1], [2], [1]] 1 = 2 ∧
    runEnding [[1], [2], [1]] 1 = 1 ∧
    countOccurrences [[1], []] 1 = 1 ∧
    runEnding [[1], []] 1 = 0 ∧
    countIfSupplied (some []) [1] 1 = some 1 ∧
    runIfSupplied (some []) [1] 1 = some 1 ∧
    countIfSupplied none [1] 1 = none ∧
    runIfSupplied none [1] 1 = none := by
  decide

/-- Unknown/intervening command units are nonmatching and reset the run. -/
theorem unknown_intervening_resets_run
    (units : List CommandUnit) (unknownUnit current : CommandUnit) (signature : SignatureId)
    (h_unknown : signature ∉ unknownUnit)
    (h_current : signature ∈ current) :
    runEnding (units ++ [unknownUnit] ++ [current]) signature = 1 := by
  unfold runEnding
  simp [List.reverse_append, runFromEnd, h_current, h_unknown]

/-- Omitted-history fields are structurally absent; a guarded policy cannot
observe synthetic counts. -/
theorem explicit_empty_history_still_counts_current :
    countIfSupplied (some []) [7, 7] 7 = some 2 ∧
    runIfSupplied (some []) [7, 7] 7 = some 1 := by
  decide

/-! ## Combined consistency witness and axiom audit -/

theorem remaining_features_consistency_witness :
    -- #8/#9
    builtinExecutes .base64Decode .substitution = false ∧
    builtinExecutes .exec .literal = true ∧
    projectionTransforms directDecodeEdges = [.decode] ∧
    -- #11
    primaryDirection "POST" [.form, .stdin] = .send ∧
    literalUrlLength true 5 = none ∧
    withinLengthCap 40 ⟨"curl", "e", "GET", .receive, [], some 41, false⟩ = false ∧
    -- #12
    historyRelations downloadedState true = [.executionOfPriorFile, .downloadToExecution] ∧
    (appendState downloadedState [.generatedByCommand]).provenance.contains .downloaded = true ∧
    -- #13
    runEnding [[1], [1], [1]] 1 = 3 ∧
    countIfSupplied none [1] 1 = none := by
  decide

#print axioms builtin_edges_preserve_program
#print axioms stream_and_decode_do_not_execute
#print axioms base64_projection_equivalence_witness
#print axioms same_script_write_then_execute_witness
#print axioms network_request_invariants_witness
#print axioms wrapper_signature_equivalence
#print axioms overwrite_removes_prior_downloaded_provenance
#print axioms append_preserves_prior_downloaded_provenance
#print axioms prior_transition_marks_untrusted_prior
#print axioms history_execution_facts_witness
#print axioms history_state_transition_invariants
#print axioms runEnding_append_nonmatching
#print axioms runEnding_append_matching_first
#print axioms no_history_fields_absent
#print axioms repetition_facts_witness
#print axioms unknown_intervening_resets_run
#print axioms explicit_empty_history_still_counts_current
#print axioms remaining_features_consistency_witness

end AbaloneProofs.RemainingFeatures
