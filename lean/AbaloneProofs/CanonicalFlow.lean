/-!
# Canonical dataflow and effect edges (Lean 4)

This module models the canonical Layer 2 dataflow/effect graph and its semantic
equivalence projection for shell syntax and operators (issue #7).  It is a
specification model, not mechanically extracted Rust code:

- `Operation`, `Endpoint`, `AccessMode`, `Certainty`, `Provenance`, `Edge`, and
  `Graph` describe canonical directed effect edges and their evidence;
- redirect mapping gives canonical operations/access modes for shell redirect
  operators (`<`, `>`, `>|`, `>>`, `<>`, `&>`, `&>>`, `>&file`, `n>&-`, and
  network `/dev/tcp`/`/dev/udp` targets);
- pipelines (`|` and `|&`), descriptor duplication snapshots, substitutions,
  and compound boundaries are modeled explicitly;
- the equivalence projection is defined over a connected directed path from a
  file read, through transparent stream transfers and decode/encode
  transformations, to a file write target, retaining input identity, transform
  order, output access semantics, and completeness while erasing output name,
  transparent plumbing, and exact operator/program spelling.

All witnesses are non-vacuous and executable via `decide`.

## Assumptions and out-of-scope behavior

- This is a specification model, not mechanically extracted Rust.  The mapping
  to the Rust canonical graph/lowering and reason-fact adapter is by definition
  and is not an end-to-end refinement proof.
- Shell lexing/parsing, quoting, word expansion, and globbing are out of scope:
  operators and endpoint kinds are supplied already classified.  `/dev/tcp`
  and `/dev/udp` target classification is modeled by network endpoint kind and
  the URL-style prefix check; actual shell runtime behavior is out of scope.
- No implicit stdin-to-stdout transfer is assumed for an arbitrary command;
  transfers arise only from explicit producer/consumer/decoder edges in the
  model.  Decode/encode edges are abstract transformations, not codec semantics.
- Compound control flow is abstract: mutually exclusive if/else branches are
  not chained into a sequential path, group redirects attach to the group
  boundary endpoint, and trap/function bodies are not modeled as immediate
  group output.  Bounded-evidence overflow is represented by `Graph.incomplete`;
  exposing that as Cedar `Unknown` is the Rust adapter's responsibility.
- `ProjectionResult` erases output filename, transparent plumbing, and exact
  operator/program spelling; those witnesses remain on the original edges.
  Occurrence identity is retained on edge `Provenance` but excluded from
  reason-fact equality (`CanonicalEdgeFact`) for repeated-command deduplication.
- `graphProjection` enumerates sublists of the finite edge list for the small
  executable witnesses; `projectPath_some_spec` states the general soundness
  property for any accepted path.
-/

namespace AbaloneProofs.CanonicalFlow

/-! ## Canonical dataflow model -/

/-- Canonical Layer 2 effect operations.  `execute` is reserved for future
execution sinks (#8) and is not inferred by shell decode/plumbing alone. -/
inductive Operation where
  | read
  | write
  | modify
  | delete
  | streamTransfer
  | decode
  | encode
  | execute
  deriving Repr, DecidableEq

/-- Stable machine-readable operation names matching canonical Cedar facts. -/
def Operation.name : Operation → String
  | .read => "read"
  | .write => "write"
  | .modify => "modify"
  | .delete => "delete"
  | .streamTransfer => "stream_transfer"
  | .decode => "decode"
  | .encode => "encode"
  | .execute => "execute"

/-- Canonical endpoint kinds: streams/file descriptors, files, network targets,
typed shell inputs, substitution endpoints, compound boundaries, closure, and
unknown/dynamic targets. -/
inductive EndpointKind where
  | stream
  | file
  | network
  | hereDocument
  | hereString
  | commandSubstitution
  | processSubstitutionInput
  | processSubstitutionOutput
  | subshell
  | braceGroup
  | compound
  | closed
  | unknown
  deriving Repr, DecidableEq

/-- A canonical endpoint.  `unresolved` marks dynamic, unresolved, or truncated
targets that cannot establish a fully known path. -/
structure Endpoint where
  kind : EndpointKind
  value : String := ""
  unresolved : Bool := false
  deriving Repr, DecidableEq

def streamEndpoint (value : String) : Endpoint :=
  { kind := .stream, value := value }

def fileEndpoint (value : String) (unresolved : Bool := false) : Endpoint :=
  { kind := .file, value := value, unresolved := unresolved }

def networkEndpoint (value : String) (unresolved : Bool := false) : Endpoint :=
  { kind := .network, value := value, unresolved := unresolved }

/-- Canonical access modes for an edge. -/
inductive AccessMode where
  | read
  | write
  | append
  | clobber
  | readWrite
  | duplicate
  | close
  | transfer
  deriving Repr, DecidableEq

/-- Evidence certainty for an edge or path. -/
inductive Certainty where
  | known
  | possible
  | unresolved
  deriving Repr, DecidableEq

/-- Edge provenance.  `occurrence` is retained on canonical edges for ordering
and diagnostics but is excluded from reason-fact equality (`CanonicalEdgeFact`)
so repeated identical commands deduplicate their reasons. -/
structure Provenance where
  occurrence : Nat := 0
  operator : String := ""
  program : String := ""
  delegatedProgram : Option String := none
  flags : List String := []
  args : List String := []
  rawTarget : String := ""
  remote : Bool := false
  deriving Repr, DecidableEq

def Provenance.simple (program operator : String) (occurrence : Nat := 0) : Provenance :=
  { occurrence := occurrence, operator := operator, program := program }

/-- A canonical directed dataflow/effect edge. -/
structure Edge where
  operation : Operation
  source : Endpoint
  target : Endpoint
  accessMode : AccessMode := .read
  append : Bool := false
  certainty : Certainty := .known
  unresolved : Bool := false
  provenance : Provenance := {}
  deriving Repr, DecidableEq

/-- A canonical graph.  `incomplete` marks bounded-evidence overflow or
overridden/possible connectivity that must be policy-visible as unknown. -/
structure Graph where
  edges : List Edge := []
  incomplete : Bool := false
  deriving Repr, DecidableEq

/-- Whether an edge is fully known: known certainty, no unresolved edge flag,
and no unresolved source or target endpoint. -/
def Edge.isComplete (e : Edge) : Bool :=
  (e.certainty == .known) && !e.unresolved &&
    !e.source.unresolved && !e.target.unresolved

/-- Whether a graph has an edge with the given operation. -/
def graphHasOperation (g : Graph) (op : Operation) : Bool :=
  g.edges.any (fun e => e.operation == op)

/-- Canonical operation-name list used by generic policy predicates. -/
def graphCanonicalOperations (g : Graph) : List String :=
  g.edges.map (fun e => e.operation.name)

/-- Generic operation predicate mirroring
`context.canonical_operations.contains(name)`. -/
def graphHasGenericOperation (g : Graph) (name : String) : Bool :=
  (graphCanonicalOperations g).any (fun op => op == name)

/-- Generic write predicate: matches any write edge regardless of the exact
operator or program that produced it. -/
def genericWrite (g : Graph) : Bool :=
  graphHasGenericOperation g "write"

/-! ## Redirect semantics -/

/-- Canonical redirect kinds mirrored from shell redirect operators. -/
inductive RedirectKind where
  | stdinRead
  | stdoutTruncate
  | stdoutClobber
  | stdoutAppend
  | readWrite
  | combinedTruncate
  | combinedAppend
  | duplicateIn
  | duplicateOut
  | closeIn
  | closeOut
  | hereDocument
  | hereString
  | networkTcp
  | networkUdp
  | networkTcpReadWrite
  | networkUdpReadWrite
  | other
  deriving Repr, DecidableEq

/-- Drop a leading decimal descriptor prefix while preserving the operator
suffix for semantic classification. -/
def dropDescriptorDigits : List Char → List Char
  | [] => []
  | c :: cs =>
      if c == '0' || c == '1' || c == '2' || c == '3' || c == '4' ||
          c == '5' || c == '6' || c == '7' || c == '8' || c == '9' then
        dropDescriptorDigits cs
      else
        c :: cs

/-- Normalize numbered descriptor prefixes for semantic redirect
classification without changing provenance operator spelling. -/
def normalizeRedirectOperator (operator : String) : String :=
  let stripped := dropDescriptorDigits operator.toList
  if stripped.isEmpty then operator else String.mk stripped

/-- Parse a redirect operator without target context. -/
def parseRedirectKind (operator : String) : RedirectKind :=
  let op := normalizeRedirectOperator operator
  if op == "<" then .stdinRead
  else if op == ">" then .stdoutTruncate
  else if op == ">|" then .stdoutClobber
  else if op == ">>" then .stdoutAppend
  else if op == "<>" then .readWrite
  else if op == "&>" then .combinedTruncate
  else if op == "&>>" then .combinedAppend
  else if op == "<&" then .duplicateIn
  else if op == ">&" then .duplicateOut
  else if op == "<&-" then .closeIn
  else if op == ">&-" then .closeOut
  else if op == "<<" then .hereDocument
  else if op == "<<-" then .hereDocument
  else if op == "<<<" then .hereString
  else .other

/-- Reducible string-prefix check (kernel-reducible unlike `String.startsWith`). -/
def startsWithList (pref : List Char) (s : List Char) : Bool :=
  match pref, s with
  | [], _ => true
  | _, [] => false
  | p :: ps, c :: cs => (p == c) && startsWithList ps cs

def hasPrefix (pref s : String) : Bool :=
  startsWithList pref.toList s.toList

/-- Redirect kind with endpoint context: `/dev/tcp` and `/dev/udp` targets are
network endpoints (not file effects), and `>&file` is a combined-output write
even though it shares the descriptor-duplication spelling. -/
def RedirectKind.isFileOpen : RedirectKind → Bool
  | .stdinRead
  | .stdoutTruncate
  | .stdoutClobber
  | .stdoutAppend
  | .readWrite
  | .combinedTruncate
  | .combinedAppend => true
  | _ => false

def combinedDescriptorEligible (operator : String) : Bool :=
  operator == ">&" || operator == "1>&"

def redirectKindFor (operator : String) (target : Endpoint) : RedirectKind :=
  let kind := parseRedirectKind operator
  let readWrite := kind == .readWrite
  let combinedKind := kind == .duplicateOut && combinedDescriptorEligible operator
  let combinedPath := combinedKind &&
    (target.kind == .file || target.kind == .network ||
      hasPrefix "/dev/tcp/" target.value || hasPrefix "/dev/udp/" target.value)
  let fileOpen := kind.isFileOpen || combinedPath
  if fileOpen && hasPrefix "/dev/udp/" target.value then
    if readWrite then .networkUdpReadWrite else .networkUdp
  else if fileOpen && (target.kind == .network || hasPrefix "/dev/tcp/" target.value) then
    if readWrite then .networkTcpReadWrite else .networkTcp
  else if target.kind == .file && combinedKind then
    .combinedTruncate
  else kind

/-- Operations emitted by a redirect kind.  Descriptor duplication and closure
modify the descriptor table rather than opening a file; here-documents and
here-strings are typed input transfers, not file opens. -/
def RedirectKind.operations : RedirectKind → List Operation
  | .stdinRead => [.read]
  | .stdoutTruncate => [.write]
  | .stdoutClobber => [.write]
  | .stdoutAppend => [.write]
  | .readWrite => [.read, .write]
  | .combinedTruncate => [.write]
  | .combinedAppend => [.write]
  | .duplicateIn => [.modify]
  | .duplicateOut => [.modify]
  | .closeIn => [.modify]
  | .closeOut => [.modify]
  | .hereDocument => [.streamTransfer]
  | .hereString => [.streamTransfer]
  | .networkTcp => [.streamTransfer]
  | .networkUdp => [.streamTransfer]
  | .networkTcpReadWrite => [.streamTransfer, .streamTransfer]
  | .networkUdpReadWrite => [.streamTransfer, .streamTransfer]
  | .other => [.streamTransfer]

def RedirectKind.accessMode : RedirectKind → AccessMode
  | .stdinRead => .read
  | .stdoutTruncate => .write
  | .stdoutClobber => .clobber
  | .stdoutAppend => .append
  | .readWrite => .readWrite
  | .combinedTruncate => .clobber
  | .combinedAppend => .append
  | .duplicateIn => .duplicate
  | .duplicateOut => .duplicate
  | .closeIn => .close
  | .closeOut => .close
  | .hereDocument => .transfer
  | .hereString => .transfer
  | .networkTcp => .transfer
  | .networkUdp => .transfer
  | .networkTcpReadWrite => .transfer
  | .networkUdpReadWrite => .transfer
  | .other => .transfer

def RedirectKind.append : RedirectKind → Bool
  | .stdoutAppend => true
  | .combinedAppend => true
  | _ => false

def RedirectKind.defaultFd : RedirectKind → Nat
  | .stdinRead => 0
  | .readWrite => 0
  | .duplicateIn => 0
  | .closeIn => 0
  | .hereDocument => 0
  | .hereString => 0
  | _ => 1

def RedirectKind.isFileWrite : RedirectKind → Bool
  | .stdoutTruncate => true
  | .stdoutClobber => true
  | .stdoutAppend => true
  | .readWrite => true
  | .combinedTruncate => true
  | .combinedAppend => true
  | _ => false

def RedirectKind.isCombined : RedirectKind → Bool
  | .combinedTruncate => true
  | .combinedAppend => true
  | _ => false

/-- Operations for an operator in target context. -/
def redirectOperationsFor (operator : String) (target : Endpoint) : List Operation :=
  (redirectKindFor operator target).operations

def redirectOperations (operator : String) : List Operation :=
  (parseRedirectKind operator).operations

def redirectAccessMode (operator : String) : AccessMode :=
  (parseRedirectKind operator).accessMode

def redirectAppend (operator : String) : Bool :=
  (parseRedirectKind operator).append

def redirectDefaultFd (operator : String) : Nat :=
  (parseRedirectKind operator).defaultFd

def isCombinedWriteRedirect (operator : String) (target : Endpoint := fileEndpoint "out") : Bool :=
  (redirectKindFor operator target).isCombined

/-- Whether an operator/target pair creates a file write effect. -/
def isFileWriteRedirect (operator : String) (target : Endpoint := fileEndpoint "out") : Bool :=
  (redirectKindFor operator target).isFileWrite && target.kind != .network

/-- Emit canonical edges for a redirect operator and oriented endpoints.  The
operator string is retained in provenance even when semantics normalize (for
example `>&file` and `2>&-`). -/
def redirectEdges (p : Provenance) (operator : String)
    (source target : Endpoint) : List Edge :=
  let kind := redirectKindFor operator target
  let unresolved := target.unresolved || kind == .other
  let certainty := if unresolved then Certainty.unresolved else Certainty.known
  let target' := if kind == .closeIn || kind == .closeOut then
      { target with kind := .closed } else target
  let prov := { p with operator := operator, rawTarget := target.value }
  let mk (op : Operation) (src dst : Endpoint) : Edge :=
    { operation := op,
      source := src,
      target := dst,
      accessMode := kind.accessMode,
      append := kind.append,
      certainty := certainty,
      unresolved := unresolved,
      provenance := prov }
  if kind == .networkTcpReadWrite || kind == .networkUdpReadWrite then
    -- `<> /dev/tcp/...` receives (target -> stream) and sends (stream -> target).
    [ mk .streamTransfer target' source, mk .streamTransfer source target' ]
  else
    (redirectOperationsFor operator target).map (fun op =>
      match kind with
      | .readWrite =>
          if op == .read then mk op target' source else mk op source target'
      | .stdinRead | .hereDocument | .hereString => mk op target' source
      | .networkTcp | .networkUdp =>
          if parseRedirectKind operator == .stdinRead then mk op target' source
          else mk op source target'
      | _ => mk op source target')

/-- Redirect operator mapping yields the corresponding access operations. -/
theorem redirect_projection_sound :
    -- `<` reads into default fd 0
    redirectOperationsFor "<" (fileEndpoint "in.txt") = [.read] ∧
    redirectAccessMode "<" = .read ∧
    redirectDefaultFd "<" = 0 ∧
    -- `>` and `>|` write truncating/clobbering on default fd 1
    redirectOperationsFor ">" (fileEndpoint "out.txt") = [.write] ∧
    redirectAccessMode ">" = .write ∧
    redirectDefaultFd ">" = 1 ∧
    redirectOperationsFor ">|" (fileEndpoint "out.txt") = [.write] ∧
    redirectAccessMode ">|" = .clobber ∧
    -- `>>` appends
    redirectOperationsFor ">>" (fileEndpoint "out.txt") = [.write] ∧
    redirectAccessMode ">>" = .append ∧
    redirectAppend ">>" = true ∧
    -- `<>` opens read+write on default fd 0, not truncation
    redirectOperationsFor "<>" (fileEndpoint "inout.txt") = [.read, .write] ∧
    redirectAccessMode "<>" = .readWrite ∧
    redirectAppend "<>" = false ∧
    redirectDefaultFd "<>" = 0 ∧
    -- `&>` / `&>>` are combined stdout/stderr writes
    redirectOperationsFor "&>" (fileEndpoint "out.txt") = [.write] ∧
    isCombinedWriteRedirect "&>" = true ∧
    redirectOperationsFor "&>>" (fileEndpoint "out.txt") = [.write] ∧
    isCombinedWriteRedirect "&>>" = true ∧
    redirectAppend "&>>" = true ∧
    -- `>&file` preserves operator provenance even though semantically combined
    redirectKindFor ">&" (fileEndpoint "out.txt") = .combinedTruncate ∧
    redirectOperationsFor ">&" (fileEndpoint "out.txt") = [.write] ∧
    (redirectEdges (Provenance.simple "sh" ">") ">&"
        (streamEndpoint "1") (fileEndpoint "out.txt")).map
      (fun e => e.provenance.operator) = [">&"] ∧
    -- `n>&-` closes the descriptor and is not a file write
    redirectKindFor "2>&-" (streamEndpoint "2") = .closeOut ∧
    redirectAccessMode "2>&-" = .close ∧
    isFileWriteRedirect "2>&-" = false ∧
    (redirectEdges (Provenance.simple "sh" "2>&-") "2>&-"
        (streamEndpoint "2") (fileEndpoint "out.txt")).all
      (fun e => e.operation != .write) = true ∧
    -- numbered descriptor prefixes normalize for classification while
    -- preserving original operator provenance
    redirectKindFor "2>" (fileEndpoint "out.txt") = .stdoutTruncate ∧
    redirectOperationsFor "2>" (fileEndpoint "out.txt") = [.write] ∧
    redirectAccessMode "2>" = .write ∧
    redirectKindFor "2>|" (fileEndpoint "out.txt") = .stdoutClobber ∧
    redirectOperationsFor "2>|" (fileEndpoint "out.txt") = [.write] ∧
    redirectAccessMode "2>|" = .clobber ∧
    redirectKindFor "2>>" (fileEndpoint "out.txt") = .stdoutAppend ∧
    redirectOperationsFor "2>>" (fileEndpoint "out.txt") = [.write] ∧
    redirectAccessMode "2>>" = .append ∧
    redirectKindFor "3<>" (fileEndpoint "inout.txt") = .readWrite ∧
    redirectOperationsFor "3<>" (fileEndpoint "inout.txt") = [.read, .write] ∧
    redirectAccessMode "3<>" = .readWrite ∧
    redirectKindFor "2>&" (streamEndpoint "2") = .duplicateOut ∧
    redirectKindFor "2<&" (streamEndpoint "2") = .duplicateIn ∧
    redirectKindFor "3<&-" (streamEndpoint "3") = .closeIn ∧
    (redirectEdges (Provenance.simple "sh" "2>") "2>"
        (streamEndpoint "2") (fileEndpoint "out.txt")).map
      (fun e => e.provenance.operator) = ["2>"] ∧
    -- `/dev/tcp` and `/dev/udp` are network endpoints, not file effects
    redirectKindFor ">" (networkEndpoint "/dev/tcp/example.org/443") = .networkTcp ∧
    redirectKindFor ">" (networkEndpoint "/dev/udp/example.org/53") = .networkUdp ∧
    isFileWriteRedirect ">" (networkEndpoint "/dev/tcp/example.org/443") = false ∧
    -- here-documents and here-strings are typed input transfers, not file opens
    redirectKindFor "<<" { kind := .hereDocument, value := "body" } = .hereDocument ∧
    redirectOperationsFor "<<-" { kind := .hereDocument, value := "body" } =
      [.streamTransfer] ∧
    redirectKindFor "<<<" { kind := .hereString, value := "value" } = .hereString ∧
    redirectOperationsFor "<<<" { kind := .hereString, value := "value" } =
      [.streamTransfer] ∧
    redirectAccessMode "<<<" = .transfer ∧
    isFileWriteRedirect "<<<" { kind := .hereString, value := "value" } = false ∧
    -- typed here-string target text is not a network file-open
    redirectKindFor "<<<" { kind := .hereString, value := "/dev/tcp/example.org/443" } =
      .hereString ∧
    redirectOperationsFor "<<<"
        { kind := .hereString, value := "/dev/tcp/example.org/443" } =
      [.streamTransfer] ∧
    redirectKindFor "<<<" { kind := .hereString, value := "/dev/udp/example.org/53" } =
      .hereString ∧
    isFileWriteRedirect "<<<"
        { kind := .hereString, value := "/dev/tcp/example.org/443" } = false := by
  decide

theorem combined_network_redirect_witness :
    redirectKindFor ">&" (networkEndpoint "/dev/tcp/example.org/443") = .networkTcp ∧
    redirectOperationsFor ">&" (networkEndpoint "/dev/tcp/example.org/443") =
      [.streamTransfer] ∧
    redirectKindFor ">&" (networkEndpoint "/dev/udp/example.org/53") = .networkUdp ∧
    redirectOperationsFor ">&" (networkEndpoint "/dev/udp/example.org/53") =
      [.streamTransfer] ∧
    redirectKindFor ">&" (fileEndpoint "/dev/tcp/example.org/443") = .networkTcp ∧
    redirectKindFor ">&" (fileEndpoint "/dev/udp/example.org/53") = .networkUdp ∧
    redirectKindFor "1>&" (networkEndpoint "/dev/tcp/example.org/443") = .networkTcp ∧
    redirectKindFor "2>&" (fileEndpoint "/dev/tcp/example.org/443") = .duplicateOut ∧
    redirectOperationsFor "2>&" (fileEndpoint "/dev/tcp/example.org/443") =
      [.modify] ∧
    redirectKindFor "2>&" (networkEndpoint "/dev/udp/example.org/53") = .duplicateOut := by
  decide

/-- Bidirectional redirects preserve opposite directions for file `<>` and
network `<> /dev/tcp` routes while retaining the original operator. -/
theorem redirect_bidirectional_witness :
    redirectKindFor "<>" (fileEndpoint "inout.txt") = .readWrite ∧
    redirectKindFor "<>" (networkEndpoint "/dev/tcp/example.org/443") =
      .networkTcpReadWrite ∧
    (redirectEdges (Provenance.simple "sh" "<>") "<>"
        (streamEndpoint "0") (fileEndpoint "inout.txt")).map
        (fun e => (e.operation, e.source.kind, e.target.kind)) =
      [(.read, .file, .stream), (.write, .stream, .file)] ∧
    (redirectEdges (Provenance.simple "sh" "<>") "<>"
        (streamEndpoint "0") (fileEndpoint "inout.txt")).map
        (fun e => e.accessMode) = [.readWrite, .readWrite] ∧
    (redirectEdges (Provenance.simple "sh" "<>") "<>"
        (streamEndpoint "0") (networkEndpoint "/dev/tcp/example.org/443")).map
        (fun e => (e.operation, e.source.kind, e.target.kind)) =
      [(.streamTransfer, .network, .stream),
       (.streamTransfer, .stream, .network)] ∧
    (redirectEdges (Provenance.simple "sh" "<>") "<>"
        (streamEndpoint "0") (networkEndpoint "/dev/tcp/example.org/443")).map
        (fun e => e.provenance.operator) = ["<>", "<>"] := by
  decide

/-! ## Pipelines -/

/-- One canonical pipeline stream-transfer edge. -/
def pipeStreamEdge (producer consumer streamName operator : String)
    (p : Provenance) : Edge :=
  { operation := .streamTransfer,
    source := streamEndpoint (producer ++ "." ++ streamName),
    target := streamEndpoint (consumer ++ ".stdin"),
    accessMode := .transfer,
    certainty := .known,
    unresolved := false,
    provenance := { p with operator := operator } }

/-- Plain `|` connects producer stdout to consumer stdin only. -/
def plainPipeEdges (producer consumer : String) (p : Provenance) : List Edge :=
  [ pipeStreamEdge producer consumer "stdout" "|" p ]

/-- `|&` connects producer stdout and producer stderr to consumer stdin. -/
def pipeBothEdges (producer consumer : String) (p : Provenance) : List Edge :=
  [ pipeStreamEdge producer consumer "stdout" "|&" p,
    pipeStreamEdge producer consumer "stderr" "|&" p ]

/-- `|&` preserves stderr connectivity in addition to stdout; plain `|` does
not. -/
theorem pipe_both_preserves_stderr (producer consumer : String) (p : Provenance) :
    (plainPipeEdges producer consumer p).length = 1 ∧
    (plainPipeEdges producer consumer p).map (fun e => e.source.value) =
      [producer ++ "." ++ "stdout"] ∧
    (plainPipeEdges producer consumer p).all
        (fun e => e.operation == .streamTransfer) = true ∧
    (pipeBothEdges producer consumer p).length = 2 ∧
    (pipeBothEdges producer consumer p).map (fun e => e.source.value) =
      [producer ++ "." ++ "stdout", producer ++ "." ++ "stderr"] ∧
    (pipeBothEdges producer consumer p).map (fun e => e.target.value) =
      [consumer ++ ".stdin", consumer ++ ".stdin"] ∧
    (pipeBothEdges producer consumer p).map (fun e => e.provenance.operator) =
      ["|&", "|&"] ∧
    (pipeBothEdges producer consumer p).all
        (fun e => e.operation == .streamTransfer) = true := by
  simp [plainPipeEdges, pipeBothEdges, pipeStreamEdge, streamEndpoint]

/-- A graph where an explicit redirect overrides producer stdout: the pipe
edge remains possible/incomplete rather than a fully known equivalence
witness. -/
def overriddenPipeGraph (producer consumer : String) (fileTarget : Endpoint)
    (p : Provenance) : Graph :=
  let stdoutOverride : Edge :=
    { operation := .write,
      source := streamEndpoint (producer ++ ".stdout"),
      target := fileTarget,
      accessMode := .write,
      certainty := .possible,
      unresolved := false,
      provenance := { p with operator := ">", rawTarget := fileTarget.value } }
  let overriddenPipe : Edge :=
    { pipeStreamEdge producer consumer "stdout" "|" p with
        certainty := .possible,
        unresolved := true }
  { edges := [stdoutOverride, overriddenPipe], incomplete := true }

theorem overridden_pipe_not_fully_known (p : Provenance) :
    (overriddenPipeGraph "producer" "consumer" (fileEndpoint "out.txt") p).incomplete = true ∧
    (overriddenPipeGraph "producer" "consumer" (fileEndpoint "out.txt") p).edges.any
      (fun e => e.operation == .streamTransfer && e.certainty == .possible) = true := by
  simp [overriddenPipeGraph, pipeStreamEdge, streamEndpoint]

/-! ## Descriptor duplication snapshots -/

/-- A small descriptor binding table; earlier entries shadow later entries. -/
abbrev BindingMap := List (Nat × Endpoint)

def lookupFd (m : BindingMap) (fd : Nat) : Option Endpoint :=
  match m with
  | [] => none
  | (k, v) :: rest => if k == fd then some v else lookupFd rest fd

def bindFd (m : BindingMap) (fd : Nat) (ep : Endpoint) : BindingMap :=
  (fd, ep) :: m

/-- Snapshot edge for `targetFd >& sourceFd`: the current binding of the
source descriptor at this point becomes the resolved endpoint. -/
def dupSnapshotEdge (p : Provenance) (operator : String) (targetFd sourceFd : Nat)
    (bindings : BindingMap) : Edge :=
  let resolved := lookupFd bindings sourceFd
  let resolvedEndpoint :=
    resolved.getD { kind := .unknown, value := s!"fd:{sourceFd}", unresolved := true }
  let unresolved := resolved.isNone || resolvedEndpoint.unresolved
  { operation := .modify,
    source := resolvedEndpoint,
    target := { kind := .stream, value := s!"fd:{targetFd}", unresolved := unresolved },
    accessMode := .duplicate,
    certainty := if unresolved then .unresolved else .known,
    unresolved := unresolved,
    provenance := { p with operator := operator } }

/-- A small world accumulating bindings and emitted snapshot edges. -/
structure DupWorld where
  bindings : BindingMap := []
  edges : List Edge := []
  deriving Repr, DecidableEq

def DupWorld.dupOut (w : DupWorld) (p : Provenance) (targetFd sourceFd : Nat)
    (operator : String := "2>&") : DupWorld :=
  let edge := dupSnapshotEdge p operator targetFd sourceFd w.bindings
  { bindings := bindFd w.bindings targetFd edge.source, edges := w.edges ++ [edge] }

def DupWorld.rebind (w : DupWorld) (fd : Nat) (ep : Endpoint) : DupWorld :=
  { w with bindings := bindFd w.bindings fd ep }

def lastEdge? : List Edge → Option Edge
  | [] => none
  | [x] => some x
  | _ :: xs => lastEdge? xs

def dupInitialBinding : Endpoint := fileEndpoint "out.log"
def dupReboundBinding : Endpoint := fileEndpoint "other.log"
def dupWitnessProvenance : Provenance := Provenance.simple "sh" "2>&"

def dupWitnessWorld0 : DupWorld :=
  { bindings := [(1, dupInitialBinding)], edges := [] }
def dupWitnessWorld1 : DupWorld :=
  dupWitnessWorld0.dupOut dupWitnessProvenance 2 1 "2>&"
def dupWitnessWorld2 : DupWorld :=
  dupWitnessWorld1.rebind 1 dupReboundBinding
def dupWitnessWorld3 : DupWorld :=
  dupWitnessWorld2.dupOut dupWitnessProvenance 2 1 "2>&"

/-- Descriptor duplication snapshots the current binding of the source fd;
rebinding the source later does not alter an earlier duplicate edge. -/
theorem dup_uses_current_binding :
    -- first duplicate snapshots fd 1's binding at that moment
    (dupWitnessWorld1.edges.map (fun e => e.source) = [dupInitialBinding]) ∧
    (dupWitnessWorld1.edges.map (fun e => e.provenance.operator) = ["2>&"]) ∧
    -- later rebinding of fd 1 changes only the binding table
    (lookupFd dupWitnessWorld2.bindings 1 = some dupReboundBinding) ∧
    (dupWitnessWorld2.edges = dupWitnessWorld1.edges) ∧
    (dupWitnessWorld2.edges.map (fun e => e.source) = [dupInitialBinding]) ∧
    -- a duplicate executed after rebinding snapshots the new binding
    ((lastEdge? dupWitnessWorld3.edges).map (fun e => e.source) =
      some dupReboundBinding) := by
  decide

def dupChainedWorld : DupWorld :=
  dupWitnessWorld0.dupOut dupWitnessProvenance 2 1 "2>&"
    |>.dupOut dupWitnessProvenance 3 2 "2>&"

theorem dup_chained_binding :
    (lastEdge? dupChainedWorld.edges).map (fun e => e.source) =
      some dupInitialBinding := by
  decide

/-- General snapshot property: rebinding never rewrites earlier snapshot
edges, and each duplicate uses the binding table current at its own step. -/
theorem dup_snapshot_immutable
    (bindings : BindingMap) (p : Provenance) (targetFd sourceFd : Nat)
    (operator : String) (ep : Endpoint) :
    let w0 : DupWorld := { bindings := bindings, edges := [] }
    let w1 := w0.dupOut p targetFd sourceFd operator
    let w2 := w1.rebind sourceFd ep
    w2.edges = w1.edges ∧
    lookupFd w2.bindings sourceFd = some ep ∧
    w1.edges.map (fun e => e.source) =
      [(lookupFd bindings sourceFd).getD
        { kind := .unknown, value := s!"fd:{sourceFd}", unresolved := true }] := by
  simp [DupWorld.dupOut, DupWorld.rebind, dupSnapshotEdge, bindFd, lookupFd]

/-! ## Generic write and exact correlated origin matching -/

/-- A canonical redirect graph for an operator/target pair. -/
def redirectGraph (p : Provenance) (operator : String)
    (source target : Endpoint) : Graph :=
  { edges := redirectEdges p operator source target, incomplete := false }

theorem any_map_pred {α β : Type} (l : List α) (f : α → β) (p : β → Bool) :
    (l.map f).any p = l.any (fun a => p (f a)) := by
  induction l with
  | nil => rfl
  | cons a as ih =>
      simp [List.any_cons, ih]

theorem redirectEdges_any_operation (p : Provenance) (operator : String)
    (source target : Endpoint) (q : Operation → Bool) :
    (redirectEdges p operator source target).any (fun e => q e.operation) =
      (redirectOperationsFor operator target).any q := by
  dsimp only [redirectEdges, redirectOperationsFor]
  generalize hk : redirectKindFor operator target = kind
  cases kind <;> simp [hk, RedirectKind.operations, List.any_cons]
  all_goals (split <;> simp_all)

/-- Generic write matching covers every redirect-origin write, independent of
the exact operator/program spelling. -/
theorem generic_write_covers_redirect
    (p : Provenance) (operator : String) (source target : Endpoint)
    (hWrite : (redirectOperationsFor operator target).any
      (fun op => op == .write) = true) :
    (redirectGraph p operator source target).edges.any
        (fun e => e.operation == .write) = true ∧
    genericWrite (redirectGraph p operator source target) = true := by
  have hAny : (redirectGraph p operator source target).edges.any
      (fun e => e.operation == .write) = true := by
    unfold redirectGraph
    rw [redirectEdges_any_operation p operator source target (fun op => op == .write)]
    exact hWrite
  refine ⟨hAny, ?_⟩
  unfold genericWrite graphHasGenericOperation graphCanonicalOperations redirectGraph
  rw [any_map_pred]
  have hname : (fun e : Edge => e.operation.name == "write") =
      (fun e => e.operation == .write) := by
    funext e
    cases e.operation <;> rfl
  rw [hname]
  exact hAny

/-- Exact correlated match fields.  `operator`, `program`, and
`delegatedProgram` must come from the same edge as `operation`. -/
structure ExactMatch where
  operation : Operation
  operator : String
  program : String
  delegatedProgram : Option String := none
  deriving Repr, DecidableEq

def Edge.matchesExact (e : Edge) (m : ExactMatch) : Bool :=
  (e.operation == m.operation) &&
  (e.provenance.operator == m.operator) &&
  (e.provenance.program == m.program) &&
  (e.provenance.delegatedProgram == m.delegatedProgram)

def Graph.matchesExact (g : Graph) (m : ExactMatch) : Bool :=
  g.edges.any (fun e => e.matchesExact m)

/-- Deliberately wrong independent-set matcher used only to contrast with
correlated exact matching. -/
def Graph.matchesExactIndependently (g : Graph) (m : ExactMatch) : Bool :=
  graphHasOperation g m.operation &&
  (g.edges.any (fun e => e.provenance.operator == m.operator)) &&
  (g.edges.any (fun e => e.provenance.program == m.program)) &&
  (g.edges.any (fun e => e.provenance.delegatedProgram == m.delegatedProgram))

theorem matchesExact_sound {g : Graph} {m : ExactMatch}
    (h : g.matchesExact m = true) :
    ∃ e ∈ g.edges,
      e.operation = m.operation ∧
      e.provenance.operator = m.operator ∧
      e.provenance.program = m.program ∧
      e.provenance.delegatedProgram = m.delegatedProgram := by
  unfold Graph.matchesExact at h
  rw [List.any_eq_true] at h
  obtain ⟨e, he, hmatch⟩ := h
  unfold Edge.matchesExact at hmatch
  simp only [Bool.and_eq_true, beq_iff_eq] at hmatch
  refine ⟨e, he, ?_, ?_, ?_, ?_⟩
  · exact hmatch.1.1.1
  · exact hmatch.1.1.2
  · exact hmatch.1.2
  · exact hmatch.2

def witnessCurlWriteEdge : Edge :=
  { operation := .write,
    source := streamEndpoint "stdout",
    target := fileEndpoint "out.txt",
    accessMode := .write,
    provenance := Provenance.simple "curl" ">" }

def witnessTeeAppendEdge : Edge :=
  { operation := .write,
    source := streamEndpoint "stdout",
    target := fileEndpoint "appended.txt",
    accessMode := .append,
    append := true,
    provenance := Provenance.simple "tee" ">>" }

def witnessSplitOriginGraph : Graph :=
  { edges := [witnessCurlWriteEdge, witnessTeeAppendEdge] }

def witnessCurlExact : ExactMatch :=
  { operation := .write, operator := ">", program := "curl" }

def witnessTeeExact : ExactMatch :=
  { operation := .write, operator := ">>", program := "tee" }

def witnessCrossExact : ExactMatch :=
  { operation := .write, operator := ">", program := "tee" }

/-- Exact matching requires operation/operator/program on the same edge: two
write edges with different provenance satisfy their own exact matches, but a
crossed exact match fails even though generic write and independent sets match. -/
theorem exact_match_preserves_origin :
    (witnessSplitOriginGraph.matchesExact witnessCurlExact = true) ∧
    (witnessSplitOriginGraph.matchesExact witnessTeeExact = true) ∧
    (witnessSplitOriginGraph.matchesExact witnessCrossExact = false) ∧
    (witnessSplitOriginGraph.matchesExactIndependently witnessCrossExact = true) ∧
    (genericWrite witnessSplitOriginGraph = true) ∧
    (witnessSplitOriginGraph.edges.map
        (fun e => (e.provenance.operator, e.provenance.program)) =
      [(">", "curl"), (">>", "tee")]) ∧
    (witnessSplitOriginGraph.edges.any
        (fun e => e.operation == .write &&
          e.provenance.operator == ">" && e.provenance.program == "curl") = true) ∧
    (witnessSplitOriginGraph.edges.any
        (fun e => e.operation == .write &&
          e.provenance.operator == ">" && e.provenance.program == "tee") = false) := by
  decide

/-! ## Semantic equivalence projection -/

/-- Output access semantics preserved by the projection: truncate, append, or
read+write opening. -/
inductive OutputAccess where
  | truncate
  | append
  | readWrite
  deriving Repr, DecidableEq

/-- Equivalence-projection result over a connected directed path.  Input
endpoint identity, ordered decode/encode transformations, output access
semantics, append flag, and completeness are retained; output filename,
transparent plumbing, and exact operator/program spelling are erased. -/
structure ProjectionResult where
  input : Endpoint
  transforms : List Operation
  outputAccess : OutputAccess
  append : Bool
  complete : Bool
  deriving Repr, DecidableEq

/-- Consecutive edge connectivity in a directed path. -/
def chainConnected : List Edge → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => (a.target == b.source) && chainConnected (b :: rest)

/-- A connected path over edges present in the graph. -/
def isConnectedPath (g : Graph) (path : List Edge) : Bool :=
  !path.isEmpty &&
    path.all (fun e => decide (e ∈ g.edges)) &&
    chainConnected path

/-- Split a nonempty list into all-but-last and last. -/
def splitLast : List Edge → Option (List Edge × Edge)
  | [] => none
  | [x] => some ([], x)
  | x :: xs =>
      match splitLast xs with
      | some (pre, last) => some (x :: pre, last)
      | none => none

theorem splitLast_append_singleton (pre : List Edge) (x : Edge) :
    splitLast (pre ++ [x]) = some (pre, x) := by
  induction pre with
  | nil => simp [splitLast]
  | cons a as ih =>
      simp [List.cons_append, splitLast, ih]

/-- Ordered decode/encode transformations in a path middle; transparent
`streamTransfer` edges are ignored.  Any other middle operation invalidates the
path. -/
def transformList : List Edge → Option (List Operation)
  | [] => some []
  | e :: rest =>
      if e.operation == .streamTransfer then
        transformList rest
      else if e.operation == .decode || e.operation == .encode then
        match transformList rest with
        | some ts => some (e.operation :: ts)
        | none => none
      else none

theorem transformList_cons_streamTransfer (t : Edge) (rest : List Edge)
    (h : t.operation = .streamTransfer) :
    transformList (t :: rest) = transformList rest := by
  simp [transformList, h]

/-- Output access semantics of a write edge. -/
def outputAccessOf (e : Edge) : Option OutputAccess :=
  if e.operation != .write then none
  else if e.accessMode == .append || e.append then some .append
  else if e.accessMode == .readWrite then some .readWrite
  else if e.accessMode == .clobber || e.accessMode == .write then some .truncate
  else none

/-- Project one candidate path.  The path must be connected and contained in
the graph, start with a file read, end with a file write, and have only
transparent stream-transfer or decode/encode middle edges. -/
def projectPath (g : Graph) (path : List Edge) : Option ProjectionResult :=
  if isConnectedPath g path then
    match splitLast path with
    | none => none
    | some ([], _) => none
    | some (first :: middle, last) =>
        if (first.operation == .read) && (first.source.kind == .file) &&
           (last.operation == .write) && (last.target.kind == .file) then
          match transformList middle with
          | some transforms =>
              match outputAccessOf last with
              | some access =>
                  some
                    { input := first.source,
                      transforms := transforms,
                      outputAccess := access,
                      append := last.append,
                      complete := path.all Edge.isComplete && !g.incomplete }
              | none => none
          | none => none
        else none
  else none

/-- Enumerate all sublists of a finite edge list (used by the small-model
graph projection search). -/
def allSublists {α : Type} : List α → List (List α)
  | [] => [[]]
  | x :: xs =>
      let rest := allSublists xs
      rest ++ rest.map (fun l => x :: l)

/-- Candidate paths of at least two edges. -/
def graphCandidatePaths (g : Graph) : List (List Edge) :=
  (allSublists g.edges).filter (fun p => decide (p.length ≥ 2))

/-- All successful projections found among candidate paths in edge-list order. -/
def graphProjections (g : Graph) : List ProjectionResult :=
  (graphCandidatePaths g).filterMap (projectPath g)

/-- First successful projection for a small graph, if any. -/
def graphProjection (g : Graph) : Option ProjectionResult :=
  (graphProjections g).head?

/-- Helper edges used by the projection witnesses. -/
def projectionReadEdge (input : String) (stream : String) : Edge :=
  { operation := .read,
    source := fileEndpoint input,
    target := streamEndpoint stream,
    accessMode := .read,
    provenance := Provenance.simple "cat" "<" }

def projectionWriteEdge (stream : String) (output : String)
    (program operator : String) (access : AccessMode := .write)
    (append : Bool := false) : Edge :=
  { operation := .write,
    source := streamEndpoint stream,
    target := fileEndpoint output,
    accessMode := access,
    append := append,
    provenance :=
      { Provenance.simple program operator with rawTarget := output } }

def projectionTransformEdge (op : Operation) (p : Provenance)
    (source target : String) : Edge :=
  { operation := op,
    source := streamEndpoint source,
    target := streamEndpoint target,
    accessMode := .transfer,
    provenance := p }

def projectionTransferEdge (p : Provenance)
    (source target : String) : Edge :=
  { operation := .streamTransfer,
    source := streamEndpoint source,
    target := streamEndpoint target,
    accessMode := .transfer,
    provenance := p }

/-- Disconnected read/decode/write edges: no combination forms a connected
file-read to file-write path. -/
def disconnectedReadDecodeWriteGraph : Graph :=
  let rd := projectionReadEdge "in.txt" "s0"
  let dec := projectionTransformEdge .decode
    (Provenance.simple "decoder" "decode") "unconnected.in" "unconnected.out"
  let wr := projectionWriteEdge "unconnected.write" "out.txt" "cat" ">"
  { edges := [rd, dec, wr] }

theorem splitLast_eq_some {path pre : List Edge} {last : Edge}
    (h : splitLast path = some (pre, last)) : path = pre ++ [last] := by
  induction path generalizing pre last with
  | nil => simp [splitLast] at h
  | cons x xs ih =>
      cases xs with
      | nil =>
          simp [splitLast] at h
          obtain ⟨rfl, rfl⟩ := h
          rfl
      | cons y ys =>
          cases htail : splitLast (y :: ys) with
          | none => simp [splitLast, htail] at h
          | some pair =>
              obtain ⟨pre', last'⟩ := pair
              simp [splitLast, htail] at h
              obtain ⟨hpre, hlast⟩ := h
              subst hpre
              subst hlast
              have ih' := ih htail
              rw [ih']
              simp [List.cons_append]

/-- Structural inversion of `projectPath`: a successful projection has a
connected directed path from file read to file write, with ordered transforms. -/
theorem projectPath_some_spec {g : Graph} {path : List Edge} {r : ProjectionResult}
    (h : projectPath g path = some r) :
    isConnectedPath g path = true ∧
    ∃ first middle last transforms access,
      splitLast path = some (first :: middle, last) ∧
      path = first :: middle ++ [last] ∧
      first.operation = .read ∧ first.source.kind = .file ∧
      last.operation = .write ∧ last.target.kind = .file ∧
      transformList middle = some transforms ∧
      outputAccessOf last = some access ∧
      r = { input := first.source,
            transforms := transforms,
            outputAccess := access,
            append := last.append,
            complete := path.all Edge.isComplete && !g.incomplete } := by
  by_cases hconn : isConnectedPath g path = true
  · refine ⟨hconn, ?_⟩
    unfold projectPath at h
    rw [if_pos hconn] at h
    cases hs : splitLast path with
    | none => rw [hs] at h; simp at h
    | some pair =>
        obtain ⟨pre, last⟩ := pair
        rw [hs] at h
        cases pre with
        | nil => simp at h
        | cons first middle =>
            dsimp only at h
            by_cases hshape :
                ((first.operation == .read) && (first.source.kind == .file) &&
                  (last.operation == .write) && (last.target.kind == .file)) = true
            · rw [if_pos hshape] at h
              cases htrans : transformList middle with
              | none => rw [htrans] at h; simp at h
              | some transforms =>
                  rw [htrans] at h
                  cases haccess : outputAccessOf last with
                  | none => rw [haccess] at h; simp at h
                  | some access =>
                      rw [haccess] at h
                      simp only [Option.some.injEq] at h
                      have hr : r = _
                        := h.symm
                      have hc := hshape
                      simp only [Bool.and_eq_true, beq_iff_eq] at hc
                      exact ⟨first, middle, last, transforms, access, rfl,
                        splitLast_eq_some hs, hc.1.1.1, hc.1.1.2, hc.1.2, hc.2,
                        htrans, haccess, hr⟩
            · rw [if_neg hshape] at h
              simp at h
  · unfold projectPath at h
    rw [if_neg hconn] at h
    simp at h

/-- Every successful projection comes from a connected directed witness path
starting at a file read and ending at a file write; a graph whose read, decode,
and write edges are disconnected yields no projection. -/
theorem projection_requires_connected_path
    (g : Graph) (path : List Edge) (r : ProjectionResult)
    (h : projectPath g path = some r) :
    isConnectedPath g path = true ∧
    (∃ first middle last,
      path = first :: middle ++ [last] ∧
      first.operation = .read ∧ first.source.kind = .file ∧
      last.operation = .write ∧ last.target.kind = .file) ∧
    graphProjection disconnectedReadDecodeWriteGraph = none := by
  obtain ⟨hconn, first, middle, last, _transforms, _access,
    _hs, hpath, hread, hsrc, hwrite, htgt, _htrans, _haccess, _hr⟩ :=
    projectPath_some_spec h
  refine ⟨hconn, ⟨first, middle, last, hpath, hread, hsrc, hwrite, htgt⟩, ?_⟩
  decide

/-- Renaming only the final output file endpoint preserves projection equality,
while exact provenance witnesses remain distinct on the original edges. -/
theorem projection_ignores_output_name :
    let rd := projectionReadEdge "in.txt" "s0"
    let wrA := projectionWriteEdge "s0" "out-a.txt" "cat" ">"
    let wrB := projectionWriteEdge "s0" "out-b.txt" "tee" ">|" .clobber
    let gA : Graph := { edges := [rd, wrA] }
    let gB : Graph := { edges := [rd, wrB] }
    projectPath gA [rd, wrA] = projectPath gB [rd, wrB] ∧
    projectPath gA [rd, wrA] =
      some { input := fileEndpoint "in.txt",
             transforms := [],
             outputAccess := .truncate,
             append := false,
             complete := true } ∧
    wrA.target ≠ wrB.target ∧
    wrA.provenance ≠ wrB.provenance ∧
    (wrA.provenance.operator, wrA.provenance.program) = (">", "cat") ∧
    (wrB.provenance.operator, wrB.provenance.program) = (">|", "tee") := by
  decide

/-- Helper: `List.all` remains equal when a true element is inserted. -/
theorem list_all_insert_true {α : Type} (f : α → Bool) (a t : α) (xs : List α)
    (ht : f t = true) :
    (a :: t :: xs).all f = (a :: xs).all f := by
  simp [List.all_cons, ht]

/-- Inserting or removing transparent stream-transfer edges between connected
endpoints preserves the projection result under stated conditions: both paths
are connected in the same graph, the inserted edge is a complete
`streamTransfer` edge, and the graph's incompleteness flag is unchanged. -/
theorem projection_ignores_transparent_plumbing
    (g : Graph) (first last : Edge) (middle : List Edge) (t : Edge)
    (htOp : t.operation = .streamTransfer)
    (htComplete : t.isComplete = true)
    (hconn : isConnectedPath g (first :: middle ++ [last]) = true)
    (hconn' : isConnectedPath g (first :: t :: middle ++ [last]) = true) :
    projectPath g (first :: middle ++ [last]) =
      projectPath g (first :: t :: middle ++ [last]) := by
  have hsplit1 : splitLast (first :: middle ++ [last]) =
      some (first :: middle, last) := by
    have h := splitLast_append_singleton (first :: middle) last
    simpa [List.cons_append] using h
  have hsplit2 : splitLast (first :: t :: middle ++ [last]) =
      some (first :: t :: middle, last) := by
    have h := splitLast_append_singleton (first :: t :: middle) last
    simpa [List.cons_append] using h
  have htrans : transformList (t :: middle) = transformList middle :=
    transformList_cons_streamTransfer t middle htOp
  have hall : (first :: t :: middle ++ [last]).all Edge.isComplete =
      (first :: middle ++ [last]).all Edge.isComplete :=
    list_all_insert_true Edge.isComplete first t (middle ++ [last]) htComplete
  unfold projectPath
  rw [if_pos hconn, if_pos hconn']
  simp only [hsplit1, hsplit2]
  simp only [htrans, hall]

/-- Decode-then-encode and encode-then-decode produce distinct projections. -/
theorem projection_preserves_transform_order :
    let rd := projectionReadEdge "in.txt" "s0"
    let dec := projectionTransformEdge .decode
      (Provenance.simple "decoder" "decode") "s0" "s1"
    let enc := projectionTransformEdge .encode
      (Provenance.simple "encoder" "encode") "s1" "s2"
    let encFirst := projectionTransformEdge .encode
      (Provenance.simple "encoder" "encode") "s0" "s1"
    let decSecond := projectionTransformEdge .decode
      (Provenance.simple "decoder" "decode") "s1" "s2"
    let wr := projectionWriteEdge "s2" "out.txt" "cat" ">"
    let gDE : Graph := { edges := [rd, dec, enc, wr] }
    let gED : Graph := { edges := [rd, encFirst, decSecond, wr] }
    projectPath gDE [rd, dec, enc, wr] =
      some { input := fileEndpoint "in.txt",
             transforms := [.decode, .encode],
             outputAccess := .truncate,
             append := false,
             complete := true } ∧
    projectPath gED [rd, encFirst, decSecond, wr] =
      some { input := fileEndpoint "in.txt",
             transforms := [.encode, .decode],
             outputAccess := .truncate,
             append := false,
             complete := true } ∧
    projectPath gDE [rd, dec, enc, wr] ≠
      projectPath gED [rd, encFirst, decSecond, wr] := by
  decide

/-- Two graphs with equal projections retain different exact provenance
witnesses on their original edges. -/
theorem equivalence_preserves_provenance_witnesses :
    let rdA := projectionReadEdge "in.txt" "s0"
    let rdB : Edge :=
      { projectionReadEdge "in.txt" "s0" with
          provenance := Provenance.simple "head" "<" }
    let wrA := projectionWriteEdge "s0" "out.txt" "cat" ">"
    let wrB := projectionWriteEdge "s0" "out.txt" "tee" ">|" .clobber
    let gA : Graph := { edges := [rdA, wrA] }
    let gB : Graph := { edges := [rdB, wrB] }
    projectPath gA [rdA, wrA] = projectPath gB [rdB, wrB] ∧
    projectPath gA [rdA, wrA] =
      some { input := fileEndpoint "in.txt",
             transforms := [],
             outputAccess := .truncate,
             append := false,
             complete := true } ∧
    (gA.edges.map (fun e => (e.provenance.operator, e.provenance.program)) =
      [("<", "cat"), (">", "cat")]) ∧
    (gB.edges.map (fun e => (e.provenance.operator, e.provenance.program)) =
      [("<", "head"), (">|", "tee")]) ∧
    (gA.edges.map (fun e => e.provenance) ≠
      gB.edges.map (fun e => e.provenance)) := by
  decide

/-- A projection's `complete` flag is true exactly when no edge on the path is
unresolved/possible and the graph is not marked incomplete. -/
theorem projectPath_complete_iff
    (g : Graph) (path : List Edge) (r : ProjectionResult)
    (h : projectPath g path = some r) :
    r.complete = true ↔
      g.incomplete = false ∧ path.all Edge.isComplete = true := by
  obtain ⟨_hconn, _first, _middle, _last, _transforms, _access,
    _hs, _hpath, _hread, _hsrc, _hwrite, _htgt, _htrans, _haccess, hr⟩ :=
    projectPath_some_spec h
  rw [hr]
  simp only [Bool.and_eq_true, Bool.not_eq_true']
  constructor
  · rintro ⟨hpath, hnot⟩
    exact ⟨hnot, hpath⟩
  · rintro ⟨hnot, hpath⟩
    exact ⟨hpath, hnot⟩

theorem edge_isComplete_false_of_bad (e : Edge)
    (hb : e.certainty ≠ .known ∨ e.unresolved = true ∨
      e.source.unresolved = true ∨ e.target.unresolved = true) :
    e.isComplete = false := by
  unfold Edge.isComplete
  rcases hb with hc | hu | hsu | htu
  · have hknown : (e.certainty == .known) = false := by
      cases hct : e.certainty <;> simp_all
    simp [hknown]
  · simp [hu]
  · simp [hsu]
  · simp [htu]

/-- Dynamic/unresolved/truncated endpoints or incomplete graphs cannot yield a
fully known projection; concrete unresolved targets yield an incomplete
projection or no projection. -/
theorem unresolved_marks_unknown :
    -- Any successful projection whose path contains a non-known/unresolved
    -- edge endpoint is incomplete.
    (∀ {g : Graph} {path : List Edge} {r : ProjectionResult},
      projectPath g path = some r →
      (∃ e ∈ path,
        e.certainty ≠ .known ∨ e.unresolved = true ∨
          e.source.unresolved = true ∨ e.target.unresolved = true) →
      r.complete = false) ∧
    -- A graph marked incomplete (for example bounded-evidence overflow) cannot
    -- yield a complete projection.
    (∀ {g : Graph} {path : List Edge} {r : ProjectionResult},
      projectPath g path = some r → g.incomplete = true → r.complete = false) ∧
    -- Concrete unresolved file target: projection exists but is incomplete.
    (let rd := projectionReadEdge "in.txt" "s0"
     let wr : Edge :=
       { operation := .write,
         source := streamEndpoint "s0",
         target := fileEndpoint "$TARGET" (unresolved := true),
         accessMode := .write,
         certainty := .possible,
         unresolved := true,
         provenance := Provenance.simple "sh" ">" }
     let g : Graph := { edges := [rd, wr] }
     projectPath g [rd, wr] =
       some { input := fileEndpoint "in.txt",
              transforms := [],
              outputAccess := .truncate,
              append := false,
              complete := false }) ∧
    -- Concrete dynamic/unknown target: no fully known projection.
    (let rd := projectionReadEdge "in.txt" "s0"
     let wr : Edge :=
       { operation := .write,
         source := streamEndpoint "s0",
         target := { kind := .unknown, value := "$(mktemp)", unresolved := true },
         accessMode := .write,
         certainty := .unresolved,
         unresolved := true,
         provenance := Provenance.simple "sh" ">" }
     let g : Graph := { edges := [rd, wr] }
     projectPath g [rd, wr] = none) ∧
    -- Bounded-evidence overflow marks the projection incomplete.
    (let rd := projectionReadEdge "in.txt" "s0"
     let wr := projectionWriteEdge "s0" "out.txt" "cat" ">"
     let g : Graph := { edges := [rd, wr], incomplete := true }
     projectPath g [rd, wr] =
       some { input := fileEndpoint "in.txt",
              transforms := [],
              outputAccess := .truncate,
              append := false,
              complete := false }) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro g path r h hbad
    cases hcomp : r.complete with
    | false => rfl
    | true =>
        have hprops := (projectPath_complete_iff g path r h).mp hcomp
        obtain ⟨_hnotInc, hall⟩ := hprops
        obtain ⟨e, he, hb⟩ := hbad
        have heComplete : e.isComplete = true :=
          List.all_eq_true.mp hall e he
        have heBad : e.isComplete = false :=
          edge_isComplete_false_of_bad e hb
        rw [heComplete] at heBad
        exact absurd heBad (by decide)
  · intro g path r h hinc
    cases hcomp : r.complete with
    | false => rfl
    | true =>
        have hprops := (projectPath_complete_iff g path r h).mp hcomp
        have hnotInc : g.incomplete = false := hprops.1
        rw [hinc] at hnotInc
        exact absurd hnotInc (by decide)
  · decide
  · decide
  · decide

/-- Any `execute` operation in a graph is carried by an explicit edge with
operation `execute`. -/
theorem graphHasExecute_sound {g : Graph}
    (h : graphHasOperation g .execute = true) :
    ∃ e ∈ g.edges, e.operation = .execute := by
  unfold graphHasOperation at h
  rw [List.any_eq_true] at h
  obtain ⟨e, he, hop⟩ := h
  exact ⟨e, he, beq_iff_eq.mp hop⟩

/-- Constructible abstract execution-sink edge reserved for issue #8. -/
def executeSinkEdge (p : Provenance) (command process : Endpoint) : Edge :=
  { operation := .execute,
    source := command,
    target := process,
    accessMode := .transfer,
    provenance := { p with operator := "exec" } }

/-- Non-vacuous execute-sink graph witness. -/
def executeSinkWitness : Graph :=
  { edges :=
      [ executeSinkEdge (Provenance.simple "sh" "exec")
          (streamEndpoint "process.stdin") (streamEndpoint "exec.stdout") ] }

/-- A decode/plumbing path never infers an `execute` operation; an abstract
execute sink is separately constructible and distinguishable. -/
theorem decode_without_sink_no_execute :
    let rd := projectionReadEdge "flow.in" "s0"
    let dec := projectionTransformEdge .decode
      (Provenance.simple "decoder" "decode") "s0" "s1"
    let tr := projectionTransferEdge
      (Provenance.simple "cat" "|") "s1" "s2"
    let wr := projectionWriteEdge "s2" "flow.out" "cat" ">"
    let flow : Graph := { edges := [rd, dec, tr, wr] }
    graphHasOperation flow .execute = false ∧
    (flow.edges.map (fun e => e.operation)) =
      [.read, .decode, .streamTransfer, .write] ∧
    (flow.edges.map (fun e => e.operation)).any
      (fun op => op == .execute) = false ∧
    projectPath flow [rd, dec, tr, wr] =
      some { input := fileEndpoint "flow.in",
             transforms := [.decode],
             outputAccess := .truncate,
             append := false,
             complete := true } ∧
    -- The abstract execute sink is constructible and distinct.
    graphHasOperation executeSinkWitness .execute = true ∧
    executeSinkWitness.edges.map (fun e => e.operation) = [.execute] ∧
    (executeSinkEdge (Provenance.simple "sh" "exec")
        (streamEndpoint "process.stdin") (streamEndpoint "exec.stdout")).operation =
      .execute ∧
    flow.edges ≠ executeSinkWitness.edges := by
  decide

/-! ## Substitution, compound, and typed-input endpoint witnesses -/

/-- Command substitution connects inner stdout to a captured value/argument
endpoint, not directly to a file. -/
def commandSubstitutionEdges (p : Provenance) (producer : String)
    (captured : Endpoint) : List Edge :=
  [ { operation := .streamTransfer,
      source := streamEndpoint (producer ++ ".stdout"),
      target := captured,
      accessMode := .transfer,
      certainty := .known,
      unresolved := false,
      provenance := { p with operator := "$(...)" } } ]

/-- Process substitution `<(...)` exposes a process-substitution input endpoint
from inner stdout; `>(...)` connects the output endpoint to inner stdin. -/
def processSubstitutionInputEdge (p : Provenance) (producer : String) : Edge :=
  { operation := .streamTransfer,
    source := streamEndpoint (producer ++ ".stdout"),
    target := { kind := .processSubstitutionInput,
                value := "<(" ++ producer ++ ")" },
    accessMode := .transfer,
    provenance := { p with operator := "<(...)" } }

def processSubstitutionOutputEdge (p : Provenance) (consumer : String) : Edge :=
  { operation := .streamTransfer,
    source := { kind := .processSubstitutionOutput,
                value := ">(" ++ consumer ++ ")" },
    target := streamEndpoint (consumer ++ ".stdin"),
    accessMode := .transfer,
    provenance := { p with operator := ">(...)" } }

/-- Here-document and here-string inputs are typed transfers to stdin, not file
opens. -/
def hereInputEdge (p : Provenance) (kind : EndpointKind) (operator : String)
    (value : String) (consumer : String) : Edge :=
  { operation := .streamTransfer,
    source := { kind := kind, value := value },
    target := streamEndpoint (consumer ++ ".stdin"),
    accessMode := .transfer,
    provenance := { p with operator := operator } }

/-- Compound group boundary: a group redirect attaches to the group's stream
endpoint, distinct from the first inner command, and mutually exclusive branch
edges are not manufactured into a sequential path. -/
def compoundGroupEndpoint : Endpoint :=
  { kind := .subshell, value := "(if cond; then a; else b; fi)" }

def compoundBranchAEdge : Edge :=
  { operation := .read,
    source := fileEndpoint "a.in",
    target := { kind := .subshell, value := "then-branch" },
    accessMode := .read,
    provenance := Provenance.simple "a" "<" }

def compoundBranchBEdge : Edge :=
  { operation := .read,
    source := fileEndpoint "b.in",
    target := { kind := .subshell, value := "else-branch" },
    accessMode := .read,
    provenance := Provenance.simple "b" "<" }

def compoundGroupRedirectEdge : Edge :=
  { operation := .write,
    source := compoundGroupEndpoint,
    target := fileEndpoint "group.out",
    accessMode := .write,
    provenance := Provenance.simple "if" ">" }

def compoundBoundaryWitness : Graph :=
  { edges := [compoundBranchAEdge, compoundBranchBEdge, compoundGroupRedirectEdge] }

theorem compound_boundary_witness :
    -- group redirect attaches to the group endpoint, not first branch target
    (compoundGroupRedirectEdge.source.kind = .subshell) ∧
    (compoundBranchAEdge.target ≠ compoundGroupRedirectEdge.source) ∧
    -- mutually exclusive branches do not chain into a sequential path
    (compoundBranchAEdge.target ≠ compoundBranchBEdge.source) ∧
    (isConnectedPath compoundBoundaryWitness
      [compoundBranchAEdge, compoundBranchBEdge] = false) ∧
    -- a direct substitution edge is not a file write
    ((commandSubstitutionEdges (Provenance.simple "sh" "x=$(cat f)")
        "cat" { kind := .commandSubstitution, value := "$(cat f)" }).all
      (fun e => e.operation != .write) = true) ∧
    -- here-doc/here-string are transfers, not file opens
    ((hereInputEdge (Provenance.simple "cat" "<<") .hereDocument "<<"
        "body" "cat").operation == .streamTransfer) ∧
    ((hereInputEdge (Provenance.simple "cat" "<<<") .hereString "<<<"
        "value" "cat").operation == .streamTransfer) := by
  decide

/-- Substitution and process-substitution endpoints preserve their directed
transfer direction and never manufacture file content or enclosing-command
use. -/
theorem substitution_endpoints_witness :
    let p := Provenance.simple "sh" "cmd"
    let cmdSub := commandSubstitutionEdges p "producer"
        { kind := .commandSubstitution, value := "$(producer)" }
    let psIn := processSubstitutionInputEdge p "producer"
    let psOut := processSubstitutionOutputEdge p "consumer"
    let redirectTarget : Endpoint :=
      { kind := .commandSubstitution, value := "$(producer)" }
    let redirEdges := redirectEdges p ">" (streamEndpoint "1") redirectTarget
    -- inner stdout -> captured command-substitution value endpoint
    (cmdSub.length = 1) ∧
    (cmdSub.map (fun e => e.source.value) = ["producer.stdout"]) ∧
    (cmdSub.map (fun e => e.target.kind) = [.commandSubstitution]) ∧
    (cmdSub.map (fun e => e.provenance.operator) = ["$(...)"]) ∧
    -- `<(...)` inner stdout -> process-substitution input endpoint
    (psIn.source.value = "producer.stdout") ∧
    (psIn.target.kind = .processSubstitutionInput) ∧
    -- `>(...)` process-substitution output endpoint -> inner stdin
    (psOut.source.kind = .processSubstitutionOutput) ∧
    (psOut.target.value = "consumer.stdin") ∧
    -- redirect target expression is a command-substitution endpoint, not a
    -- file-content transfer from the enclosing command
    (redirEdges.map (fun e => e.target.kind) = [.commandSubstitution]) ∧
    (redirEdges.all (fun e => e.target.kind != .file) = true) ∧
    (redirEdges.map (fun e => e.provenance.operator) = [">"]) := by
  decide

/-! ## Executable consistency witness -/

/-- Non-vacuous consistency witness spanning redirect mapping, pipelines,
descriptor snapshots, generic/exact writes, projection success and boundary
rejections, unresolved/incomplete routes, and execute-sink distinguishability. -/
theorem canonical_flow_consistency_witness :
    -- success: connected read -> decode -> stream -> append write path
    (let rd := projectionReadEdge "in.txt" "s0"
     let dec := projectionTransformEdge .decode
       (Provenance.simple "decoder" "decode") "s0" "s1"
     let tr := projectionTransferEdge
       (Provenance.simple "cat" "|") "s1" "s2"
     let wr := projectionWriteEdge "s2" "out.txt" "cat" ">>" .append true
     let g : Graph := { edges := [rd, dec, tr, wr] }
     projectPath g [rd, dec, tr, wr] =
       some { input := fileEndpoint "in.txt",
              transforms := [.decode],
              outputAccess := .append,
              append := true,
              complete := true }) ∧
    -- rejection: disconnected components
    graphProjection disconnectedReadDecodeWriteGraph = none ∧
    -- boundary: different transform order
    (let rd := projectionReadEdge "in.txt" "s0"
     let dec := projectionTransformEdge .decode
       (Provenance.simple "decoder" "decode") "s0" "s1"
     let enc := projectionTransformEdge .encode
       (Provenance.simple "encoder" "encode") "s1" "s2"
     let wr := projectionWriteEdge "s2" "out.txt" "cat" ">"
     let gDE : Graph := { edges := [rd, dec, enc, wr] }
     let gED : Graph := { edges := [rd, enc, dec, wr] }
     projectPath gDE [rd, dec, enc, wr] ≠
       projectPath gED [rd, enc, dec, wr]) ∧
    -- boundary: transparent plumbing insertion preserves projection
    (let rd := projectionReadEdge "in.txt" "s0"
     let t := projectionTransferEdge (Provenance.simple "cat" "|") "s0" "s0"
     let wr := projectionWriteEdge "s0" "out.txt" "cat" ">"
     let g : Graph := { edges := [rd, t, wr] }
     projectPath g [rd, wr] = projectPath g [rd, t, wr]) ∧
    -- unresolved/incomplete semantics
    (let rd := projectionReadEdge "in.txt" "s0"
     let wr : Edge :=
       { operation := .write,
         source := streamEndpoint "s0",
         target := fileEndpoint "$TARGET" (unresolved := true),
         accessMode := .write,
         certainty := .possible,
         unresolved := true,
         provenance := Provenance.simple "sh" ">" }
     let g : Graph := { edges := [rd, wr] }
     (projectPath g [rd, wr]).map (fun r => r.complete) = some false) ∧
    -- execute is not inferred from decode/plumbing
    (let rd := projectionReadEdge "flow.in" "s0"
     let dec := projectionTransformEdge .decode
       (Provenance.simple "decoder" "decode") "s0" "s1"
     let wr := projectionWriteEdge "s1" "flow.out" "cat" ">"
     let g : Graph := { edges := [rd, dec, wr] }
     graphHasOperation g .execute = false ∧
     graphHasOperation executeSinkWitness .execute = true) ∧
    -- redirect / pipe / dup / exact-match witnesses
    (redirectOperationsFor ">" (fileEndpoint "out.txt") = [.write]) ∧
    (redirectOperationsFor "<>" (fileEndpoint "inout.txt") = [.read, .write]) ∧
    (isFileWriteRedirect "2>&-" = false) ∧
    ((pipeBothEdges "producer" "consumer" (Provenance.simple "sh" "|")).length = 2) ∧
    ((plainPipeEdges "producer" "consumer" (Provenance.simple "sh" "|")).length = 1) ∧
    (dupWitnessWorld2.edges = dupWitnessWorld1.edges) ∧
    (witnessSplitOriginGraph.matchesExact witnessCrossExact = false) ∧
    (genericWrite witnessSplitOriginGraph = true) := by
  decide

/-! ## Axiom audit -/

#print axioms redirect_projection_sound
#print axioms combined_network_redirect_witness
#print axioms redirect_bidirectional_witness
#print axioms pipe_both_preserves_stderr
#print axioms overridden_pipe_not_fully_known
#print axioms dup_uses_current_binding
#print axioms dup_chained_binding
#print axioms dup_snapshot_immutable
#print axioms generic_write_covers_redirect
#print axioms matchesExact_sound
#print axioms exact_match_preserves_origin
#print axioms projection_requires_connected_path
#print axioms projection_ignores_output_name
#print axioms projection_ignores_transparent_plumbing
#print axioms projection_preserves_transform_order
#print axioms equivalence_preserves_provenance_witnesses
#print axioms projectPath_complete_iff
#print axioms unresolved_marks_unknown
#print axioms graphHasExecute_sound
#print axioms decode_without_sink_no_execute
#print axioms splitLast_eq_some
#print axioms projectPath_some_spec
#print axioms compound_boundary_witness
#print axioms substitution_endpoints_witness
#print axioms canonical_flow_consistency_witness

end AbaloneProofs.CanonicalFlow
