# 0013 — Canonical dataflow graph and semantic equivalence projection

- **Date:** 2026-12-23
- **Status:** Accepted (extended by [0015](0015-remaining-issues-and-fixture-contract.md))
- **Decision source:** Erik's issue #7 assignment (`feat: canonical dataflow and effect edges for shell operators and syntax`) and resume request; foundation for issues #8, #9, #10, #11, #12, #13, and #14.
- **Builds on:** [0003](0003-standard-intents-catalog-flavors.md), [0004](0004-supported-scope-and-unknown.md), [0008](0008-pr3-syntax-features.md), [0010](0010-ssh-remote-command-policy.md), [0011](0011-structured-decision-reasons.md), [0012](0012-property-tests-for-lean-invariants.md).

## Context

Shell syntax previously retained limited operator identity: `|` and `|&`
collapsed into the same `IrPipeline` shape, `>|` and `<>` were not recognized,
and lowering produced per-command `Effect` categories without a shared graph
correlating a write with its producer, operator, input, and transformation
history. Generic effects covered several forms, but exact Cedar rules could not
distinguish redirect writes from command writes or preserve the originating
operator/program provenance. Future builtin adapters, stream commands, network
payloads, and prior-command state all need one canonical read/write/stream
model.

## Alternatives considered

1. **Add operator strings to existing effects only.** Rejected: effects remain
   command-local bags and cannot represent connected producer → consumer paths,
   overridden pipes, descriptor snapshots, compound boundaries, or substitution
   endpoints.
2. **Reconstruct a graph in a post-pass over the syntax tree.** Rejected:
   lowering merges and truncates redirects, emits synthetic carriers, lowers
   nested substitutions, and merges SSH remote programs; a later pass loses
   pre-merge command origin and carrier ownership.
3. **Replace all existing intents/effects with graph projections immediately.**
   Rejected for #7: too disruptive to catalog classification, scoring, legacy
   effects, and Cedar compatibility. Keep existing effects as projections while
   adding the typed graph alongside them.
4. **Expose generic and exact canonical policy facts as independent Cedar sets.**
   Rejected: `operations.contains("write") && operators.contains(">") &&
   programs.contains("tee")` can match three unrelated edges. Use correlated
   record sets for exact rules.

## Choice

- **Syntax IR v3.** `IrPipeline.op` identity is retained in `pipes:
  Vec<IrPipelineOp>` (`Pipe`, `PipeBoth`). The shape invariant is
  `pipes.len() == elements.len().saturating_sub(1)`; canonical JSON validation
  rejects multi-stage pipelines that lost connector identity instead of
  assuming every missing connector was `|`. `RedirectKind` gains
  `StdoutClobber` (`>|`) and `ReadWrite` (`<>`). `|&` is accepted only for
  Bash/Zsh combined-output pipelines; Ksh/Mksh use `|&` for coprocess syntax and
  are rejected fail-closed rather than mis-modeled as Bash semantics. `>|` and
  `<>` are accepted for POSIX-compatible dialects (including Ksh/Mksh), and
  rejected by the limited Fish frontend. Legacy single-stage canonical JSON
  without `pipes` still decodes; multi-stage legacy JSON is rejected and must be
  reparsed from source.
- **Canonical Layer 2 graph.** `abalone-intent` defines `CanonicalGraph` with
  occurrences, typed endpoints, provenance records, and directed edges over the
  operation vocabulary `read`, `write`, `modify`, `delete`, `stream_transfer`,
  `decode`, `encode`, and `execute`. Edges carry access mode, append, certainty
  (`known`/`possible`/`unresolved`), unresolved status, and remote scope.
  Command-origin intents are captured before redirect merging. Redirects are
  processed left-to-right with a descriptor binding map, so `2>&1` snapshots
  the current destination of fd 1 and later rebinding does not rewrite it.
  Pipes connect producer stdout→consumer stdin (`|`) and additionally
  producer stderr→consumer stdin (`|&`); explicit redirects reduce pipe
  certainty to `possible`. Here-docs/here-strings are typed transfers, command
  and process substitutions have capture/process endpoints, compound groups
  have boundary endpoints distinct from the first inner command, and SSH
  remote lowering is merged under the outer SSH carrier with `remote = true`.
  `/dev/tcp` and `/dev/udp` redirects use network endpoints and carry both
  directions for `<>`.
- **Conditional policy context.** Execute checks expose
  `canonical_operations`, `canonical_operators`, `canonical_unresolved`,
  `canonical_incomplete`, `canonical_matches` (records `{operation, operator,
  program, delegated_program}`), and `canonical_target_matches` (records
  `{operation, operator, target}`). Generic rules use the operation set;
  exact rules use a correlated record from one edge. `evaluate()` exposes the
  complete graph on `IntentProgram.canonical`, a per-command view on
  `CommandEvaluation.canonical`, and execute reasons carry canonical edge and
  provenance facts. Occurrence/command indices are retained in the graph but
  omitted from policy-visible reason facts so repeated identical commands still
  deduplicate deterministically.
- **Bounded evidence and conservatism.** The canonical builder has independent
  count/byte limits, including connector construction in pipeline overflow
  reporting. Overflow retains already-known evidence, sets
  `CanonicalGraph.incomplete`, and adds policy-visible `Effect::Unknown`
  (`"canonical dataflow evidence exceeded the bounded synthesis budget"`).
  Command-view fact materialization has a separate byte cap so shared
  occurrence metadata cannot multiply quadratically; overflow sets
  `CanonicalCommandView.incomplete`. Deduplication happens before charging the
  cap, and compact correlated `match_records`/`target_match_records` are built
  independently with interned `Arc<str>` occurrence/provenance strings and a
  bounded effective per-record budget; budget exhaustion sets
  `match_records_incomplete` and Cedar evaluation fails closed rather than
  hiding exact matches; cache entries are content-interned so repeated
  identical redirects do not consume the budget. Provenance fact
  materialization is separately bounded with `incomplete` on overflow. An
  aggregate 64 MiB view budget spans evaluation, retained facade command
  views, violation/command reasons, normalized reason copies, and check-result
  reasons; exhaustion sets `view_budget_exhausted` and returns a fail-closed
  error rather than retaining unbounded cross-view copies. Provenance
  deduplication uses hash-indexed borrowed keys over rendered semantic identity
  before its byte-budget test, connector adjacency is cached per graph behind
  encapsulated topology getters/invalidating mutable accessors, compound capture
  ownership requires an exposed compound stream path to the boundary, synthetic
  trap carriers inherit exposed trap capture ownership with every distinct
  immediate synthetic prefix/redirect carrier registered under the unindexed
  boundary while deferred handler-owned synthetic loops get their own deferred
  occurrence (shared descriptor metadata visible, capture not inherited), any
  pipeline-entry overflow (including stage allocation before connectors) without
  a command recipient emits a bounded `:pipeline` control-flow carrier,
  delete intents without usable targets (parsing traversal options and `--`
  separately and stopping roots at expression operators) retain unresolved `<implicit>`
  delete endpoints, target-less write intents retain unresolved `<implicit>`
  writes while literal marker names stay known (find deletes use roots only;
  reads parse roots plus predicate-arity-aware file operands and implicit
  traversal reads, including BSD clustered/attached `-f` or unambiguous BSD
  traversal options (`-E`, `-X`, `-s`, `-x`; `-d` stays GNU `-depth`) opening a BSD option phase
  where following `-f...` tokens (including `-fstype`) parse as attached roots
  until `--`/first operand while default `-f...` predicates break; once a
  traversal operand starts option scanning ends permanently so expression
  `-d`/`-f...` tokens cannot reopen BSD roots, punctuation roots, `-xattrname`,
  and exec-vs-ok terminators), dynamic
  descriptors are detected from original static-word metadata before truncation
  and propagate `Unknown` only to relevant pending, depth-filtered handler,
  targeted redirect and owner-scoped synthetic carriers (orphan truncation
  preserves descriptor ownership and recipient-free owners force anchors in
  occurrence order), substitution capture respects surviving descriptor
  aliases through compound connectors composed with enclosing group final
  descriptor bindings recorded before body lowering (including inherited
  nonstandard child descriptors, file-open route bindings, duplication chains
  across nested compounds, inherited closed standard descriptors, explicit
  local binding tracking, and stopping at trap/function/substitution
  boundaries), binds group input/here, file-open, read-write, and combined
  redirects to separate stream route endpoints, allocates a distinct combined
  destination for every open including simple commands, uses distinct rebound
  descriptor slots for explicit and implicit `|&` external destinations so
  snapshots and rebound routes stay separate, connects all surviving inherited
  descriptor aliases in deterministic direction-aware order, connects direct
  process-substitution redirect targets to typed substitution endpoints,
  records trap redirects before implicit `|&`, installs `|&`
  bindings before compound-body lowering/connectors, honors pipeline-installed
  stage descriptors in inherited lookup and preserves pre-implicit stderr
  override state for pipeline certainty, and recognizes shared pipe boundaries through
  indexed compound ancestors with endpoint-based shared/exposure indexes
  restricted to pipe/capture edges while group redirects are provenance-scoped;
  explicit nonfinal-stage inherited stderr survives ordinary `|`; endpoint-level capture exposure
  includes stdout/stderr/process-input endpoints and indexed compound boundaries
  when an exposed path reaches the boundary so captured stderr survives
  compound boundaries without fabricated capture for uncaptured redirected
  streams; deferred trap/function/substitution scopes are excluded from
  inherited descriptor and capture traversal; orphan detection uses the same
  endpoint-level stderr exposure, shared-boundary edge index entries are
  semantically deduplicated by borrowed endpoint identities with collision-checked equality,
  candidate selection includes indexed compound ancestors, separates
  exposure-relevant capture/shared edges from owner-only descriptor
  modifications, and excludes command-ancestor provenance redirects, Lean
  network classification is gated to eligible file-open operators with
  combined `>&` descriptor eligibility plus filename/network resolution and
  typed here-string/TCP/UDP witnesses, and numbered redirect prefixes
  normalize for Lean semantic classification while preserving provenance
  spelling; command views expose operator-independent
  `canonical_operation_targets` for all file/network-correlated operations
  (read/write/delete/modify targets) and projection retains both emitted
  histories and search-state histories under a bounded byte budget with
  explicit `incomplete` reporting; occurrence metadata/provenance/match/target
  identities are
  cached with collision-checked equality, SSH dedup flags live outside the
  remote-intent loop,
  projection edge visits are bounded,
  synthetic `:pipeline` risk stays builtin-level, SSH folding deduplicates
  dynamic-descriptor as well as overflow `Unknown` markers, and shared-boundary
  ancestor indexing avoids substitution sibling amplification, command-less/orphan non-compound canonical operations get a
  bounded `:pipeline` carrier anchored only to genuinely unrepresented owners
  (capture exposure records all reached owners and indexed ancestors;
  truncation fails closed), endpoint-less carriers derive exposure from any
  boundary parent, legacy evidence prefers real command carriers via the
  synthetic marker predicate, synthetic pipeline actions are described
  non-executing, pending enclosing commands count as future indexed owners,
  command views use cached occurrence/endpoint/edge ownership indexes including
  stream-exposed owners and unindexed shared-boundary ancestors while compound
  child connectors stay provenance-indexed only, capture exposure checks both
  endpoint directions, and facade evaluation reuses the evaluated view,
  combined redirects allocate distinct destinations per open, SSH remote
  effect folding deduplicates canonical-overflow `Unknown` markers, group connectors exclude stderr consumed by
  `|&` and instantiate its superseded active-open weakening, and existing
  ordinary self-duplication preserves active opens while move/absent
  self-duplication stays conservative. Canonical redirect target evidence uses a
  tighter cap than legacy evidence so massive here-string/here-doc payloads
  become unresolved truncated markers instead of starving structural facts.
  Dynamic/truncated and invalid network redirect targets are unresolved using
  shared host validation; they cannot establish a known complete path. Decoding/plumbing alone never emits an
  `execute` edge; execution sinks remain owned by issue #8.
- **Boundary and uncertainty semantics.** Trap-owned redirects are recorded on
  the pipeline stage's unindexed trap boundary occurrence; a leaf synthetic
  carrier occurrence (parented under the boundary) makes synthetic intents
  policy-visible without making handler commands inherit a sibling carrier's
  index, handler commands see shared trap redirect edges through boundary
  ancestry, and non-redirect trap boundaries retain `"trap"` provenance for
  listing captures. Shared boundary edges (pipes/group redirects) are distinguished
  from child-specific `compound` connectors, which follow only the child
  provenance owner; owner-only provenance retains unindexed ownership for
  compound producers while endpoint fallback admits only indexed-chain
  attribution, so nested sibling/capture leaks do not occur; unindexed boundary
  owners remain visible beneath indexed outer ancestors; group connectors
  also respect pipeline first/last exposure and immediate trap boundaries
  participate in substitution capture. Unowned boundary facts use precomputed
  command ancestry without sibling replication, unresolved occurrences
  propagate into views/edge facts (including edge-free remote uncertainty and
  projection completeness), remote SSH occurrence command indices are cleared
  on merge, and Bash descriptor moves/closures plus chained uncertainty remain
  conservative. Explicit redirects override both `|&` routes when stdout is
  redirected. Only active redirect-open edge IDs per descriptor are weakened
  when rebound; modifications and closures are not registered as active opens,
  moves invalidate active opens for the closed source, self-duplication reads
  pre-binding state before target creation, and command-origin effects use
  endpoints distinct from descriptor routing. Combined-output replacement
  invalidates active opens for both fds. Substitution capture connects only
  externally exposed pipeline stages whose streams are not overridden, and
  compound body connectors respect pipeline exposure and immediate trap
  listing boundaries.
- **Semantic equivalence projection.** `CanonicalGraph::project_equivalence`
  returns `CanonicalProjectionReport { projections, incomplete }` over
  connected directed paths from a File read, through transparent
  `stream_transfer` edges and ordered `decode`/`encode` transformations, to a
  File write. State identity includes route completeness; search exhaustion sets
  `report.incomplete` instead of silently truncating. It retains input identity,
  ordered transformations, output access semantics (truncate/append/read+write),
  and completeness; it erases output filename, intermediate plumbing, and exact
  operator/program spelling, which remain available on original edges/
  provenance. It is a semantic relationship projection, not a byte-for-byte
  equivalence claim; #8/#9 own concrete builtin/stream transformations and
  #11/#12/#14 build on these facts.

## Rationale

Pre-merge capture and ordered descriptor state preserve the provenance needed
for exact rules without changing legacy lowering, scoring, or effect surfaces.
Correlated record sets prevent false exact matches across unrelated edges.
Separating structural certainty from unresolved targets lets policies reject
unknown/possibly overridden routes while still seeing known operations. Keeping
the graph static and bounded preserves the checker-only safety boundary.

## Consequences

- `IR_VERSION` is 3; `IrPipeline` JSON includes `pipes`, and new redirect kinds
  appear in parser/lowering/tests. Multi-stage old JSON is intentionally not
  silently upgraded.
- Cedar schemas that enumerate execute context fields must add the canonical
  fields; policies without a schema continue to work. `context.canonical_*`
  is additive for schema-less policies but schema-breaking for strict custom
  schemas until updated.
- `DecisionFacts.canonical_edges`/`provenance` are populated for execute
  reasons; `DecisionFacts::for_command` remains graph-free, and
  `DecisionFacts::for_command_in_program` supplies graph facts.
- `RedirectIntent.network_operations` records all directions; the legacy
  `network_operation` field remains the first/primary direction for
  compatibility.
- Existing `Effect`/intent semantics remain authoritative; graph facts are
  static analysis evidence, not runtime verification. Command-specific
  stream transformations and execution sinks intentionally remain absent until
  #8/#9, so a graph may have read and write edges without a connected path.
- Ksh/Mksh `|&` and Fish `>|`/`<>` fail parsing explicitly; supported forms and
  rationales are documented in [IR Specification](../ir-spec.md).

## Links and verification

- Lean model: `lean/AbaloneProofs/CanonicalFlow.lean` (non-vacuous witnesses and
  `#print axioms`); `lean/AbaloneProofs/DecisionReasons.lean` canonical fact
  shapes. Proof mapping and limitations: [`lean/README.md`](../../lean/README.md).
- Rust implementation: `crates/abalone-syntax/src/{ir.rs,parser.rs}`,
  `crates/abalone-intent/src/intent/{canonical.rs,lower.rs,effects.rs,types.rs}`,
  `crates/abalone-policy/src/{reason.rs,cedar_engine.rs}`, `src/lib.rs`.
- Tests: `tests/canonical_flow.rs`, `tests/property_policy.rs` (canonical graph
  and overflow properties), `tests/decision_reasons.rs`, `tests/pipeline.rs`.
- Documentation: [IR Specification](../ir-spec.md), [Permissions & Cedar
  Policy](../permissions-spec.md), [Known Gaps](../known-gaps.md), [Security
  Model](../security-model.md), [Architecture](../architecture.md).
- Verification gates are run on the integrated commit; results are recorded in
  the project's `forge-check status`/review evidence.
