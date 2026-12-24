# 0015 — Remaining issue series: builtins/streams, network/history models, and fixture contract

- **Date:** 2026-12-24
- **Status:** Accepted
- **Decision source:** Erik's request to document review blockers as issues and
  then continue/implement all remaining open issues from #7 onward, including
  contributor issues #15–#36; issues #7/#8/#9/#11/#12/#13/#14 series completion
  and contributor bug fixes.
- **Builds on:** [0013](0013-canonical-dataflow-edges.md),
  [0014](0014-contributor-precision-and-wrapper-lowering.md).

## Context

The canonical graph foundation (#7) existed, but builtin/stream/execution-sink
ownership (#8/#9), ordered network request facts (#11), symbolic prior-command
history (#12), repeated-request history facts (#13), and a checked executable
fixture corpus (#14) were not implemented. Contributor/reviewer issues #15–#36
also documented parser acceptance, path/context precision, wrapper gaps,
read-write descriptor/connector handling, bounded exposure/ancestor evidence,
archive/system/cloud classification, and focused tests. Reviewer findings from
the canonical-flow review were tracked as issues and retained as regression
cases or documented issues.

## Alternatives considered

1. **Leave canonical facts diagnostic-only and make policies rely on legacy
   intents.** Rejected: generic write/delete/read policies must catch redirects
   and command producers uniformly, while exact policies need correlated
   provenance and history facts.
2. **Resolve runtime filesystem/network state in history.** Rejected: abalone is
   a static checker; caller-supplied prior strings are untrusted static input.
3. **Hardcode repetition thresholds or ship a runtime policy pack.** Rejected:
   thresholds remain policy-authored; fixtures are checked-in test data only.
4. **Reject dynamic interface forms only.** Rejected where parsing is safe: valid
   dynamic Bash/Fish forms parse and carry policy-visible `Unknown`; Fish
   `(cmd)` substitution remains explicitly fail-closed.
5. **Traverse all compound connector siblings for exposure.** Rejected:
   sibling-to-sibling traversal caused quadratic amplification; exposure is
   restricted to relevant ancestry/non-sibling boundaries with a fail-closed
   visit/candidate budget.

## Choice

- **Builtin/stream/execution semantics (#8/#9):** canonical endpoint kinds
  `literal`, `variable`, `execution`; producer/binding/stream transfers for
  `echo`/`printf`/`read`/`mapfile`/`readarray`/`cat`/`tee`/`cp`/`install`/`mv`/
  `dd`/`truncate`; `base64` decode/encode transformation edges; parent-scoped
  execution sinks for `exec`/**eval**/`source`/`.` and shell interpreters
  (command string, script path, or stdin/heredoc/here-string/pipeline), with
  recursive script lowering bounded by depth and merged local facts. Literal same-script write-then-execute shares the file endpoint for a
  connected write→read→execute path. `exec` and `eval`/shell text are lowered
  recursively; lookup-only `command -v` stays non-executing.
- **Network request occurrences (#11):** `IntentProgram.network_requests`
  retains ordered occurrences before target dedup with canonical/delegated
  program identity, host, method, direction, payload categories/sources, raw
  credential-redacted URL, literal UTF-8 byte length (absent when dynamic), flags,
  and ports. `curl --next` segments/duplicate URLs retain order; proxy/resolver
  endpoints are excluded from request occurrences; wrappers preserve canonical
  identity. Catalog coverage inventory classifies all network-capable commands
  into http/transfer/dns/remote extractors or explicit conservative fallback.
  Cedar exposes full and compact correlated request/payload record sets,
  direction/payload sets, URL length set/cap facts, and request count.
- **Symbolic history (#12):** facade history APIs accept raw prior strings;
  omitted history leaves all history fields absent while explicit `&[]` marks
  history present. Prior programs are parsed/lowered/evaluated statically; the
  symbolic state tracks normalized (no `..`/cwd/home/symlink resolution) paths,
  provenance labels, producer metadata, source URL, executable/uncertain state,
  and transfer rules for overwrite/append/delete/rename/copy/modify/conditional
  writes. Malformed/denied/unknown prior outcomes set visible flags and mark
  states uncertain; every prior state is `untrusted_prior`. Current commands
  get cross-boundary facts (`execution_of_prior_file`, `download_to_execution`,
  `decoded_to_execution`, `read_of_prior_downloaded_file`, `read_of_prior_file`)
  and path-state context without mutating current effects/graph.
- **History repetition (#13):** signatures are `(canonical program, host,
  normalized method, direction)` ignoring wrappers/payloads; totals count
  matching occurrences across history plus current command; runs count
  consecutive matching command-string units ending at current and reset on
  nonmatching/unknown/malformed intervening commands. Per-signature records and
  scalar max counts/runs are exposed under guarded fields (`has
  history_matching_requests`); omitted history has no synthetic counts; dynamic
  URLs never fabricate matches; thresholds remain author-authored.
- **Fixtures (#14):** versioned manifest
  `tests/fixtures/policy_cases/v1/cases.json` plus `tests/policy_fixtures.rs`
  executes generic/exact/adversarial valid cases with generated reason-code,
  annotation, canonical edge, network request, history relation, and repetition
  assertions; invalid policies assert `AbaloneError::CedarSpec` at
  construction. No runtime default policy pack is introduced.
- **IR/parser/classifier fixes (#15–#36):** `IrRedirect.here_doc_expanding`
  preserves quoted-delimiter expansion mode; loop/case dynamic arithmetic and
  compound expanding heredocs emit policy-visible `Unknown`; Fish scans
  unsupported constructs quote-aware and parses `and`/`or` lists while
  rejecting `(cmd)` fail-closed; sed separates script/file operands and find
  defaults implicit root to `.`; wrappers parse timeout clusters/command
  lookup/docker global flags and launch `stdbuf`/`builtin`/`taskset`/`ionice`/
  `chrt`/`kubectl`/`docker|podman run`/`su -c`/`find -exec`; system/disk/awk and
  archive/compression tools gain option-aware intents; read-write duplication
  and inherited nonstandard connectors preserve both directions; exposure
  traversal blocks sibling amplification with bounds; `affected_path_ancestors`
  and `file_names` materialization are byte/count-bounded and fail closed.
- **Review hardening:** request extraction is gated to network-capable
  commands and enforces occurrence/retained-byte budgets before cloning
  destination metadata; payload links preserve category/source correlation;
  history admission is bounded before parsing/lowering and applies the
  configured risk threshold to prior denial; denied/conditional/remote
  transitions preserve possible downloaded provenance; pipeline downloads
  propagate through canonical stream edges; octal/`-x` chmod modes, dd
  descriptor/operand bridges, shell `-c` option clusters, dynamic shell text,
  mount bulk operations, find `-files0-from`, wrapper launcher option prefixes,
  and delegated literal paths are handled conservatively. Dedicated negative
  coverage lives in `tests/review_hardening.rs`.
- **Lean 4:** `lean/AbaloneProofs/RemainingFeatures.lean` models builtin stream
  projection/execution ownership, base64 equivalence and write→execute path,
  network direction/payload/length/conservative unknown, history state
  transitions/cross-command facts/untrusted provenance, and repetition
  signature counting/run recurrence/no-history boundaries, with non-vacuous
  `decide`/proved witnesses and `#print axioms` audit. Proofs are abstract
  models, not mechanical refinement proofs of Rust.

## Rationale

The layer remains conservative and static: uncertainty and unsupported syntax
fail closed or surface `Unknown`; exact/generic policy surfaces share one
correlated model; history is explicitly untrusted; evidence materialization and
traversal are bounded; tests+fictures make the intended contract executable.

## Consequences

- Execute Cedar schemas must add network-request/history fields if they
  enumerate context. History fields are absent for existing stateless calls;
  policies referencing them must guard with `context has ...`.
- Network request extraction has documented conservative fallbacks; history
  analysis does not resolve runtime filesystem state or `..`; shell recursion
  is depth-limited; fixtures are test data only.
- Existing canonical tests were updated where new write/echo edges or implicit
  find `.` roots changed deliberate expected facts; contributor/regression
  suites and `tests/policy_fixtures.rs` protect the new behavior.

## Residual limitations from review rounds

Static review hardening converged over three passes (`b182833`, `c98b990`,
`1a1ba5f` and follow-ups): request/history admission and projection budgets,
correlated payload links, fail-closed dynamic shell/mount/archive/descriptor
handling, and wrapper entrypoint/launcher semantics were tightened. Remaining
approximations are intentionally bounded and fail-conservative rather than
runtime-complete: remote SSH carrier redirects share the command's redirect
list, `read -u`/`mapfile -u` descriptor edges are modeled symbolically without
runtime fd resolution, and duplicate URL-token occurrence ordering relies on
the network candidate projection. These are model limitations to revisit if
policy precision requires them; safety behavior remains fail-closed and
symbolic history is never treated as trusted runtime state.

## Links and verification

- Lean: `lean/AbaloneProofs/RemainingFeatures.lean`; correspondence in
  [`lean/README.md`](../../lean/README.md).
- Rust/tests: `crates/abalone-intent/src/intent/{request.rs,history.rs,lower.rs,classify.rs,canonical.rs,effects.rs,wrappers.rs}`,
  `crates/abalone-policy/src/cedar_engine.rs`, `src/lib.rs`,
  `tests/{builtin_stream_flow.rs,network_requests.rs,history_analysis.rs,policy_fixtures.rs,remaining_issues.rs,contributor_issues.rs,canonical_flow.rs,review_hardening.rs}`.
- Fixtures: [`tests/fixtures/policy_cases/README.md`](../../tests/fixtures/policy_cases/README.md).
- Docs: [IR Spec](../ir-spec.md), [Permissions](../permissions-spec.md), [Security Model](../security-model.md), [Known Gaps](../known-gaps.md).
