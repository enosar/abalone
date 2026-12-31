# Permissions & Cedar Policy Specification

`abalone` uses [Cedar](https://www.cedarpolicy.com/) via `ValidationSpec`
(`crates/abalone-policy/src/cedar_engine.rs`) to evaluate Layer 1 **Syntax IR**
(`Action::"syntax"`) and Layer 2 **Intent IR** (`Action::"execute"`). See
[`examples/policies/`](../examples/policies/README.md) for a progression of
runnable policy examples from simple denylists to layered sandboxes.

The Cedar check plus the optional maximum risk threshold is the library's
combined safety decision: `Abalone::check` and `Abalone::evaluate` return
`allowed = true` only when no syntax, execute, or risk-threshold violations are
present. `Abalone::check_with_hints` and `Abalone::evaluate_with_hints` accept
`IntentHints` and expose the environment flavor hint to Cedar;
`Abalone::score_with_hints` accepts `IntentHints` only to lower intents for risk
scoring and does not evaluate Cedar or apply the risk threshold. `abalone` does
not generate or execute commands.

**Defense in depth:** these policies are one layer of protection and are not
sufficient on their own. An `allowed` decision does not replace firewall rules,
OS/container sandboxing, least-privilege permissions, secrets isolation, egress
controls, monitoring, or human review.

## How a decision is made

For each `Abalone::check` or `Abalone::evaluate` call:

1. Parse the script with the caller's `ShellDialect` into `IrProgram`.
2. Lower the syntax tree into `IntentProgram` using `IntentHints`.
3. Score the intent program on the `0..=99` risk scale.
4. Evaluate `Action::"syntax"` against the parsed syntax.
5. Evaluate `Action::"execute"` for every lowered `CommandIntent`. SSH inline
   remote commands are merged into the outer SSH transport `CommandIntent`
   rather than checked as separate execute intents (see [SSH inline remote
   commands](#ssh-inline-remote-commands)).
6. Apply the optional `ValidationSpec::max_risk_score`.

`allowed` is true only when the combined result has no violations. Violations
carry generated metadata (`rule`, `detail`) and, when matched policies have
annotations, human-readable `policy_ids` and `explanations`.

## Configuration

`ValidationSpec` is the policy/engine configuration:

| Item | Default / behavior |
| --- | --- |
| `policy_src` | Cedar policy set text (for example `permit(...) when { ... };` / `forbid(...);`). |
| `schema_src` | `None`. `with_schema` supplies a Cedar schema for entity loading and request construction, not policy-set type validation; policy/schema consistency is the caller's responsibility. |
| `entities_json` | Empty entities. `with_entities_json` opts in. |
| `principal` | `Abalone::Principal::"harness"`; override with `with_principal`. |
| `max_risk_score` | `None`; `with_max_risk_score(u8)` clamps to `0..=99`. |
| `require_syntax_permit` | `false`; `with_require_syntax_permit(true)` requires an explicit syntax `permit`. |

Important policy semantics:

- **`Action::"execute"` is default-deny.** Each lowered `CommandIntent` is
  allowed only when Cedar returns `Allow` (a matching `permit` and no matching
  `forbid`). `forbid` overrides `permit`.
- **`Action::"syntax"` is forbid-only by default.** Matching `forbid` policies
  deny syntax, while an explicit syntax `permit` is required only when
  `ValidationSpec::with_require_syntax_permit(true)` is set. In that mode, a
  missing syntax permit denies with the syntax denial rule.
- **`score` does not authorize.** `Abalone::score` and
  `Abalone::score_with_hints` only compute the risk score; they do not invoke
  Cedar or enforce `max_risk_score`. Cedar authorization and risk-threshold
  enforcement happen in `Abalone::check*` and `Abalone::evaluate*`.
- **One unified risk gate, five explained axes.** `context.risk_score` and
  `max_risk_score` use the upward-rounded saturating accumulation of all five
  axis scores, not their maximum. Rust results also expose `RiskScore::axes()`
  and axis-attributed factors/evidence; this does not add new Cedar context
  fields. Existing thresholds may need adjustment after the aggregation change.
  See [scoring rules](architecture.md#3-risk-scorer). No score can override a
  Cedar forbid, missing permit, parser error, or policy evaluation diagnostic.
- **Evaluation errors fail closed.** If Cedar reports any policy evaluation
  error (`response.diagnostics().errors()`), the request is denied with
  `cedar_evaluation` (execute) or `cedar_syntax_evaluation` (syntax), even when
  another policy would permit it. Request/context construction errors also fail
  closed (`cedar_context`, `cedar_request`, `cedar_resource`,
  `cedar_syntax_context`, `cedar_syntax_request`).
- **Parser acceptance is not complete analysis.** Accepted parser constructs may
  not be fully modeled, and intent lowering may not emit a separate execute
  intent for every shell construct. See [Security Model](security-model.md) and
  [Known Gaps](known-gaps.md).

## Policy-visible analysis and evidence

- **Unknown fallback.** Unmodeled/external commands, dynamic/unresolved file and
  network targets, and unresolved curl outputs add policy-visible
  `Effect::Unknown` (`context.has_unknown` and `context.effects.contains("unknown")`),
  preserving conservative structured evidence. File targets can use `.` / `./`
  and suffix markers `/.` / `/./`; network targets can use `unknown.invalid` /
  `unresolved`; target text containing `$`, backticks, `{{`/`}}`, or `<(`/`>(`
  is conservatively marked. Parser and unsupported-syntax errors fail closed and
  deny authorization rather than becoming `Unknown`.
- **`context.intents` is unordered.** It is a Cedar string set of all
  deduplicated standardized intent names. `context.intent` carries the
  deterministic primary intent. Use `allowed.containsAll(context.intents)` for an
  all-intents allowlist rather than checking only `context.intents.contains(...)`
  or the primary `context.intent`.
- **`context.tags` is unordered.** It is a Cedar string set of primary-purpose
  tags such as `cryptography`, `encoding`, `network`, or
  `programming_language_shells`. Use `context.tags.contains("cryptography")` in
  a `forbid` rule to denylist whole tool categories. Wrappers (`busybox`/`env`)
  expose the union of wrapper and delegated-program tags so tag denylists are
  not bypassed. Unknown commands have an empty tag set and remain subject to
  `context.has_unknown`. See [Command Tags](command-tags.md).

### Network and file evidence

Raw network target fields (`network_targets`, raw `IntentKind::NetworkSend` /
`NetworkReceive::targets`, and `Effect::Network::targets`) can retain URL
userinfo/query data for policy matching.

- URL schemes are recognized only at the start of a candidate (an embedded
  `://` in a path or query is not a scheme) and compared case-insensitively for
  default ports.
- Authority parsing for URL and scheme-less candidates terminates at the first
  `/`, `?`, or `#`; `@` is userinfo only within that authority.
- Credential operands consumed by centralized option arity (curl proxy/TLS/
  oauth options, aria2c proxy/RPC credentials, `ssh-keygen -N`/`-P`/
  `--new-passphrase`/`--passphrase` operands including clustered short options
  and attached `-f` arity, `gpg --passphrase*`, `openssl` password/key
  operands, and similar options) are filtered before file effects, affected
  paths, and action descriptions. Option-like filenames used as values remain
  file targets where the tool treats them as filenames.
- Rejected or dynamic DNS-resolution operands are retained separately in
  `raw_operands` (exposed to Cedar as `context.network_raw_operands` and as
  sanitized `[raw operands: ...]` action evidence) instead of fabricating a
  normalized domain or IP. Explicit DNS query option values stay query names
  even when they resemble record types; nslookup attached query-type switches
  are excluded from query targets/raw operands; HTTPie value options are
  consumed before destination/method truncation; and transfer host/userinfo
  splitting ignores colons inside complete expansions.
- Action and effect descriptions redact URL userinfo/query/fragment data for
  both network and file target descriptions while preserving host/port evidence
  where delimiters are unambiguous. Literal (quoted or escaped)
  expansion-looking spans (`$(...)`, `${...}`, `{{...}}`, backtick text)
  containing `@`, `?`, or `#` are treated as literal delimiters during
  sanitization rather than being skipped; ambiguous one-byte special parameter
  spellings (`$@`, `$?`, `$#`) are conservatively treated as potential literal
  delimiters because lexical quoting is gone in rendered strings. Raw structured
  fields remain policy-visible and may contain secrets, so callers must not log
  raw IR fields without redaction.

`Effect::describe` and `evaluate().all_actions` (the
`ScriptEvaluation::all_actions` field) render `unknown/unsupported
analysis: ...` for `Effect::Unknown`.

## Policy annotations and human explanations

Cedar policy annotations give rules author-defined names and human-readable
explanations. `abalone` reads:

- `@id("...")`: human-friendly policy ID (falls back to Cedar's generated
  `policyN` id when absent).
- `@reason("...")`, `@explanation("...")`, and `@advice("...")`: author text
  attached to matched policies, collected in that order.

```cedar
@id("deny-dangerous-or-unknown")
@reason("Dangerous operations and unmodeled commands are not allowed.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.intents.contains("delete_files") || context.has_unknown
};
```

Matched annotations are exposed on successful and denied decisions:

- `ValidationViolation.policy_ids` / `ValidationViolation.explanations`
- `CheckResult.policy_ids` / `CheckResult.explanations`
- `CommandEvaluation.policy_ids` / `CommandEvaluation.explanations`
- `ScriptEvaluation.policy_ids` / `ScriptEvaluation.explanations`

The violation `detail` string also appends matching explanations. Generated
metadata (policy IDs, violation rules, details) is always preserved; annotations
only enrich it. If no policy matches a permit for an execute check, the denial
remains `denied (no matching permit policy)` with no policy annotations.
`ValidationViolation` also provides `with_policy_feedback` for constructing
violations with annotations attached.

Structured reasons retain per-policy author annotations in
`DecisionReason.annotations`, separately from generated fields and
`DecisionReason.matched_policy_ids`. Generated codes, facts, summaries, and
policy IDs are never replaced by author text.

## Structured decision reasons

Actual failed checks produce structured `DecisionReason` values exposed on
`CheckResult.reasons`, `ScriptEvaluation.reasons`,
`CommandEvaluation.reasons`, and
`ValidationViolation.reason: Option<Box<DecisionReason>>`. Allowed decisions
have empty reasons and never include denial reasons. Reasons are
deterministically ordered by generated-code rank and deduplicated; overall
results aggregate syntax reasons, per-command reasons in script order, and
risk-threshold reasons. `Unknown` analysis evidence is a supporting fact, not a
reason code by itself, unless a policy separately denies it.

| Reason code | Category | Violation rule | Rank | Meaning |
| --- | --- | --- | --- | --- |
| `cedar_syntax_deny` | `syntax_policy_violation` | `cedar_syntax_deny` | 0 | Syntax denied by a matching Cedar `forbid`; matched policy IDs/annotations attached. |
| `cedar_syntax_no_matching_permit` | `syntax_policy_violation` | `cedar_syntax_deny` | 1 | `require_syntax_permit` enabled and no syntax `permit` matched. |
| `cedar_syntax_evaluation` | `cedar_evaluation_diagnostic` | `cedar_syntax_evaluation` | 2 | Syntax Cedar evaluation diagnostic (fail-closed). |
| `cedar_deny` | `cedar_forbid` | `cedar_deny` | 3 | Execute denied by a matching Cedar `forbid`; matched policy IDs/annotations attached. |
| `cedar_no_matching_permit` | `no_matching_permit` | `cedar_deny` | 4 | Execute default-denied with no matching `permit`. |
| `cedar_evaluation` | `cedar_evaluation_diagnostic` | `cedar_evaluation` | 5 | Execute Cedar evaluation diagnostic (fail-closed). |
| `risk_threshold` | `risk_threshold_exceeded` | `risk_threshold` | 6 | Risk score exceeded `ValidationSpec::max_risk_score`. |

`ValidationViolation.rule` and `detail` retain the existing compatibility
surface (`cedar_deny` covers both execute forbid and missing permit, and
missing syntax permit remains under `cedar_syntax_deny`), while structured
reason codes distinguish the actual failing check. Each reason carries:

- `code` and derived `category` (`ReasonCode`, `ReasonCategory`).
- Structured `DecisionFacts`: `program`, `delegated_program`, `intents`, `tags`,
  `effects` (categories), `affected_paths`, classified `targets` (kind/value),
  `affected_ports`, `domains`, `unknown_evidence`, optional `risk_score` and
  `risk_threshold`, optional `evaluation_diagnostic`, and optional `syntax`
  (`SyntaxFacts`: dialect, statement count, and `has_*` syntax feature flags,
  populated for syntax-policy and syntax-evaluation reasons). `canonical_edges`
  and `provenance` carry the command's canonical dataflow edge facts and
  matching provenance for execute reasons (`None` for syntax/risk reasons or
  graph-free fact construction). Each `CanonicalEdgeFact` includes endpoint
  labels (`source`, `target`), `relation` operation, `operator`, `program`,
  `delegated_program`, `flags`, `args`, `raw_target`, `access`, `append`,
  `unresolved`, `certainty`, and `remote`; occurrence/command indices are
  intentionally excluded so repeated identical commands retain equal reasons.
  Raw canonical target/operator/argument evidence may contain sensitive text.
- A `summary` derived only from the generated code and facts.
  Executable/program labels are sanitized for URL and credential display and
  bounded; raw target, path, port, domain, unknown-evidence, and Cedar
  evaluation diagnostic text are omitted from summaries (raw values remain in
  structured facts). Author annotations never replace the generated code,
  facts, summary, or matched policy IDs.
- Deterministically determined `matched_policy_ids` (matched forbid policy IDs
  for forbid reasons; empty for missing-permit, diagnostic, and risk reasons) and
  separate author `annotations` (`@reason`, `@explanation`, `@advice`).

Raw structured facts retain the same policy-visible target/path/detail values
exposed by existing IR/Cedar contracts (including raw network targets that may
contain userinfo/query data and raw Cedar diagnostic text). Generated summaries
omit those raw details and sanitize program labels; they are human-facing and
must not be treated as a sanitized copy of `ValidationViolation.detail` or raw
structured evidence. Legacy `ValidationViolation.detail` remains compatibility
display text and is not a sanitized rendering contract. Parser failures
(`AbaloneError::Parse`), Cedar specification/schema/entities/principal failures
(`AbaloneError::CedarSpec`), and pre-decision Cedar request/context failures are
reported as errors rather than policy reasons. `abalone` does not generate
replacement commands or runtime execution feedback.

## Cedar request model

### Execute requests

For each `CommandIntent` in `IntentProgram`:

- **Principal:** configured via `ValidationSpec::principal` (default
  `Abalone::Principal::"harness"`).
- **Action:** `Abalone::Action::"execute"`.
- **Resource:** `Abalone::Command::"<program>"`.
- **Context fields:**
  - `dialect`: shell flavor string — `"sh"`, `"dash"`, `"ash"`, `"bash"`,
    `"zsh"`, `"ksh"`, `"mksh"`, or `"fish"`.
  - `program`: command name spelling from the invocation. For wrappers this is
    the wrapper identity (`busybox`/`env`), and path-qualified executables keep
    their path.
  - `effective_program`: final path component of `delegated_program` when
    delegated, otherwise of `program`. Use this stable executable identity for
    tool checks across `env`/`busybox` wrappers and path-qualified invocations
    such as `/usr/bin/ssh`.
  - `delegated_program`: delegated target command name for wrappers, or `""`
    when not delegated. Policies can distinguish `program == "env"` from
    `delegated_program == "rm"`.
  - `remote_hosts`: Cedar string set of SSH transport hosts when an inline SSH
    remote shell command is present, otherwise empty. Contains the lowercased
    static destination alias/host (complete alias after expansion-aware
    last-`@` userinfo removal; only `ssh://` URIs are URL-normalized, with
    empty explicit or named service-port handling, and non-DNS,
    delimiter-bearing, root-dot, and bracketed aliases are preserved) and any
    `-o HostName` override (`%h`/`%%` tokens expanded before host handling
    within the bounded synthesis budget; other or oversized tokens fail closed).
    Quoted, partially quoted, and one-leading-`=` config keywords are accepted
    with OpenSSH closing-quote boundaries. Excludes jump hosts, forwarding
    destinations, non-shell SSH modes (`-s`, `-G`, `-N`, `-W`, `-O`, `-Q`,
    `-V`, `-Z`, or effective `-o SessionType=none|subsystem` with first-value
    semantics), and network domains contributed only by the remote command.
    Dynamic/unparseable host attribution, dynamic option names/values, and
    malformed or unresolved supported `-o` parsing (tokenization, `SessionType`
    precedence, and host/jump/port attribution) adds `Effect::Unknown` and
    prevents suppression from hiding it. Unsupported or invalid option values
    outside that scope are not exhaustively validated (for example an
    out-of-range numeric `Port` is not recognized as malformed).
  - `intent`: primary standardized intent name, defaulting to
    `"external_command"`. Values: `"read_files"`, `"write_files"`,
    `"modify_files"`, `"delete_files"`, `"network_send"`, `"network_receive"`,
    `"dns_resolve"`, `"network_listen"`, `"process_control"`,
    `"privilege_escalation"`, `"arbitrary_exec"`, `"system_inspect"`,
    `"text_output"`, `"control_flow_check"`, `"variable_assignment"`,
    `"external_command"`.
  - `intents`: Cedar string set of all deduplicated standardized intent names
    (unordered; the primary intent is also `context.intent`).
  - `tags`: Cedar string set of primary-purpose command tags; for wrappers, the
    union of wrapper and `delegated_program` tags.
  - `verbs`: Cedar string set of deduplicated standardized verbs — `"read"`,
    `"write"`, `"modify"`, `"delete"`, `"send"`, `"receive"`, `"resolve"`,
    `"listen"`, `"execute"`, `"signal"`, `"elevate"`, `"inspect"`, `"output"`,
    `"check"`, `"assign"`.
  - `family`: one of `"shared_coreutils"`, `"gnu_coreutils"`,
    `"bsd_coreutils"`, `"busybox"`, `"shell_builtin"`, `"external"`.
  - `flavor`: resolved command environment flavor — `"auto"`, `"gnu"`, `"bsd"`,
    or `"busybox"`.
  - `environment_flavor`: caller-supplied `IntentHints::flavor` — `"auto"`,
    `"gnu"`, `"bsd"`, or `"busybox"`.
  - `effects`: Cedar string set of annotated effect categories — `"file_read"`,
    `"file_write"`, `"file_delete"`, `"file_metadata"`, `"network"`,
    `"port_bind"`, `"process_signal"`, `"process_exec"`, `"privilege_change"`,
    `"env_mutation"`, `"system_read"`, `"unknown"`.
  - `affected_paths`, `network_targets`, `domains`, `ip_addresses`,
    `network_raw_operands`: Cedar string sets. `network_raw_operands` carries
    rejected/unparsed raw operands such as malformed DNS destinations without
    polluting classified domain/IP targets.
  - `affected_ports`: Cedar long set of port numbers.
  - `network_operations`: Cedar string set of `"send"`, `"receive"`, `"resolve"`,
    `"listen"`.
  - `has_network`, `has_dns`, `has_network_send`, `has_network_receive`,
    `has_network_listen`, `has_port_bind`, `has_file_write`, `has_file_delete`,
    `has_unknown`: Cedar booleans.
  - `flags`, `args`, `variables`, `env_keys`, `redirect_targets`: Cedar string
    sets (`args` contains positional arguments). `env_keys` includes prefix
    assignments, `env VAR=...` wrapper assignments, and declaration-builtin
    keys (`export`, `declare`, `readonly`, `local`, `typeset`, `set`, `read`,
    `getopts`, etc.) for this command; environment state is not propagated to
    later commands in the script.
  - `arg_count`, `risk_score`: Cedar longs (`risk_score` is in `0..=99`).
  - `has_pipe`, `has_conditional`, `has_redirect`, `has_write_redirect`,
    `has_variable`, `has_command_sub`, `in_subshell`, `in_background`: Cedar
    booleans.
  - `canonical_operations`: Cedar string set of canonical operation names
    (`"read"`, `"write"`, `"modify"`, `"delete"`, `"stream_transfer"`,
    `"decode"`, `"encode"`, `"execute"`) on edges involving this command
    (including nested substitution/remote operations attributed to its carrier).
  - `canonical_operators`: Cedar string set of exact provenance operators for
    those edges (`"command"`, `">"`, `">|"`, `">>"`, `"<"`, `"<>"`,
    `"2>&"`, `"2>&-"`, `"|"`, `"|&"`, `"<<<"`, `"$(...)"`, `"<(...)"`,
    `">(...)"`, `"compound"`, etc.).
  - `canonical_unresolved`: Cedar boolean, true when any view edge/endpoint is
    unresolved (dynamic/truncated target or unknown program).
  - `canonical_incomplete`: Cedar boolean, true when canonical evidence
    overflowed or any view route is only `possible`/`unresolved` (for example
    an overridden pipe).
  - `canonical_matches`: Cedar set of correlated records `{operation, operator,
    program, delegated_program}` built from the view's deduplicated compact
    `match_records` independently of bounded full edge-fact materialization.
    Exact rules should match a correlated record rather than independently
    combining `canonical_operations`/`canonical_operators`.
  - `canonical_target_matches`: Cedar set of correlated records `{operation,
    operator, target}` built from `target_match_records` using bounded raw
    target evidence and retained even when expensive edge-fact materialization
    is capped. If compact record materialization itself exceeds its bounded
    budget, `CanonicalCommandView.match_records_incomplete` is set and Cedar
    context construction fails closed instead of silently omitting exact
    facts (content-interned cache entries avoid repeated-identical redirect
    amplification).
  - `canonical_operation_targets`: Cedar set of operator-independent correlated
    records `{operation, target}` for file/network-correlated canonical
    operations such as read, write, delete, and modify. Use this projection for
    operation/target rules that must match every operator spelling (numbered,
    combined, append, or bidirectional opens). It shares the bounded compact
    record budget and fail-closed incomplete behavior above. Aggregate view materialization across an evaluation is
    bounded; retained command views, violation/command reasons, normalized
    reason copies, and check reasons share one budget, and exhaustion sets
    `CanonicalCommandView.view_budget_exhausted` or returns a fail-closed error
    instead of retaining unbounded per-command copies. Same-descriptor ordinary
    self-duplication preserves active opens; move/absent self-duplication stays
    conservative.

Strict custom Cedar schemas must add these fields; schema-less policies are
unaffected. Execute reason facts expose the same edge/provenance data via
`DecisionFacts.canonical_edges` and `DecisionFacts.provenance`; `evaluate()` also
returns the full graph on `ScriptEvaluation.intent_ir.canonical` and the
per-command `CanonicalCommandView` on `CommandEvaluation.canonical`.

### Canonical dataflow context

`IntentProgram.canonical` is a static directed graph of shell command/group/
substitution occurrences, endpoints, provenance, and edges. It is a conservative
analysis layer, not runtime state: `>`/`>|`/`>>` produce write edges (truncate/
clobber/append), `<` produces read, `<>` produces both read and write, `&>`/`&>>`
bind combined output, descriptor duplication (`2>&1`) snapshots the current
binding, `n>&-` closes without a file write, `|` connects producer stdout to
consumer stdin, and `|&` additionally connects stderr. Explicit redirects make
the corresponding pipe route only `possible` (`canonical_incomplete`). Typed
endpoints cover heredocs/here-strings, command/process substitutions, compound
boundaries, subshells/brace groups, closed descriptors, unknown targets, and
network `/dev/tcp`/`/dev/udp` redirects; SSH remote commands are represented
with `remote = true` under the outer SSH carrier.

Generic canonical policies use the operation set:

```cedar
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.canonical_operations.contains("write")
};
```

Exact rules correlate provenance on the same edge:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.canonical_matches.contains({
        operation: "write",
        operator: ">",
        program: "echo",
        delegated_program: ""
    })
};
```

`canonical_operations.contains("write")` catches redirects and command-origin
writes such as `tee`; exact matching can distinguish the operator (`>` vs `>|`
vs `|`), program/wrapper delegation, and bounded raw target through
`canonical_target_matches`. It cannot turn two unrelated edges into a match.
Policies should deny `context.canonical_incomplete`/`context.canonical_unresolved`
when they require deterministic known connectivity.

`CanonicalGraph::project_equivalence()` returns
`CanonicalProjectionReport { projections, incomplete }` (Rust API), defining
semantic equivalence over a connected directed read → decode/encode → write
path, abstracting output filename, transparent plumbing, and exact
operator/program spelling while preserving input identity, transformation
order, output access semantics, and per-projection completeness.
`incomplete` reports graph incompleteness or exhaustion of the bounded
projection-state search. Per-command canonical fact materialization is also
bounded; overflow sets `canonical_incomplete` rather than materializing
unbounded cloned flags/args, while compact correlated match records remain
available for exact Cedar rules (shared interned strings; bounded effective
record bytes fail closed). Provenance fact materialization is bounded with
`canonical_incomplete` on overflow. Unresolved occurrence evidence participates
in projection completeness. It is not byte-for-byte equivalence and does not
imply execution; decode/plumbing alone never emits an `execute` operation.

### Network request context

Execute context exposes the ordered request model (issue #11), independently of
legacy deduplicated target sets:

- `network_request_records`: Cedar set of `{program, delegated_program, host,
  method, direction, url, url_length, unresolved}` (full records; `url_length`
  is `-1` when dynamic/unresolved).
- `network_request_matches`: Cedar set of `{program, delegated_program, host,
  method, direction}` for correlated exact request rules.
- `network_payload_records`: Cedar set of `{program, delegated_program, host,
  method, direction, payload, source}`; `network_payload_matches` is the
  compact `{program, delegated_program, payload, source}` projection.
- `network_directions` (`send`, `receive`, `bidirectional`, `listen`,
  `resolve`), `network_payloads` (`url_query`, `header`, `cookie`, `auth`,
  `body`, `form`, `file`, `stdin`, `config`), `network_url_lengths` (known
  literal URL byte lengths), `network_max_url_length` (0 when none known), and
  `network_request_count`, and `network_incomplete` (true when Cedar payload
  projection hit its retained-byte budget).

Raw URL values are credential/query/fragment-redacted in these policy facts while
matching the existing action-redaction conventions (legacy structured network
targets retain their own raw evidence); literal URL byte length is computed from
the source spelling before redaction. Dynamic/unresolved requests leave
`url_length == -1` and never invent host/length matches. Proxy/resolver endpoints
remain in legacy network target evidence but are not counted as application
request occurrences. Policies can cap URL length or deny outward payloads:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.network_max_url_length > 2048 ||
    context.network_payloads.contains("file") ||
    context.network_payloads.contains("stdin")
};
```

### Prior-command history context

Only `check_with_history` /
`check_with_hints_and_history` and `evaluate_with_history` /
`evaluate_with_hints_and_history` attach history context; existing stateless
methods omit all history fields. Passing `&[]` is explicitly empty history
(history present, current request counts as 1), while omitting history has no
history fields at all. Guard optional repetition fields with
`context has history_matching_requests`.

- `history_present`, `history_untrusted_prior`, `history_prior_command_count`,
  `history_malformed`, `history_denied`, `history_unknown`,
  `history_incomplete`.
- `history_facts`: set of relation labels (`execution_of_prior_file`,
  `download_to_execution`, `decoded_to_execution`,
  `read_of_prior_downloaded_file`, `read_of_prior_file`).
- `history_edges`: correlated records `{relation, target, raw_target,
  provenance, program, delegated_program, source_url, untrusted_prior}`.
- `history_prior_states` / `history_current_states`: path-state records
  `{path, raw_path, provenance, program, delegated_program, source_url,
  executable, uncertain, untrusted_prior, written_by_prior_command}`.
- `history_matching_requests`, `history_matching_run` (maximum across current
  concrete request signatures; absent when the current command has no concrete
  request or when history is omitted), plus `history_request_matches` records
  `{program, outer_program, delegated_program, host, method, direction,
  matching_requests, matching_run}`. Repetition signatures use canonical
  wrapper-resolved program, host, normalized method, and direction; dynamic/
  unknown URLs never fabricate a match. Prior commands are untrusted for run/
  total counting; policy thresholds remain author-authored.

```cedar
permit(principal, action == Abalone::Action::"syntax", resource);
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context has history_matching_requests &&
    context.history_matching_requests >= 5 &&
    (context.program == "curl" || context.delegated_program == "curl")
};
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context has history_present &&
    context.history_facts.contains("download_to_execution")
};
```

Versioned executable generic/exact/adversarial fixtures live in
[`tests/fixtures/policy_cases/`](../tests/fixtures/policy_cases/README.md);
they are test data, not a runtime default policy pack.

### Syntax requests

`Action::"syntax"` uses the configured principal and resource
`Abalone::Shell::"<dialect>"`. Its context contains `dialect`,
`statement_count`, and syntax feature flags derived recursively from the parsed
`IrProgram` (including substitutions and modifier words):

`has_pipe`, `has_and_or`, `has_if`, `has_loop`, `has_case`, `has_function`,
`has_arithmetic`, `has_extended_test`, `has_process_sub`, `has_heredoc`,
`has_subshell`, `has_brace_group`, `has_background`, `has_negation`,
`has_variable`, `has_command_sub`, and `has_redirect`.

## Policy patterns and examples

### All-intents allowlist and flavor hints

```cedar
permit(principal, action == Abalone::Action::"execute", resource) when {
    ["read_files", "text_output"].containsAll(context.intents) &&
    context.flavor == "bsd" &&
    context.environment_flavor == "bsd" &&
    !context.has_dns
};
```

A primary-only shorthand such as
`["read_files", "text_output"].contains(context.intent)` is weaker:
`curl -o out URL` has primary `network_send` plus secondary `write_files`, and
`git clone URL` has primary `network_send` plus secondary `write_files`. Checking
only `context.intent` can miss writes or other secondary effects. Prefer
`containsAll(context.intents)` or explicit prohibitions
(`!context.has_file_write`, `!context.has_network`) when denying secondary
effects.

### SSH inline remote commands

Inline SSH remote commands (for example `ssh user@prod cat /etc/passwd` or
`ssh user@prod 'cat /etc/passwd'`) are parsed and lowered with the invoking
script's shell dialect after SSH's remaining arguments are joined with spaces.
Their intents, effects, tags, flags, positional arguments, environment keys,
redirects, variables, and unknown evidence are merged into the SSH transport
command intent, while `context.remote_hosts` preserves only the SSH transport
hosts. Remote programs are **not** separately submitted to Cedar
`Action::"execute"`: policies authorize the transport command using the merged
context facts and must deny `context.has_unknown` (or inspect the merged
intents/effects/tags/paths) to restrict remote commands. `context.affected_paths`
is conservatively aggregated across local SSH redirects/logs and merged remote
effects (it is not a remote-read-only signal). Only the outermost SSH transport
host is exposed; nested SSH destinations are analyzed for effects but are not
added to `context.remote_hosts`.

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" && context.has_unknown
};
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" &&
    (
        context.remote_hosts.contains("prod") ||
        context.remote_hosts.contains("staging")
    ) &&
    context.affected_paths.contains("/etc/passwd")
};
```

Remote-command network domains remain visible in `context.domains` but never
enter `context.remote_hosts`. Malformed or dynamic remote commands, unresolved
host/option configuration, and excessive remote nesting add `Effect::Unknown`.
OpenSSH option/config/URI parsing is heuristic: ambiguous shell-expanded option
clusters and malformed supported configuration tokens fail closed, while
unsupported or invalid option values outside the modeled host/jump/port/
`SessionType` attribution (for example an out-of-range numeric `Port`) and
exotic or version-specific syntax are documented limitations to pair with
firewall and sandbox controls.

### Deny unclassified analysis (recommended default)

Policies should deny unknown analysis unless intentionally allowing it:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown || context.effects.contains("unknown")
};
```

Policy authors may instead deliberately allow `Unknown` for an accepted tool or
workflow, or use `context.effects.contains("unknown")` / `context.has_unknown` in
more selective rules. Parser errors still fail closed and deny authorization and
are not represented as `Unknown`. See [Known Gaps](known-gaps.md).

### Tag denylist

```cedar
permit(principal, action == Abalone::Action::"execute", resource);

forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.tags.contains("cryptography") ||
    context.tags.contains("encoding")
};
```

Tag denylists are coarse tool-category filters. Use intents, effects, paths,
domains, IP addresses, and ports to restrict specific behavior, and deny
`context.has_unknown` separately for uncataloged tools.

## Harness integration: `abalone-hook`

The `abalone-hook` binary wraps the library for pre-execution hooks; see
[Pre-execution hook](../README.md#pre-execution-hook) for installation and
harness snippets. Its contract is:

- Claude Code, Codex, and Gemini CLI hook JSON: exit `0` allows; exit `2`
  blocks or reports errors with the reason on stderr.
- Cursor hook JSON: prints Cursor's `{ "permission": "allow" | "deny", ... }`
  response to stdout and exits `0`.
- Raw command input (stdin or `--command`): exit `0` allows; exit `1` blocks or
  reports errors with stderr.
- Non-shell tool JSON exits `0` without analyzing a command.
- Options: `--policy` (`ABALONE_POLICY`), `--shell` (`ABALONE_SHELL`),
  `--flavor` (`ABALONE_FLAVOR`), `--max-risk` (`ABALONE_MAX_RISK_SCORE`),
  `--command`, and `--verbose`.
- Missing/invalid policy files, analysis errors, and unparseable hook input fail
  closed in the harness-appropriate way.

The hook binary is a convenience wrapper; policies should still be tested with
the library and combined with independent defense-in-depth controls.
