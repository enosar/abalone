# Security Model & Alpha Limitations

> **WARNING:** `abalone` is currently in **early alpha** and **cannot be relied upon for security yet**.

## Intended use

`abalone` is being built for a coding harness to decide whether shell commands
are safe to execute before the harness runs them. It:

- converts raw shell input into a constrained two-layer IR for the
  caller-supplied shell flavor (`sh`, `dash`, `ash`, `bash`, `zsh`, `ksh`, or
  `mksh`);
- resolves commands through source-inventory catalogs using an optional
  environment flavor hint (`Auto`, `Gnu`, `Bsd`, or `BusyBox`), attaches
  standardized intents, network targets (domains, IP addresses, ports), and
  effects, and scores risk (`0..=99`); and
- enforces explicit Cedar policies against syntax and intent IR.

`abalone` does not generate, escape, assemble, or execute commands. The caller
is responsible for execution, sandboxing, and invocation safety.

### Defense in depth

`abalone` is a single static-analysis layer and is **not sufficient on its own**
to secure a system. Treat an `allowed` decision as one input to an overall
security posture, not a proof of safety. Use it together with:

- firewall, egress-proxy, and network-segmentation rules;
- OS, container, or VM sandboxing with minimal filesystem and capability exposure;
- least-privilege users, service accounts, and permissions;
- secrets isolation and short-lived credentials;
- audit logging, monitoring, rate limits, and incident response;
- human review and policy testing for high-impact actions.

Static analysis can miss runtime behavior, dynamic values, parser/analyzer
gaps, TOCTOU changes, and misconfigured policies; those controls provide
independent containment and detection when `abalone` is wrong or bypassed.

## Current alpha limitations

### Static heuristics, not proof

Intent lowering and risk scoring are static heuristics, not a proof of runtime
behavior. When analysis cannot confidently classify a command, it emits
policy-visible `Effect::Unknown` and preserves conservative structured evidence.

`Effect::Unknown` is used for:

- external/unmodeled commands;
- dynamic `trap` handlers (emitted as shell-builtin `trap` with `ArbitraryExec`
  plus `Effect::Unknown`);
- dynamic or unresolved file targets (markers `.`/`./` and suffix `/.`/`/./`)
  and network targets (`unknown.invalid`/`unresolved`), or target text
  containing `$`, backticks, `{{`/`}}`, or `<(`/`>(`;
- dynamic positional operands on network-capable commands; and
- unresolved curl outputs: unresolved/overflowed `--expand-output` becomes `.`,
  unresolved `--expand-output-dir` marks the segment `output_dir_unresolved`
  and emits `.` for file/remote/list outputs, and unresolved auxiliary file
  targets (for example `--expand-cookie-jar`, dump-header, and write-out/aux
  long options) emit `.`. Dynamic short `-o` paths are covered by dynamic
  marker detection.

`Effect::Unknown` has category `"unknown"`; it is exposed as `context.has_unknown`
and as `"unknown"` in `context.effects`, and `Effect::describe` /
`evaluate().all_actions` render `unknown/unsupported analysis: ...`. Policies
should deny unknown analysis unless intentionally allowed; parser errors still
fail closed and deny authorization. See [Known Gaps](known-gaps.md).

Dynamic expansions and external binaries can perform actions not captured by
the catalog. External commands outside the catalog lower to `external_command`
with default risk (preserved as primary even with redirects), and policies
should deny what they cannot inspect.

Wrapper delegation (`busybox <applet>`, `env <command>`, clustered options,
attached/nested `env -S`, and unknown/ambiguous wrapper options lowering to
`ArbitraryExec`), Git remote/subcommand mutations and execution-sensitive
overrides, download output options and unresolved filenames, SSH forwarding and
jump destinations, Docker publication and daemon endpoints, and
`ncat`/`socat` execution options are modeled, but complex or unmodeled nesting
can still hide commands. Full lowering details are in the
[IR Specification](ir-spec.md).

### SSH inline remote commands are lowered heuristically

SSH words after the destination boundary are joined with spaces (matching
OpenSSH forwarding) and parsed/lowered with the invoking script's dialect.
Non-shell modes (`-s`, `-G`, `-N`, `-W`, `-O`, `-Q`, `-V`, `-Z`, or effective
`-o SessionType=none|subsystem` with first-value semantics) and empty joined
commands skip remote-command analysis. The remote shell's actual quoting,
aliases, and shell features may differ, so quoted or nested shell invocations
can hide operations just as they can in local analysis.

Remote effects/intents/tags/args are merged into the SSH command intent;
`affected_paths` is conservatively aggregated with local SSH redirects/logs
(not a remote-read-only signal). `remote_hosts` contains the lowercased
complete static SSH destination alias/host after expansion-aware userinfo
removal (only `ssh://` URIs normalized with empty/named service-port and
last-`@` handling; non-DNS, delimiter-bearing, root-dot, and bracketed aliases
preserved) and `HostName` override (`%h`/`%%` expanded before normalization
within the bounded synthesis budget), not jump hosts, forwarding destinations,
nested SSH destinations, or remote-command network domains.

Remote parse failures, dynamic remote programs, dynamic option names/values,
dynamic/unparseable transport hosts or `-o` config (including unresolved
SessionType precedence before suppression), and nesting beyond the
remote-command depth limit add `Effect::Unknown`; policies should deny
`context.has_unknown` unless intentionally accepting that gap. OpenSSH
option/config/URI parsing is modeled heuristically for tokenization,
`SessionType`, host/jump attribution, and transport ports: ambiguous
shell-expanded option clusters and malformed supported tokens fail closed with
`Unknown`, while unsupported or invalid option values outside that scope (for
example an out-of-range numeric `Port`) and version-specific or exotic OpenSSH
syntax not covered by these rules may differ. Treat this as a known limitation
and keep firewall and OS controls in place.

### Static prior-command history and network request bounds

Caller-supplied prior-command strings are untrusted context, never proof of
runtime state: parsing/lowering/evaluation is static, prior policy denials and
unknown/malformed outcomes are exposed as `history_*` facts, and all retained
prior state is marked `untrusted_prior`. Malformed or unknown prior commands
mark existing states uncertain rather than discarding them silently. Network
request facts are metadata-only (no DNS, network, filesystem inspection, or
execution); dynamic URLs never receive fabricated hosts or byte lengths.
Structured raw requests/canonical facts can contain sensitive text, while
human-facing actions and URL policy records follow credential-redaction rules;
never log or publish raw policy inputs/secrets.

### Raw network targets and sanitization

Raw IR network fields (`network_targets`, raw `IntentKind::NetworkSend` /
`NetworkReceive::targets`, and `Effect::Network::targets`) may contain URL
userinfo or query strings for policy matching.

- URL schemes are recognized only at the start of a candidate (an embedded `://`
  in a path or query is not a scheme) and compared case-insensitively for
  default ports.
- Authority parsing for URL and scheme-less candidates ends at the first `/`,
  `?`, or `#`; `@` is userinfo only within that authority.
- Credential operands consumed by centralized option arity (for example curl
  proxy/TLS/oauth options, aria2c proxy/RPC credentials, `ssh-keygen -N`/`-P`/
  `--new-passphrase`/`--passphrase` operands including clustered short options
  and attached `-f` arity, `gpg --passphrase*`, and `openssl` password/key
  operands) are filtered before file effects, affected paths, and action
  descriptions. Option-like filenames used as values remain targets where the
  tool treats them as filenames.
- Action and effect descriptions redact URL userinfo/query/fragment data for
  network and file targets while preserving host/port evidence where delimiters
  are unambiguous. Literal (quoted or escaped) expansion-looking spans
  (`$(...)`, `${...}`, `{{...}}`, backtick text) containing `@`, `?`, or `#`
  are treated as literal delimiters during sanitization rather than being
  skipped. Ambiguous one-byte special parameter spellings (`$@`, `$?`, `$#`)
  are conservatively treated as potential literal delimiters because lexical
  quoting is not present in rendered target strings.
- Rejected or dynamic DNS-resolution operands are preserved separately from
  classified domain/IP evidence in `raw_operands`, exposed to Cedar as
  `context.network_raw_operands` and as sanitized `[raw operands: ...]` action
  evidence. The DNS target-kind invariant over `network_targets` remains
  domain/IP-only.
- Explicit DNS query option values stay query names even when they resemble
  record types; nslookup attached query-type switches are excluded from query
  targets/raw operands; HTTPie value options are consumed before
  destination/method/request-item truncation; and transfer host/userinfo
  splitting ignores colons inside complete expansions.

Raw structured fields can therefore contain sensitive data. Callers must not
log raw IR fields without redaction.

### Command tags are static declarations

`CatalogEntry.tags` and `CommandIntent::tags()` assign one to three curated
primary-purpose tags per cataloged tool, with operational tags derived from
catalog intents and `shell_builtins` filling remaining slots. Wrappers expose the
union of wrapper and delegated-program tags. Tags are coarse tool-class
metadata, not behavioral proof: use intents/effects for actual operations, and
deny `context.has_unknown` for uncataloged commands (which have empty tags). Tag
classification is heuristic and may place multi-purpose tools differently. See
[Command Tags](command-tags.md).

### Flavor hints are declarations, not probing

`ShellDialect` and `IntentHints::flavor` come from the caller. `abalone` does not
inspect the host OS or shell to verify them, and catalog resolution uses static
source inventories (`GNU_COREUTILS`, `BSD_COREUTILS`, `BUSYBOX_APPLETS`, shell
built-ins, and `TOP_250_COMMANDS`) with a deterministic flavor fallback order. A
wrong flavor hint can select misleading flavor metadata or fail to reject
flavor-specific syntax. Shell-builtin family resolution also uses the selected
dialect's builtin inventory and treats qualified paths such as `/bin/echo` as
external commands. `lookup_catalog_entry` remains a dialect-agnostic catalog
view.

### Binary names and `PATH` are assumptions

`abalone` classifies commands by the binary name it sees (for example `curl`,
`rm`, `sed`, `tar`) and assumes the common GNU/BSD/BusyBox behavior and option
semantics for that name. Different versions, vendor builds, wrappers, aliases,
functions, or lookalike binaries may interpret flags or subcommands differently,
so analysis may not match the actual environment. Policies do not verify which
executable a bare command name resolves to. Keep `PATH` clean and trusted when
running analyzed commands, and consider requiring trusted absolute paths in
policies for security-sensitive tools.

### Parser acceptance is not complete analysis

Recognized parse errors and unsupported flavor extensions deny authorization.
This includes dialect extensions outside the `ShellDialect` feature matrix
(including `coproc` headers in non-supporting dialects), dynamic/non-static
`trap` signal operands, and dynamic `trap` handlers that cannot be statically
parsed. Parser budgets reject deeply nested or oversized input.

Nested substitution and recursive static `trap` handler errors are rebased with
UTF-8-boundary-safe spans (trap handlers through a decoded-to-raw source map).
`$-` is parsed as a special parameter expansion so dynamic trap signal/action
handling applies consistently. Bash single-operand named signal trap resets are
recognized case-insensitively (`trap INT`, `trap SIGINT`, `trap -- 'INT'`) without
confusing two-operand handlers such as `trap 'INT' EXIT`, while invalid
single-operand names remain conservative handlers. Numeric signal operands are
bounded to `0..=64` (out-of-range values reject fail-closed). Nonempty
whitespace/comment/newline-only `trap` handlers parse as empty valid handler
programs while empty top-level scripts remain rejected.

Other parser behaviors relevant to trust:

- Raw NUL bytes are rejected globally before tokenization, including inside
  quoted and unquoted here-document bodies.
- Unsupported dynamic braced parameter expansions containing `$` or backticks
  (other than `${$}`), executable braced forms containing whitespace/control
  characters, dynamic arithmetic commands/expansions containing `$(...)`,
  `${...}`, or backticks, and expanding here-documents with dynamic
  substitutions/control forms are rejected. Expanding here-document bodies are
  checked per `${...}` segment while ordinary parameter expansions remain
  accepted.
- Here-document delimiter validation rejects dynamic command/process
  substitutions (`$(...)`, backticks, `<(...)`, `>(...)`, including continued
  forms) fail-closed while preserving quoted literal delimiter text and balanced
  `${v:-'END'}` forms. Here-document matching uses Bash quote removal on the raw
  delimiter word without parameter expansion or canonical display formatting.
- ANSI-C quoting (`$'...'`) is recognized only outside double quotes, decodes
  recognized escapes before classification, truncates at NUL, and rejects
  non-ASCII byte escapes and malformed `\x`/`\u`/`\x{...}` forms. Bash/Zsh
  `$"..."` locale quoting parses as double-quoted content; `sh`/`dash`/`ash`
  keep `$` literal in locale quotes.
- Backslash-newline continuations are removed outside single quotes and quoted
  here-document bodies, including within double quotes. Continuations between
  `$` and a following construct, between variable identifier characters, and in
  arithmetic are skipped; continuations are resolved in redirect operators and
  unquoted heredoc delimiters. Line-continuation and substitution scanning
  charge parser work budgets so oversized input fails closed.
- `!` negation is reserved only in pipeline-leading positions; non-leading `!`
  remains an argument. Quoted or escaped keywords stay ordinary command words.
- `parse_script` may accept constructs whose full semantics are not modeled (for
  example unresolved dynamic words). Raw NUL rejection, parser depth/work
  budgets (64 nested scopes and 2,000,000 work units), canonical JSON depth
  checks, and fail-closed parsing do not turn accepted syntax into complete
  semantic analysis.

Unresolved dynamic values still cannot be known statically. See
[IR Specification](ir-spec.md) for the current parser contract and
[Decision 0008](decisions/0008-pr3-syntax-features.md) for syntax feature
rationale.

### Validation coverage gaps

Intent lowering does not emit a separate execute intent for every shell
construct (for example, static standalone arithmetic, dynamic command names, and
some nested redirect contexts). SSH inline remote commands are parsed and
merged into the outer SSH transport `CommandIntent`; their remote programs are
not separately submitted to Cedar `Action::"execute"`. Policies see the merged
transport context (`effective_program`, `intents`, `tags`, `effects`,
`affected_paths`, `domains`, `remote_hosts`, and `has_unknown`) instead.

Compound statement redirections, trap redirects, and assignment redirects are
represented explicitly:

- Effect-free redirects such as `2>&1` emit no synthetic `:redirect` command for
  compounds; redirect-only simple commands emit bounded synthetic `:redirect`
  intents (`WriteFiles`/`ReadFiles`, or `ControlFlowCheck` when effect-free)
  without program execution. A literal executable named `:redirect` remains
  external.
- Effect-free trap here-string/here-doc/descriptor-only redirects retain
  variable/command-substitution evidence and lowered `RedirectIntent` records
  attached once to the first static handler command intent (excluding nested
  substitution intents) or a synthetic `trap` intent, without inventing file
  effects. Constant-size presence flags reach later handler command intents.
- Dynamic trap handlers emit a conservative `ArbitraryExec` + `Effect::Unknown`
  intent. Trap prefix environment assignments emit policy-visible
  `EnvMutation` once on the first handler-depth/dynamic intent (key-free
  `env_mutation` markers and presence flags on later handler-depth intents,
  excluding nested substitution intents), or a synthetic `trap` assignment
  intent when no command exists. Redirect and assignment evidence are bounded;
  overflow preserves effectful redirects independently and fails closed with
  `Effect::Unknown` when over budget.
- Only Bash/Zsh `/dev/tcp` and `/dev/udp` file-opening redirects lower to
  network intents; other dialects treat those paths as files, and
  here-string/here-doc delimiters are never network redirects.
- Cedar therefore may not see every nested operation. Deny syntax that the
  checker cannot analyze.

### Cedar configuration and errors

`ValidationSpec` defaults to no Cedar schema and empty entities. `with_schema`
supplies a schema for entity loading and request construction, but policy
compilation does not type-check the policy set against it; policy/schema
consistency is the caller's responsibility. `Action::"syntax"` is forbid-only
unless `require_syntax_permit` is enabled. Cedar evaluation diagnostics errors
fail closed (`cedar_evaluation`/`cedar_syntax_evaluation`) even alongside a
matching permit. Validate policies independently and test them.

### Scoring is not authorization

`Abalone::score` and `Abalone::score_with_hints` return only the numeric risk
score (the hints affect lowering and scoring only) and do not apply Cedar
policies or the configured threshold. Use `Abalone::check` or
`Abalone::evaluate` for the merged decision.

### Decision reasons and author annotations are reporting metadata

Structured `DecisionReason` codes, categories, facts (including `SyntaxFacts`
for syntax checks and canonical edge/provenance facts for execute checks), and
generated summaries describe failed checks for callers
and LLMs; they do not change Cedar matching semantics or add enforcement.
Author `@id`/`@reason`/`@explanation`/`@advice` annotations are separate from
generated codes/facts/summaries and matched policy IDs and must not be trusted
as generated evidence. Generated summaries sanitize executable/program labels
and omit raw target/path/port/domain details and raw Cedar diagnostic text,
while raw structured facts may retain policy-visible sensitive target details
and diagnostics under existing contracts; legacy `ValidationViolation.detail`
is compatibility display text, not a sanitized rendering contract. Reasons are
emitted only for actual failed checks; `Unknown` evidence is supporting context
unless a policy denies it; parser/Cedar specification/pre-decision errors stay
`AbaloneError` variants. See
[Structured decision reasons](permissions-spec.md#structured-decision-reasons).

### Canonical dataflow is static analysis evidence

`IntentProgram.canonical` models accepted shell operator/stream/file structure
and command-origin file effects as a directed graph of occurrences, endpoints,
provenance, and edges. It is static analysis evidence only: it never resolves
runtime paths, `cwd`, variables, or filesystem state; dynamic/truncated targets
are unresolved and cannot establish a known complete route; explicit redirects
can make a pipe route only `possible`; and bounded evidence overflow marks the
graph incomplete and emits policy-visible `Unknown`. `canonical_operations`,
`canonical_matches`, and `canonical_target_matches` expose generic and
correlated exact facts to Cedar, while `CanonicalGraph::project_equivalence()`
returns `CanonicalProjectionReport { projections, incomplete }` for a
relationship abstraction over connected read → decode/encode → write paths
(not byte-for-byte or runtime equivalence); graph incompleteness and
projection-search exhaustion surface through `report.incomplete`, and per-view
fact materialization is bounded and fail-closed. Decoding/plumbing alone does not infer
execution; execution sinks and command-specific stream transformations belong
to later adapters. Ksh/Mksh `|&` and Fish `>|`/`<>` fail parsing explicitly
rather than being silently reinterpreted. Raw canonical facts and provenance
may contain sensitive target/path/argument text and must be treated like other
raw IR evidence.

### No OS sandboxing

`abalone` only validates command strings; it does not isolate processes,
filesystems, or network access.

### Lean proofs are model-level

Formal specifications in `lean/` cover abstract safety-check rules, standardized
intent/network semantics, environment flavor selection, the shell flavor
feature matrix, and the canonical dataflow/equivalence model (`CanonicalFlow.lean`).
They are not mechanically verified against the Rust implementation and do not
formalize the full shell grammar, catalog table, runtime behavior, or
arbitrary Cedar policy expressions. See
[Invariants.lean](../lean/AbaloneProofs/Invariants.lean),
[ShellSyntax.lean](../lean/AbaloneProofs/ShellSyntax.lean),
[CanonicalFlow.lean](../lean/AbaloneProofs/CanonicalFlow.lean), and
[DecisionReasons.lean](../lean/AbaloneProofs/DecisionReasons.lean).

### Alpha status

Interfaces and intent/risk classifications may change without compatibility
guarantees.
