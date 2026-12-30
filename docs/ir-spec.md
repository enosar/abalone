# IR Specification

`abalone` has two intermediate representations:

1. **Syntax IR** (`crates/abalone-syntax/src/ir.rs`) — a deterministic,
   cloneable shell syntax tree (`IrProgram`).
2. **Intent IR** (`crates/abalone-intent/src/intent/`) — a semantic view of the
   commands in that tree (`IntentProgram`).

Both IRs are comparable and deterministic. `IrProgram` round-trips through
canonical JSON via `canonical_serialize` and `from_canonical_json`.

The formal models in [Invariants.lean](../lean/AbaloneProofs/Invariants.lean),
[CanonicalFlow.lean](../lean/AbaloneProofs/CanonicalFlow.lean), and
[ShellSyntax.lean](../lean/AbaloneProofs/ShellSyntax.lean) define the
standardized intent, canonical dataflow/equivalence, network, environment
flavor, shell flavor feature, and safety-check rules at an abstract level.

## Layer 1 — Syntax IR

### Shell flavors (`ShellDialect`)

`parse_script(script, dialect)` takes the shell flavor explicitly. The
`ShellDialect` variants are `Sh`, `Dash`, `Ash`, `Bash`, `Zsh`, `Ksh`, `Mksh`,
and the retained legacy `Fish` variant. Canonical names are `sh`, `dash`, `ash`,
`bash`, `zsh`, `ksh`, `mksh`, and `fish`; `FromStr` also accepts `ksh93` for
`Ksh`.

`ShellDialect` exposes capability methods such as `is_posix_compatible`,
`supports_posix_functions`, `supports_variables`, `supports_conditionals`,
`supports_loops`, `supports_function_keyword`, `supports_extended_test`,
`supports_arithmetic_commands`, `supports_process_substitution`,
`supports_here_strings`, `supports_select`, and `supports_repeat`.

| Feature | `Sh` / `Dash` / `Ash` | `Bash` / `Zsh` / `Ksh` / `Mksh` | `Zsh` only | `Fish` |
| --- | --- | --- | --- | --- |
| POSIX functions (`name() { ... }`) | yes | yes | — | no |
| Variables, assignments, expansions | yes | yes | — | no |
| Conditionals (`if`, `case`, and logical/background operators) | yes | yes | — | no |
| Loops (`for`, `while`, `until`) | yes | yes | — | no |
| `function` keyword | rejected | yes | — | rejected |
| Extended test `[[ ... ]]` | rejected | yes | — | rejected |
| Arithmetic command `(( ... ))` | rejected (parses as nested subshells if valid POSIX) | yes | — | rejected |
| Arithmetic `for (( ... ))` | rejected | yes | — | rejected |
| Process substitution `<(...)` / `>(...)` | rejected | yes | — | rejected |
| Here-string `<<<` | rejected | yes | — | rejected |
| `select` loop | rejected | yes | — | rejected |
| `coproc` | rejected | yes | — | rejected |
| `repeat` loop | rejected | rejected | yes | rejected |

All POSIX-compatible flavors parse the full syntax tree: functions, variables
and `KEY=VALUE` assignments, parameter expansions, conditionals, loops,
pipelines, lists, subshells, brace groups, command substitutions, arithmetic
expansion `$(( ... ))`, `trap` signal handlers (with statically parsed handler
programs in any dialect), and redirections.

Unsupported extensions return `ParseError`. This includes newline-terminated
here-strings and `;;&` in POSIX flavors, and bare `coproc` header forms
(including simple-command coprocesses such as `coproc echo hi`) in
`Sh`/`Dash`/`Ash`, while quoted/escaped `coproc` remains an ordinary command
word. In non-supporting dialects, `select`/`repeat` remain available as ordinary
command or function identifiers unless used in loop syntax (`select var in ...`,
`repeat count do ...`/`repeat count { ... }`). Zsh `repeat` supports both
`do ... done` and the alternate sublist form (`repeat 3 { echo hi; }`).

### Parser limits and diagnostics

- Parsing is limited to **64 nested scopes** and **2,000,000 work units** per
  thread. Nested command/process/backtick substitutions, parameter-expansion
  modifiers, Zsh alternate `repeat` bodies, and recursive coprocess bodies share
  the scope and work budget.
- Every parse endpoint enforces a compositional syntax-tree depth budget by
  computing the canonical JSON container depth of the complete IR, including
  nested `CommandSub`/`ProcessSub`/handler programs. Trees deeper than
  `64 * 12 + 64` nested objects/arrays are rejected with `ParseError`.
- `IrProgram::from_canonical_json` enforces the same canonical JSON depth limit
  iteratively before decoding, and disables serde's default recursion limit only
  after that bound has passed.
- Nested substitution errors are rebased to enclosing byte offsets with
  UTF-8-safe spans. Static `trap` handlers are mapped from decoded handler bytes
  back to raw enclosing source.
- Raw NUL bytes are rejected globally before tokenization, including inside
  quoted and unquoted here-document bodies.
- Backslash-newline continuations are removed outside single quotes and quoted
  here-document bodies (including inside double quotes) before tokens and words
  are formed. Logical continuations are handled in redirect operators, heredoc
  delimiters, arithmetic, parameter modifiers, and lookahead for `!` negation
  and process substitutions.
- Dynamic or unsupported constructs fail closed: unsupported dynamic braced
  parameter expansions (other than `${$}`), executable braced forms containing
  whitespace/control characters, dynamic arithmetic commands/expansions
  containing `$(...)`, `${...}`, or backticks, dynamic `trap` signal operands,
  and expanding here-documents with dynamic substitutions or control forms are
  rejected. Quoted here-document bodies preserve physical lines; expanding
  bodies are checked as logical lines.
- Empty top-level scripts are rejected. Nonempty whitespace/comment-only static
  `trap` handlers are accepted as empty valid handler programs. Explicit
  redundant semicolons where a statement is required are rejected.

See [Decision 0008](decisions/0008-pr3-syntax-features.md) for the PR #3 syntax
feature rationale and `tests/pr3_syntax.rs` for coverage.

### Syntax tree types

- `IrProgram { statements: Vec<IrStatement> }` — top-level program.
  - `canonical_serialize() -> String`
  - `from_canonical_json(json: &str) -> Result<Self, ParseError>`
  - `collect_dynamic_expressions() -> Vec<DynamicExpression>`

- `IR_VERSION: u32 = 3` identifies the IR schema. Version 3 adds explicit
  pipeline connector identity to `IrPipeline` and the `>|`/`<>` redirect kinds.
- `SourceSpan { start, end, line, column }` records byte offsets and 1-based
  line/column positions.
- `DynamicExpression { kind, role, quoted }` and `DynamicKind`:
  `VariableExpansion { name, has_modifier }`,
  `ArithmeticExpansion { expr }`, `CommandSubstitution`,
  `ProcessSubstitution { is_output }`.

### Operator dialect rules

The parser retains exact operator identity while preserving dialect gates:

| Operator | Sh / Dash / Ash / Ksh / Mksh | Bash / Zsh | Fish |
| --- | --- | --- | --- |
| `\|` | accepted (`IrPipelineOp::Pipe`) | accepted (`Pipe`) | accepted |
| `\|&` | rejected fail-closed (Ksh/Mksh coprocess semantics are not equated with Bash combined output) | accepted (`PipeBoth`, stdout+stderr→stdin) | rejected |
| `>\|` | accepted (`RedirectKind::StdoutClobber`) | accepted | rejected |
| `<>` | accepted (`RedirectKind::ReadWrite`) | accepted | rejected |
| `<<<`, process substitution | existing dialect restrictions | existing support | rejected |

`parse_fish_script` validates the POSIX tokenizer result so `>|` and `<>` do
not silently widen the limited Fish frontend. Quoted/escaped operator-looking
text remains literal words. Multi-stage canonical JSON without `pipes` is
rejected during decode; single-stage legacy JSON without `pipes` remains
valid because it lost no connector identity.

#### Statements (`IrStatement`)

| Variant | Payload / meaning |
| --- | --- |
| `List(IrList)` | Pipelines connected by sequence, background, and `and`/`or` list operators (`IrListOp`). |
| `If(IrIf)` | `if`/`elif`/`else`/`fi` branches and optional else. |
| `For(IrFor)` | `for var in words...; do body; done`; `items` is `Option<Vec<IrWord>>`. |
| `Select(IrFor)` | Bash/Zsh/Ksh/Mksh `select var in words...; do body; done`. |
| `ArithmeticFor { init, cond, step, body }` | C-style `for (( init; cond; step ))`; requires exactly two top-level semicolon separators. Nonempty clauses are tracked as dynamic arithmetic expressions; the body is recursively parsed. |
| `While(IrLoop)` / `Until(IrLoop)` | Condition and body programs. |
| `Repeat(IrRepeat)` | Zsh `repeat count do body done` or alternate `repeat count body`. The alternate body parses one pipeline stage so a trailing pipe to `cat` stays in the enclosing pipeline. |
| `Case(IrCase)` | Case word, patterns, and arm bodies (`IrCaseArm`). |
| `Function(IrFunction)` | Function name and boxed body statement. |
| `Coproc { name: Option<String>, body: Box<IrStatement> }` | Bash/Zsh/Ksh/Mksh `coproc [NAME] command`; the body is one pipeline stage or compound command. `NAME` is recognized only before a bare compound starter or another coprocess header form. |
| `Trap(IrTrap)` | `trap [action] [signals...] [redirects...]` with static signal validation and recursive handler parsing. |
| `Arithmetic(String)` | Bash/Zsh/Ksh/Mksh `(( ... ))`. |
| `ExtendedTest(Vec<IrWord>)` | Bash/Zsh/Ksh/Mksh `[[ ... ]]`. |
| `Subshell(IrProgram)` / `BraceGroup(IrProgram)` | `( ... )` and `{ ...; }`. |

#### Supporting syntax types

- `IrList { first: IrPipeline, rest: Vec<(IrListOp, IrPipeline)> }`;
  `IrListOp`: `Seq`, `And`, `Or`, `Background`.
- `IrIf { branches: Vec<(IrProgram, IrProgram)>, else_branch: Option<IrProgram> }`.
- `IrFor { var: String, items: Option<Vec<IrWord>>, body: IrProgram }`.
- `IrRepeat { count: IrWord, body: IrProgram }`.
- `IrLoop { condition: IrProgram, body: IrProgram }`.
- `IrCase { word: IrWord, arms: Vec<IrCaseArm> }`;
  `IrCaseArm { patterns: Vec<IrWord>, body: IrProgram }`.
- `IrFunction { name: String, body: Box<IrStatement> }`.
- `IrPipeline { negated: bool, elements: Vec<IrPipelineElement>, pipes: Vec<IrPipelineOp> }`.
  - `IrPipelineOp`: `Pipe` (`|`) or `PipeBoth` (`|&`, Bash/Zsh only).
  - `pipes` has exactly one connector between adjacent elements
    (`pipes.len() == elements.len().saturating_sub(1)`); the empty background
    sentinel has no connectors. Canonical deserialization validates this shape
    and rejects multi-stage legacy JSON missing connector identity.
- `IrPipelineElement`:
  - `Command(IrCommand)`
  - `Compound { stmt: Box<IrStatement>, redirects: Vec<IrRedirect> }`
- `IrCommand { env_assignments: Vec<EnvAssignment>, program: Option<IrWord>, args: Vec<IrWord>, redirects: Vec<IrRedirect> }`.
  - `program` is `None` for assignment-only and redirect-only commands
    (`redirects` is nonempty for the latter).
  - Environment-assignment splitting requires a lexically raw, unquoted `=`
    separator; escaped or quoted `=` characters stay in command words.
  - `IrCommand::extract_flags` normalizes GNU/BSD flags by splitting combined
    short flags and stops flag extraction after `--`.
- `EnvAssignment { key: String, value: IrWord }`.
- `IrWord { parts: Vec<IrWordPart> }` with helpers including `display_text`,
  `has_variable`, `has_command_sub`, `is_fully_static`, and `collect_dynamic`;
  `IrWordPart` provides `has_variable`, `has_command_sub`, and `is_static`.
- `IrWordPart`:
  - `Literal(String)`
  - `SingleQuoted(String)`
  - `AnsiCQuoted(String)`
  - `DoubleQuoted(Vec<IrWordPart>)`
  - `Variable(VarExpansion)`
  - `Arithmetic(String)`
  - `CommandSub(Box<IrProgram>)`
  - `ProcessSub { is_output: bool, program: Box<IrProgram> }`
- `VarExpansion { name: String, braced: bool, modifier: Option<VarModifier>, suffix: Option<String> }`.
  - `VarModifier`: `Default`, `Assign`, `Error`, `Alt`, each wrapping
    `Vec<IrWordPart>`.
  - `suffix` preserves raw braced pattern/transform suffixes such as
    `/pattern/replacement`, `#prefix`, `%`, `^`, `,`, `@`, or `[` so embedded
    `/` bytes stay inside the enclosing `${...}` boundary.
- `IrRedirect { fd: Option<u32>, kind: RedirectKind, target: IrWord, here_doc_body: Option<String>, here_doc_expanding: bool }` (`here_doc_expanding` defaults false for legacy JSON; true only for unquoted expanding here-document delimiters so quoted bodies stay literal in lowering).
- `RedirectKind`: `Stdin`, `StdoutTruncate`, `StdoutAppend`, `StdoutClobber`
  (`>|`), `ReadWrite` (`<>`), `DupIn`, `DupOut`, `StdoutStderrTruncate`,
  `StdoutStderrAppend`, `HereString`, `HereDoc`, `HereDocStrip`.
- `TrapAction`: `Handler(IrProgram)`, `Dynamic(IrWord)`, `Reset`, `Ignore`,
  `List`.
- `IrTrap { action: TrapAction, signals: Vec<String>, redirects: Vec<IrRedirect>, env_assignments: Vec<EnvAssignment> }`
  with `#[serde(default)]` on `env_assignments`.
  - Leading `KEY=VALUE` operands with a lexically raw, unquoted `=` are
    preserved in source order, collected under `env_assignments`, and their
    nested substitutions are lowered. Escaped or quoted `=` forms remain
    ordinary command words.
  - Static signal words remain structured strings after validation. Interspersed
    redirects and leading environment assignments stay on `IrTrap` in source
    order.

## Layer 2 — Intent IR

### Hints and vocabulary

- `IntentProgram { dialect: ShellDialect, hints: IntentHints, intents: Vec<CommandIntent>, has_pipes: bool, has_conditionals: bool, has_subshells: bool, has_background: bool, complexity: ShellComplexity, canonical: CanonicalGraph }`.
  `hints` records the lowering hints; `canonical` is the canonical dataflow and
  effect-edge graph described below.
- `ShellComplexity { commands, pipes, redirects, advanced_redirects, expansions,
  substitutions, control_flow, max_nesting }` is available through
  `abalone::intent::ShellComplexity`. Its `u16` fields count original parsed
  syntax occurrences, saturating at 99; `max_nesting` records maximum
  compound/substitution depth (zero for a simple command). It derives `Default`
  for empty counts. Lowering populates it once, independent of duplicated
  semantic evidence. Raw heredoc bodies and interpreter payload strings are not
  reparsed by the collector; literal text, ordinary quoting, and argument length
  do not count. See [risk scoring](architecture.md#3-risk-scorer) for weights
  and limitations. Callers constructing `IntentProgram` literals must now
  supply `complexity`; the public scorer/facade method signatures are unchanged.
- `IntentHints { flavor: EnvironmentFlavor }` defaults to
  `EnvironmentFlavor::Auto`. `IntentHints::new().with_flavor(...)` sets `Auto`,
  `Gnu`, `Bsd`, or `BusyBox`. Canonical flavor names are `auto`, `gnu`, `bsd`,
  and `busybox`; `FromStr` accepts them case-insensitively.
- `IntentVerb`: `Read`, `Write`, `Modify`, `Delete`, `Send`, `Receive`,
  `Resolve`, `Listen`, `Execute`, `Signal`, `Elevate`, `Inspect`, `Output`,
  `Check`, `Assign`; canonical names are the lowercase verbs `read`, `write`,
  `modify`, `delete`, `send`, `receive`, `resolve`, `listen`, `execute`,
  `signal`, `elevate`, `inspect`, `output`, `check`, `assign`.
- `NetworkOperation`: `Send`, `Receive`, `Resolve`, `Listen` with canonical
  names `send`, `receive`, `resolve`, `listen`.
- `NetworkTargetKind`: `Domain`, `IpAddress`, `Url`, `Host` with canonical
  names `domain`, `ip_address`, `url`, `host`. `classify_network_target(raw)`
  classifies a raw target argument.
- `CoreutilFamily`: `SharedCoreutils`, `GnuCoreutils`, `BsdCoreutils`, `BusyBox`,
  `ShellBuiltin`, `External`; canonical names are `shared_coreutils`,
  `gnu_coreutils`, `bsd_coreutils`, `busybox`, `shell_builtin`, `external`.
- `CommandTag` / `CommandTagSet`: 31 stable primary-purpose tags. See
  [Command Tags](command-tags.md) for the complete vocabulary (`CommandTag::ALL`)
  and classification rules. `context.tags` and `CatalogEntry.tags` use the
  canonical names documented there.

### Intent program and commands

- `CommandIntent` fields:
  - `program`: command name (`busybox`/`env` wrapper identity is retained here).
  - `family: CoreutilFamily`; `flavor: EnvironmentFlavor`.
  - `intents: Vec<IntentKind>` — primary intent first; every lowered command has
    at least one intent (`ExternalCommand` fallback for unknown commands, even
    when redirects are present).
  - `delegated_program: Option<String>` — delegated target for wrappers such as
    `busybox <applet>` and `env [opts] <command>`.
  - `remote_hosts: Vec<String>` — SSH transport hosts (destination alias/host
    and any `HostName` override, excluding jump hosts, forwarding destinations,
    nested SSH destinations, and remote-command network domains) when an inline
    SSH remote command is analyzed; empty otherwise.
  - `tags: CommandTagSet`; `CommandIntent::tags()` and `tag_names()` expose
    primary-purpose tags, including delegated wrapper tags.
  - `effects: Vec<Effect>`.
  - `flags`, `positional_args` — delegated effective flags/positionals for
    wrappers.
  - `env_keys`, `redirects`, `variables_used`, `has_variable` — variable
    presence is retained even when bounded name storage omits an oversized name.
    `env_keys` includes prefix and wrapper environment assignments plus
    declaration/export builtin keys for that command (not later commands).
  - `has_command_sub`, `in_pipeline`, `in_conditional`, `in_subshell`,
    `in_background`.
- `RedirectIntent { fd: Option<u32>, kind: RedirectKind, target: String, is_write: bool, network_operation: Option<NetworkOperation>, network_operations: Vec<NetworkOperation> }`.
  `network_operations` lists all operations for Bash/Zsh `/dev/tcp` or
  `/dev/udp` targets (`Receive` for stdin-side, `Send` for output-side, and
  both `Receive` and `Send` for `<>`); `network_operation` remains the first
  operation for compatibility. Both are empty/`None` for file redirects and
  other dialects.
- Helper methods on `CommandIntent`: `effective_program`, `primary_intent`,
  `primary_intent_name`, `intent_names`, `verbs`, `tags`, `tag_names`,
  `network_operations`,
  `network_domains`, `network_ip_addresses`, `network_targets`,
  `network_raw_operands`, `affected_paths`, `affected_ports`,
  `has_file_write`, `has_file_delete`, `has_dns_resolve`,
  `has_network_send`, `has_network_receive`, `has_network_listen`,
  `has_port_bind`, `has_unknown`, `has_network_effect`, `effect_categories`,
  and `describe_actions`.

### Intent kinds

| `IntentKind` | Fields | `as_str()` | Verb |
| --- | --- | --- | --- |
| `ReadFiles` | `targets` | `read_files` | `read` |
| `WriteFiles` | `targets`, `append` | `write_files` | `write` |
| `ModifyFiles` | `targets`, `recursive` | `modify_files` | `modify` |
| `DeleteFiles` | `targets`, `recursive`, `force` | `delete_files` | `delete` |
| `NetworkSend` | `targets`, `domains`, `ip_addresses`, `ports` | `network_send` | `send` |
| `NetworkReceive` | `targets`, `domains`, `ip_addresses`, `ports` | `network_receive` | `receive` |
| `DnsResolve` | `domains`, `ip_addresses`, `ports`, `raw_operands` | `dns_resolve` | `resolve` |
| `NetworkListen` | `ports` | `network_listen` | `listen` |
| `ProcessControl` | `targets`, `signal` | `process_control` | `signal` |
| `PrivilegeEscalation` | — | `privilege_escalation` | `elevate` |
| `ArbitraryExec` | `runner` | `arbitrary_exec` | `execute` |
| `SystemInspect` | — | `system_inspect` | `inspect` |
| `TextOutput` | — | `text_output` | `output` |
| `ControlFlowCheck` | — | `control_flow_check` | `check` |
| `VariableAssignment` | — | `variable_assignment` | `assign` |
| `ExternalCommand` | — | `external_command` | `execute` |

Catalog entries carry a primary-first list of catalog intents. Lowering can
append dynamic intents discovered from flags or arguments — for example
`find -exec`, `sed` script behavior, `git` subcommands and
execution-sensitive overrides, `nice`/`nohup`/`setsid` delegated commands
(dropping `ProcessControl`), redirects, network operations, and `ncat` `--exec`
/ `-e` or `socat` `EXEC:`/`SYSTEM:`/`SHELL:` endpoints becoming primary
`ArbitraryExec`. Zsh `zpty` is cataloged as `ArbitraryExec`.

A `DnsResolve` intent exposes only domain and IP-address targets. Network
intents carry normalized domains, IP addresses, and ports where applicable, and
command-level `network_targets()` / `Effect::Network` may additionally include
raw targets contributed by other intents on the same command (for example a
Bash `/dev/tcp` redirect target).

### Effects

`Effect` annotates the semantic consequence of a command:

- `FileRead { paths }`
- `FileWrite { paths, append }`
- `FileDelete { paths, recursive }`
- `FileMetadata { paths }`
- `Network { targets, domains, ip_addresses, raw_operands, ports, operations, outbound, listen }`
- `PortBind { ports }`
- `ProcessSignal { targets, signal }`
- `ProcessExec { runner }`
- `PrivilegeChange`
- `EnvMutation { keys }`
- `SystemRead`
- `Unknown { reason }` — analysis relied on a conservative fallback.

`Effect::category()` returns the canonical effect names used in Cedar
`context.effects`: `file_read`, `file_write`, `file_delete`, `file_metadata`,
`network`, `port_bind`, `process_signal`, `process_exec`, `privilege_change`,
`env_mutation`, `system_read`, and `unknown`.

### Canonical dataflow graph

`IntentProgram.canonical: CanonicalGraph` is the shared semantic read/write/
stream layer used to correlate operations with exact provenance:

- `CanonicalOperation`: `read`, `write`, `modify`, `delete`,
  `stream_transfer`, `decode`, `encode`, `execute`. `execute` is emitted only by
  modeled execution sinks (`exec`, `eval`, `source`/`.`, shell interpreters
  with command/script/stdin input, and explicitly modeled wrappers); decoding
  and transparent plumbing never infer execution.
- `CanonicalEndpoint` (`EndpointKind`: `stream`, `file`, `network`,
  `here_document`, `here_string`, `command_substitution`,
  `process_substitution_input`, `process_substitution_output`, `subshell`,
  `brace_group`, `compound`, `closed`, `literal`, `variable`, `execution`,
  `unknown`) records an owner occurrence, value/path/target/delimiter/variable
  or sink label, and unresolved flag.
- `CanonicalOccurrence` records stable scope identity, parent occurrence,
  optional `IntentProgram` command index, remote flag, kind, program,
  effective/delegated program, flags, args, and unresolved program evidence.
- `CanonicalProvenance` references the occurrence and records the exact
  operator (`>`, `>|`, `<`, `<>`, `2>&-`, `<<<`, `|`, `|&`, `$(...)`,
  `<(...)`, `>(...)`, `command`, `compound`, etc.), bounded raw target, and
  remote flag.
- `CanonicalEdge` connects endpoints with operation, provenance, access mode
  (`read`, `write`, `append`, `clobber`, `read_write`, `duplicate`, `close`,
  `transfer`), append flag, certainty (`known`, `possible`, `unresolved`),
  unresolved flag, and remote scope.

Lowering records command-origin intents before redirect merging, processes
redirects left-to-right with a descriptor binding map (so `2>&1` snapshots the
current destination of fd 1; Bash `n>&m-` moves snapshot then close fd `m`,
invalidating active open routes for the closed source; chained duplication from
absent/closed descriptors stays unresolved and self-duplication resolves its
source before creating the target endpoint), connects pipe stages (`|`
stdout→stdin; `|&` adds stderr→stdin and treats explicit stdout overrides as
overriding both routes), creates typed heredoc/here-string/command-substitution/
process-substitution endpoints (respecting explicit child stream overrides,
surviving descriptor aliases to the captured stream, alias-aware compound
connectors composed with the enclosing group's final descriptor bindings
(recorded before body lowering), inherited child descriptor snapshots resolved
against explicit enclosing bindings including nonstandard descriptors,
file-open route stream bindings, duplication chains, closed standard
descriptors, and nested compounds while stopping at trap/function/substitution
boundaries and omitting connectors for closed bindings, group input/here,
file-open, read-write, and combined redirects bound to separate stream route
endpoints (every combined open, including simple commands, allocates a distinct
destination) so file connectivity (including nonstandard descriptors and
bidirectional opens) is preserved without exposing the original captured
stream, standard and nonstandard descriptors rebound explicitly or by implicit
`|&` to external destinations use distinct descriptor-slot endpoints so
original snapshots and rebound routes stay separate, all surviving inherited
descriptor aliases participate in direction-aware external-binding connectors
(input aliases route from enclosing stdin, output aliases toward enclosing
streams) emitted in deterministic descriptor order, direct process-substitution
redirect targets connect their typed substitution endpoint to the producer or
consumer stream, trap redirects
recorded before implicit `|&` bindings, implicit `|&` bindings installed before
compound-body lowering and connectors, pipeline-installed stdin/stdout stage
descriptors honored during inherited lookup, pre-implicit stderr override
state preserved for pipeline certainty, stderr-alias survival rather than
connector spelling, and only externally exposed pipeline stages), tracks capture exposure over endpoint identities starting from both
stdout and stderr endpoints (plus process-substitution input) so captured
stderr is visible through compound boundaries without fabricating capture for
redirected uncaptured streams, and reuses the pipeline trap boundary for
trap redirects so stage bindings reach `|`/`|&` routes, attaches compound
redirects to their exact boundary occurrence, and merges SSH remote facts under
the outer SSH carrier with `remote = true` (remote occurrence command indices
are cleared). Command-origin file-effect endpoints are separate from descriptor
routing stream endpoints (while retaining the same policy-visible labels), so
independent command operands cannot fabricate paths through shared fd labels.
Each descriptor tracks only active redirect-open edge IDs: rebinding weakens
those superseded routes (so `cat <a 0>b` cannot form a complete path) while
preserving command-origin effects, descriptor snapshots, closures, and boundary
connectors; modification edges are not registered as active opens (so historical
duplication/closure facts stay known on later target rebinding), move source
closures invalidate active opens for the closed source, self-duplication reads
the pre-redirection binding state (an existing ordinary self-duplicate keeps
its active opens), and combined output replacement invalidates active opens for
both fds 1 and 2. Group body connectors respect first/last stream exposure and
exclude stderr consumed by an outgoing `|&` connector while preserving stderr
for ordinary `|`. Dynamic/truncated and invalid `/dev/tcp`/`/dev/udp` targets are `unresolved`
using the same host validation as legacy network intents. Canonical evidence has independent count/byte
budgets; overflow retains known facts, sets `CanonicalGraph.incomplete`, and
emits `Effect::Unknown`. Canonical redirect target copies are bounded more
tightly than legacy redirect evidence: oversized targets (for example huge
here-string payloads) become the fail-closed truncated marker and unresolved
endpoint/edge rather than crowding structural facts. Per-command fact and
provenance materialization have separate bounded budgets (`incomplete = true`
on overflow) so shared occurrence flags/args and repeated metadata are never
multiplied without bound. Semantic equivalence projection also has a retained
byte budget across distinct emitted input/transformation histories and retained
search-state histories, reporting `incomplete` instead of retaining unbounded
copies.

`CanonicalGraph::command_view(command_index)` returns a command's
`CanonicalCommandView` (`edges`, `match_records`, `target_match_records`,
`operation_target_records`, `match_records_incomplete`, `view_budget_exhausted`,
`operations`, `operators`, `provenance`, `unresolved`, `incomplete`). Cedar
execute context exposes `canonical_matches`, `canonical_target_matches`, and
the operator-independent `canonical_operation_targets` projection for correlated
operation/target rules. Unresolved occurrences set
`unresolved` even with no edges (including edge-free remote uncertainty through
the SSH ancestor chain), unresolved occurrence evidence propagates into edge
facts and projection completeness, and boundary membership is explicit:
shared boundary edges (pipes, group redirects) attach to each side's command
carrier (including indexed producer/unindexed compound consumer) and check an
unindexed boundary owner directly even beneath an indexed outer ancestor,
child-specific group connectors follow only the child provenance owner,
shared pipe boundaries recognize indexed compound ancestors of the viewing
command through dedicated shared-boundary candidate selection, endpoint-based
shared/exposure indexes retain only pipe boundaries and capture edges while
group redirect facts are provenance-indexed and scoped by their provenance
boundary (endpoint-owner attribution is reserved for actual pipeline
connectors), and owner-only provenance keeps
unindexed compound-producer ownership and endpoint-confirmed capture exposure
for indexed compound boundaries only when an exposed compound stream path
reaches that production boundary (so redirected children and unrelated
descendant evidence are excluded), while endpoint fallback uses only indexed
ancestor chains (not unindexed capture endpoints), preventing nested sibling
leaks. Deferred trap/function/substitution scopes do not participate in
inherited descriptor or compound capture traversal. Orphan detection starts from both stdout and
stderr endpoints and uses endpoint-identity exposure, so captured stderr paths
do not synthesize spurious pipeline carriers or overflow anchors. Synthetic trap carriers inherit exposed trap capture ownership
without making trap handlers inherit their sibling capture edges, including
immediate trap prefixes/redirect carriers including when both exist; deferred
handler-owned synthetic loops get their own occurrence under the trap boundary
so shared descriptor metadata remains visible without inheriting capture. Any
pipeline-entry overflow (including stage allocation before connectors) with no
emitted command intent adds one bounded `:pipeline` control-flow carrier with
`Effect::Unknown`. Command-less pipelines with non-compound canonical operations
(including non-overflow pipe/descriptor edges owned by unrepresented boundaries)
add one bounded `:pipeline` carrier anchoring up to 16 genuinely unrepresented
owners (capture exposure traversal records every reached compound owner and
recognizes indexed ancestors such as SSH carriers; compound plumbing and
represented remote owners are skipped), with truncation or owner-allocation
overflow marked incomplete/`Unknown`. Pending enclosing command occurrences
count as future indexed owners during orphan detection. Orphan/connector scans
use pipeline-local or post-boundary occurrence slices, and command views use
cached occurrence, endpoint-owner and candidate-edge ownership indexes with
semantically deduplicated shared-boundary edge lists keyed by borrowed endpoint
identities and collision-free equality rather than retained rendered copies,
separate exposure-relevant capture/shared edge indexes so exposed owners do not
pull owner-only descriptor modifications, provenance candidates restricted to
non-command ancestors so enclosing command redirects cannot multiply nested
substitution view scans, and shared-boundary candidates for all compound
ancestors (including indexed ones, with child-specific compound connectors
excluded from endpoint indexing); facade
evaluation reuses the evaluated view while validating command resources before
materializing it. Capture ownership checks output and input endpoints with OR
so an unindexed owner owning both ends is recognized in either direction. Endpoint-less
synthetic carriers derive exposure from their parent boundary for any boundary
kind. Legacy loop/trap evidence prefers real command carriers (using the synthetic
marker predicate, so literal external `:pipeline` commands keep priority) over
new `:pipeline` carriers, and synthetic pipeline carriers are described as
non-executing analysis actions while literal external `:pipeline` reporting is
unchanged. Delete
intents whose usable target list is empty (such as `find -delete`, including
empty predicate operands; traversal options and `--` are parsed separately and
expression operators stop roots) retain an unresolved `<implicit>` delete edge; find deletes use only traversal roots while find reads use roots
plus file-bearing expression operands parsed with predicate arity (skipping
non-file operands and delegated command arguments; `-exec`/`-execdir` end at
`;` or `+` immediately after `{}` while interactive `-ok`/`-okdir` end only at
`;`; BSD clustered/attached `-f` options and unambiguous BSD traversal options
(`-E`, `-X`, `-s`, `-x`; `-d` remains GNU `-depth`) open the BSD option phase, in which subsequent
`-f...` tokens including predicate-like spellings such as `-fstype` parse as
attached BSD roots until `--` or the first operand; after a traversal operand
starts or `--` appears, option scanning permanently ends so expression-level
`-d`/`-f...` tokens cannot reopen it, while default `-f...` predicates still
break scanning; with `-xattrname`, punctuation-named
roots, and `-Bnewer`/`-mnewer` file forms) and emit an unresolved `<implicit>`
read when no
traversal root is supplied; implicit write targets
such as `mktemp` retain unresolved `<implicit>` write edges while
literal filenames like `<implicit>` stay known static targets.
Descriptor dynamism is determined from the original static word before target
truncation; dynamic descriptor operands propagate `Effect::Unknown` only to
owning/policy carriers (including pending enclosing commands, depth-filtered
trap handler carriers, targeted `:redirect`/same-depth compound carriers, and
owner-scoped synthetic pipeline carriers whose orphan ownership survives
truncation, plus recipient-free descriptor owners forced into bounded carrier anchors in
deterministic occurrence order; static arbitrary descriptor text and combined
file writes remain unchanged), and synthetic pipeline carriers report
descriptor uncertainty separately from canonical overflow.
Unresolved-occurrence checks scan only membership-relevant occurrences; view
fact hashing/size estimates cache per-occurrence metadata, provenance detail
hashes, separate match-record and target-record identities (match identity
independent of raw target) and program interning with collision-checked
semantic equality; SSH
folding tracks deduplicated reasons with presence flags outside the remote-intent
loop. Projection traversal caps total
edge visits with incomplete reporting, shared-boundary ancestor candidates
exclude capture/substitution sibling amplification, synthetic `:pipeline`
carriers use builtin marker risk, and SSH remote effect folding deduplicates
both canonical-overflow and dynamic-descriptor `Unknown` markers. Combined `&>`/`&>>`
redirects connect both producer streams to the combined endpoint before the
file/network write. Connector adjacency is cached per graph
rather than rebuilt for each bounded view; graph topology vectors are
encapsulated behind read-only getters and invalidating mutable accessors so
external mutation cannot leave stale adjacency. In Bash, `|&`'s implicit stderr
duplication weakens superseded active stderr opens just like explicit `2>&1`. Membership uses one precomputed
command-ancestry set per view. Trap handler commands stay
under an unindexed boundary so a synthetic trap carrier does not import sibling
handler effects; non-redirect trap boundaries still carry `"trap"` metadata for
listing captures. Compact correlated `match_records`/`target_match_records`
are built independently of bounded full edge-fact materialization, content-
interned as `Arc<str>` (identical redirects share cache charges), deduplicated
before per-record budget charges, and bounded by effective record bytes
(`match_records_incomplete = true`), and Cedar evaluation fails closed on that
flag rather than silently missing exact matches. Provenance deduplication uses
hash-indexed borrowed keys over rendered semantic identity before byte-budget
charging (including large duplicate program evidence and saturated-budget
duplicate lookups).
An aggregate 64 MiB view materialization budget spans evaluation contexts,
retained per-command views, violation/command reasons, normalized reason copies,
and check-result reasons; exhaustion sets `view_budget_exhausted` and fails
closed instead of retaining per-command copies across large groups.
`CanonicalGraph::project_equivalence()` returns a
`CanonicalProjectionReport { projections, incomplete }` for semantic read →
ordered decode/encode → write projections over connected directed paths only,
retaining input endpoint identity, transformation order, output access
semantics, and per-projection completeness while erasing output filename,
transparent plumbing, and exact operator/program spelling (which remain on the
original edge/provenance facts). `report.incomplete` is true when the graph is
incomplete or the bounded projection-state search is exhausted; callers must
not treat a truncated list as exhaustive. Occurrence unresolved flags also
count against projection completeness. This is a relationship projection,
not byte-for-byte equivalence. See [Permissions & Cedar
Policy](permissions-spec.md#canonical-dataflow-context) for the Cedar fields.

#### Unknown and conservative fallbacks

`Effect::Unknown { reason }` records that analysis could not determine an exact
operation or target. Examples include:

- unmodeled/external commands;
- unresolved file targets using `.` / `./` and suffix markers `/.` / `/./`;
- dynamic or unresolved network targets using `unknown.invalid` / `unresolved`;
- dynamic file or network target text containing `$`, backticks, `{{`/`}}`, or
  `<(`/`>(`;
- dynamic positional operands on network-capable commands;
- unresolved curl outputs: unresolved/overflowed `--expand-output` becomes `.`,
  unresolved `--expand-output-dir` marks the segment `output_dir_unresolved`
  and emits `.` for file/remote/list outputs, and unresolved auxiliary file
  targets such as `--expand-cookie-jar`, dump-header, and write-out/aux long
  options emit `.`. Dynamic short `-o` paths are covered by dynamic marker
  detection.

`Effect::Unknown` has category `"unknown"`; `Effect::describe()` renders
`unknown/unsupported analysis: ...` and `ScriptEvaluation::all_actions` carries
the same rendered actions. `CommandIntent::has_unknown()` reports its presence.
Conservative structured evidence is preserved alongside the marker; the marker
is never a real path or hostname. See
[Known Gaps](known-gaps.md) and [Security Model](security-model.md).

### Network request occurrences

`IntentProgram.network_requests: Vec<NetworkRequestOccurrence>` retains ordered
request-level facts before target deduplication (issue #11). Each occurrence
carries command/occurrence indices, outer `program` and wrapper-resolved
`delegated_program` (with parallel `IntentProgram.delegated_paths` retaining
the literal pre-normalization wrapper target for history matching), normalized
destination `host`, normalized `method`,
`NetworkRequestDirection` (`send`, `receive`, `bidirectional`, `listen`,
`resolve`), outward `payloads` (`url_query`, `header`, `cookie`, `auth`, `body`,
`form`, `file`, `stdin`, `config`) with `payload_sources` (`url`, `literal`,
`stdin`, `file:<path>`) and correlated `payload_links` pairs (Cedar projects
only these actual category/source associations, not a Cartesian product),
credential-redacted `raw_url`, literal UTF-8
`url_bytes: Option<usize>` (`None` for dynamic/unresolved targets),
`unresolved`, request option `flags`, and explicit `ports`. Proxy/resolver
endpoints are not emitted as application request occurrences. `curl` segments
separated by `--next`/`-:` and duplicate/multiple URLs retain request order;
wrappers normalize to the underlying canonical program for history signatures.
`network_request_model_inventory()` maps every cataloged network-capable command
to an extractor family (`http`, `transfer`, `dns`, `remote`) or explicit
`conservative_fallback` so coverage gaps fail a checked inventory.

### Prior-command history analysis

`IntentProgram.history: Option<HistoryAnalysis>` is populated only when callers
use the history APIs (`check_with_history`, `check_with_hints_and_history`,
`evaluate_with_history`, `evaluate_with_hints_and_history`). An omitted history
leaves the field and all Cedar history context fields absent; an explicitly
empty history slice counts the current command's occurrences and still marks
history present. `HistoryAnalysis` contains bounded symbolic literal-path
`PriorPathState` records (normalized path, raw path, provenance labels such as
`downloaded`, `decoded`, `encoded`, `from_file`, `generated_by_command`,
`from_stdin`, `from_network`, `written_by_prior_command`, `unknown`, producer
program/delegated program, source URL, executable/uncertain/untrusted flags),
per-command cross-boundary `HistoryEdgeFact`s (`execution_of_prior_file`,
`download_to_execution`, `decoded_to_execution`,
`read_of_prior_downloaded_file`, `read_of_prior_file`), and per-current-command
`HistoryNetworkRequestMatch` repetition records. Paths normalize `.` and
duplicate `/` without resolving `..`, cwd, home, or symlinks. Prior commands
are always `untrusted_prior = true`; malformed/denied/unknown prior commands set
visible flags and uncertainty rather than becoming trusted state. This is
symbolic static history, not runtime filesystem state.

### Lowering notes

The canonical graph records each command occurrence, command-origin file
read/write/modify/delete facts (operator `"command"`), and redirect facts with
the original operator spelling before legacy intent/effect merging. Redirect-only
commands have no program and use the synthetic `:redirect` carrier; compound
groups own boundary stream endpoints and use a synthetic `:redirect` carrier for
effectful redirects. `IntentProgram.canonical` is deterministic and exposed by
`check()`/`evaluate()`; `CommandEvaluation.canonical` is the per-command view.
Trap-owned redirects are recorded on a trap boundary occurrence and associated
with a policy-visible carrier; compound `:redirect` carriers come from the
exact emitted synthetic intent. Dynamic/unresolved targets mark endpoints/
edges/occurrences unresolved and, for existing file/network redirects, retain
`Effect::Unknown`; graph or pipeline-connector budget overflow adds a
policy-visible `Unknown` reason as well as `canonical_incomplete`.

The following current behavior matters most when reading tests or writing
policies. The exhaustive round-by-round hardening history lives in source tests
and the [decision log](decisions/README.md).

#### Assignments, redirects, compounds, and traps

- Assignment-only commands emit `VariableAssignment` with redirect intents
  appended (`WriteFiles`/`ReadFiles`), so `X=1 > out` still exposes a file write.
- Compound statement redirects, trap redirects, and assignment redirects are
  represented explicitly. Effect-free descriptor redirects (for example `2>&1`
  or `>&-`) emit no synthetic `:redirect` command for compounds.
- Redirect-only simple commands lower to a synthetic `:redirect` intent carrying
  bounded `WriteFiles`/`ReadFiles` effects (or `ControlFlowCheck` when
  effect-free) without inventing `ExternalCommand` or program execution.
  Synthetic markers describe non-executing actions (`apply redirects`); a literal
  executable named `:redirect` remains external.
- Structured evidence is bounded by per-command and aggregate synthesis budgets.
  Overflow uses bounded unresolved markers and fails closed with
  `Effect::Unknown` while preserving policy-visible presence flags such as
  `has_redirect` and `has_variable`.
- Trap statements with dynamic handlers emit a shell-builtin `trap` command
  intent with primary `ArbitraryExec { runner: "dynamic trap handler" }` and
  `Effect::Unknown` plus nested substitutions. Static `trap` handlers are
  lowered recursively while preserving interspersed redirects and leading
  environment assignments.
- Trap leading environment assignments surface as `Effect::EnvMutation` with
  their assignment keys and variable/substitution evidence. Prefix evidence is
  attached once to the first handler-depth command intent, with later handler
  command intents receiving a key-free `env_mutation` marker rather than cloned
  keys. When no handler-depth command intent exists, a synthetic `trap` intent
  carries the combined evidence.

#### Wrappers

- `busybox <applet> ...` and `env [options] [VAR=val ...] <command> ...` classify
  the delegated command iteratively over borrowed argument slices.
- `env` consumes option operands such as `-u NAME` and `-C DIR` (including
  clustered short options) and assignments after `--`, and records only valid
  assignment keys. BusyBox-mediated `env` assignment keys are kept separate
  from delegated positional arguments.
- Attached (`-S...`), separated, and nested `env -S` split-string invocations,
  as well as unknown or ambiguous `env` options, lower conservatively to
  `ArbitraryExec` while retaining wrapper identity and `delegated_program`.
- `busybox --install ...` (including `env busybox --install ...`) preserves
  installer flags/destination and records a write for the destination directory
  (`.` when omitted); installer mode makes `WriteFiles` primary and consumes
  optional `-s` before the literal destination. A delegated applet argument
  named `--install` is not installer mode.
- `nice`/`nohup`/`setsid` with a delegated command replace their intents with
  primary `ArbitraryExec` and drop `ProcessControl`, so delegated credentials
  are not exposed through process actions.

#### `find`, `sed`, and Git

- `find` scans expression predicates from raw arguments, including after `--`,
  and accumulates all applicable actions: `ArbitraryExec` for
  `-exec`/`-execdir`/`-ok`/`-okdir`, `DeleteFiles` for `-delete`, `WriteFiles`
  for `-fprint`/`-fprint0`/`-fprintf`/`-fls` targets (including `-`), plus
  `ReadFiles`.
- GNU `sed` scans options operand-awarely, consuming operands of
  `-e`/`--expression`, `-f`/`--file`, and `-l`/`--line-length` (including
  clustered short options) so option values are not mistaken for `--sandbox`
  or `-i`/`--in-place`. Without `--sandbox`, it conservatively emits
  `ArbitraryExec`, one deduplicated `WriteFiles`, and `ReadFiles`; `--sandbox`
  drops that conservative execution/write pair to `ReadFiles`, while an explicit
  `-i`/`--in-place` still records one `WriteFiles`.
- Git identifies the subcommand after skipping global options and their values
  through a shared global-option scanner. Lowering handles `remote` mutations,
  clustered fetch flags, subcommand-aware execution overrides, clone/fetch/pull/
  push destinations, `--bundle-uri`/`--repo` network destinations, SCP-style
  remotes, implicit clone directory derivation (including bare/mirror suffix
  behavior and `--separate-git-dir` writes), `git submodule` network/write/exec
  behavior, and `git submodule foreach` `ArbitraryExec`. See the source tests for
  the complete option matrix.

#### Download tools (`curl`, `wget`, `aria2c`)

Download tools share centralized command-specific option arity across
destination, download-output, and port scanning. This keeps credential/header
option operands from being scanned as output switches or ports and filters
sensitive credentials out of file effects, action descriptions, and paths.

- Explicit output options are recorded as `WriteFiles` (append where the tool
  appends). This includes curl auxiliary outputs, write-out `%output{}` files
  (with `%output{>>path}` recorded as append, `%output{-}` as literal `-`, and
  `@file` formats conservatively recorded as `.`), wget output/cookie/hsts/
  rejected-log options, and aria2c log/session/cookie outputs.
- Implicit download filenames are derived from parsed destination/URL operands,
  with authority-scoped userinfo stripping and hostname/`.` fallbacks when no
  filename is available. Curl `--output-dir` applies per transfer segment
  (resetting at `--next`/`-:`); wget `-P`/`--directory-prefix` applies to
  derived downloads while aria2c `-d`/`--dir` applies to derived and explicit
  `--out` names.
- Curl transfer segments are paired in order; `--remote-name-all`/`-O`,
  `--remote-name`/`-o`, `--out-null`, and `--next`/`-:` reset or consume output
  slots. Unresolved input files/stdin and unresolved URL/expansion inputs emit
  conservative `.` writes and/or unresolved targets alongside known evidence.
  Explicit stdout (`-o -`, `-O -`) and wget `--spider` remain non-writes.
- Curl static `--variable name=value`/inline assignments resolve `{{name}}`
  placeholders in simple cases; expansion is bounded (64 KiB per value, 1024
  placeholder iterations, 4 MiB cumulative work) and overflow or unresolved
  dynamic expansions fail closed with unresolved markers. Variables are global
  across `--next`/`-:` segments while transfer-local protocol defaults reset.
- Download-output and path joins use bounded aggregate budgets; overflow uses
  conservative `.` targets.

#### Network targets and listeners

- Network target extraction parses ordered raw arguments, preserves duplicates,
  and includes destination-bearing options such as curl `--url`, `dig -q`/`-x`,
  Kubernetes `--server`, and Docker `--host` in separated and attached forms.
- Curl connection overrides (`--resolve`, `--connect-to`), proxy/DoH endpoints,
  `--dns-servers`, and `--proto-default` contribute actual endpoints, domains,
  IP addresses, and ports. Scheme-less destinations use mapped protocol defaults
  (`https://` 443, `http://`/scheme-less curl/wget/aria2c 80; explicit ports
  win; mapped non-HTTP schemes include `ftp://` 21, `ftps://` 990,
  `ssh://`/`sftp://` 22, `git://` 9418, `ws://` 80).
- URL schemes are recognized only at the start of a candidate and compared
  case-insensitively for default ports. URL and scheme-less authorities end at
  the first `/`, `?`, or `#`; `@` is authority userinfo only within that
  authority.
- Network listening ports (`IntentKind::NetworkListen` / `Effect::PortBind`) are
  tracked separately from remote/destination ports (`NetworkSend`/
  `NetworkReceive`/`DnsResolve` and `Effect::Network.ports`). Listener bind
  ports are removed from destination ports except that same-port bind/destination
  pairs are preserved for `ssh`, `socat`, and `docker`. A command may be
  simultaneously outbound and listening; `Effect::Network.outbound` and
  `Effect::Network.listen` are independent and `affected_ports()` returns the
  union.
- SSH forwarding detection consumes option operands and recognizes
  `LocalForward`/`RemoteForward`/`DynamicForward`, `-o Port`, `-o HostName`,
  `-R` reverse binds (including destinationless `RemoteForward=9000` and Unix
  socket forms), `-W`, `-J`/`ProxyJump` jump destinations, and client `-E`
  logging (last destination wins, append `WriteFiles`). Shared scanning stops
  at the remote command boundary.
- Docker handling consumes clustered/value-taking options and
  subcommand-aware run options, separates published bind ports from container/
  destination ports, supports `-p=`/`--publish=` and port ranges, and records
  daemon `--host`/`-H` endpoints with independent transport defaults
  (`ssh://` 22, `http://` 80, `https://` 443, `tcp://` 2375; explicit wins).
- `socat` recognizes `TCP-LISTEN`/`UDP-LISTEN`/v4/v6 forms, `UDP4:`/`UDP6:`
  destinations alongside TCP/UDP forms, and `EXEC:`/`SYSTEM:`/`SHELL:` endpoints
  as primary `ArbitraryExec`.

#### `/dev/tcp` and `/dev/udp`

In Bash/Zsh dialects, file-opening redirect targets under `/dev/tcp/` or
`/dev/udp/` lower to `NetworkSend`/`NetworkReceive` intents and network effects
instead of file intents, recorded by `RedirectIntent.network_operations` (and
the legacy first-operation `network_operation` field); `<>` records both
`Receive` and `Send`.
Here-string and here-document redirects are not network redirects even when
their target or delimiter text resembles `/dev/tcp/...`.

The complete host is validated before classification. Bracketed IPv6 literals
and RFC 6874 zones (unreserved characters plus bounded `%XX` escapes) are
accepted; embedded paths, schemes, query/fragment markers, userinfo, quotes,
backslashes, whitespace, and repeated trailing hostname dots are rejected for
DNS hosts. Malformed or dynamic static hosts map to the reserved unresolved
target/domain with `Effect::Unknown`; dynamic bracketed expressions preserve the
raw target, operation, and known port without fabricating domains or IPs.
`ksh`/`mksh` treat those paths as files.

#### Literal expansion-looking text and redaction

Lowering preserves lexical provenance for literal (quoted or escaped)
expansion-looking text (`$(...)`, `${...}`, `{{...}}`, and backtick spans
containing `@`, `?`, or `#`) so authority, transfer, and action-redaction parsing
treat those internal delimiters conservatively without treating them as real
dynamic expansions. Real shell expansions retain structured expansion handling.
Action descriptions sanitize embedded URLs and file targets; see
[Permissions & Cedar Policy](permissions-spec.md#network-and-file-evidence) and
[Security Model](security-model.md) for the policy-visible raw fields.

#### SSH inline remote commands

SSH argument words after the destination boundary are joined with spaces
(matching OpenSSH remote-command construction) and parsed/lowered with the
invoking script's shell dialect. Non-shell modes (`-s`, `-G`, `-N`, `-W`, `-O`,
`-Q`, `-V`, `-Z`, or effective `-o SessionType=none|subsystem` with first-value
semantics) and zero-length joined commands (interactive sessions) skip
remote-command analysis. Remote command intents, effects, tags, flags,
positional arguments, environment keys, redirects, variables, and unknown
evidence are merged into the SSH transport command intent.

`remote_hosts` records the lowercased complete static destination alias/host
after expansion-aware last-`@` userinfo removal (only `ssh://` URIs are
URL-normalized, with SSH-specific last-`@` authority parsing and empty/named
service-port handling; non-DNS, delimiter-bearing, root-dot, and bracketed
aliases are preserved) and any `HostName` override (quoted, partially quoted,
and one-leading-`=` config keywords accepted with closing-quote boundaries;
`%h`/`%%` expanded before normalization within the bounded synthesis budget,
other or oversized tokens fail closed). Jump hosts, forwarding destinations,
nested SSH destinations, and remote-command network domains are excluded.
Remote parse failures, dynamic remote program text, dynamic option names/values,
unresolved transport host or config attribution, and nesting beyond 8
remote-command levels add `Effect::Unknown`; local SSH network, forwarding, and
log behavior is unchanged. OpenSSH option/config/URI parsing remains heuristic:
ambiguous shell-expanded option clusters and malformed supported option tokens
fail closed; validation covers tokenization plus SessionType/host/jump/port
attribution rather than every OpenSSH option value (for example an out-of-range
numeric `Port`), and exotic/version-specific syntax is a documented limitation.

#### Dialect resolution

`CommandIntent.family` treats qualified paths (`/bin/echo`) and builtin names
outside the selected `ShellDialect`'s builtin inventory as `External`.
`lookup_catalog_entry` remains a dialect-agnostic source-inventory view.

### Invariants

1. Every `CommandIntent` has a nonempty `intents` list with the primary intent
   first, and every lowered command has at least one intent (`ExternalCommand`
   fallback for unknown commands).
2. A `DnsResolve` intent exposes only domain/IP-address classified targets
   (`dnsTargets`, `domains`/`ip_addresses`, and normalized `network_targets`
   entries). Rejected or dynamic raw operands are carried separately in
   `raw_operands` (exposed to Cedar as `network_raw_operands` and action
   descriptions) without fabricating a normalized domain. Raw command-level
   network targets/effects may also carry targets contributed by other intents on
   the same command (for example a Bash `/dev/tcp/localhost/8080` redirect
   alongside `dig example.org`), which does not weaken DNS target validation.
3. Canonical Syntax IR JSON round-trips deterministically; variable names and
   environment keys follow shell identifier rules during parsing.
4. Every lowered `CommandIntent` in the final `IntentProgram` (including nested
   command substitutions lowered from command words, environment assignments,
   and arguments) is validated by Cedar `Action::"execute"` before callers
   execute the original script. Inline SSH remote commands are merged into the
   outer SSH transport `CommandIntent`; remote programs are not separately
   execute-checked, so policies must inspect the merged transport facts
   (`remote_hosts`, merged `intents`/`effects`/`tags`/paths/domains, and
   `has_unknown`). This also does not guarantee a separate intent for every
   shell construct; see [Security Model](security-model.md).

## Derived risk assessment

The scorer derives `RiskScore` from `IntentProgram`; these types do not alter
the Syntax IR schema or `IR_VERSION`.

- `RiskAxis` has five variants in fixed `ALL` order: `Damage`, `Disclosure`,
  `Uncertainty`, `TargetSensitivity`, `DangerousComposition`. `as_str()` exposes
  snake-case identifiers for consumers.
- `RiskAxes::new([u8; 5])` clamps each input to 99; `get(axis)` and `iter()` expose
  the bounded values. `overall_score()` uses the
  [saturating accumulation rule](architecture.md#3-risk-scorer).
- `RiskScore::score()` and `level` refer to the unified headline.
  `axes()`/`axis_score(axis)` expose the independent dimensions.
- `RiskFactor` retains `category`, raw `points`, and `reason`, and adds typed
  `axis`, `applied_points`, and `evidence`. Applied points sum exactly to the
  corresponding axis, not the nonlinear headline; zero explains a losing
  command subtotal or exhausted axis capacity.
- `RiskEvidence` is `Command { command_index }`,
  `Effect { command_index, effect_index }`,
  `Redirect { command_index, redirect_index }`, `Syntax`, or `CanonicalGraph`.
  Indices refer to the actual supplied/retained `IntentProgram`; no runtime
  observation or source span is implied.

These types are facade re-exports. Existing scorer/facade method signatures
remain, but `RiskFactor` struct-literal consumers must supply the new fields.
The five-axis contract supports future radar-chart consumers without a chart UI.
Cross-axis overlap handling and evidence-aware aggregation are the long-term
goal in [issue #44](https://github.com/enosar/abalone/issues/44).
