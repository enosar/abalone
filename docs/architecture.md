# Architecture

`abalone` is a static shell-command safety checker for coding harnesses. It
parses a shell script, lowers it into semantic intents and effects, scores risk,
and evaluates Cedar policies before the caller decides whether to execute the
command. It does **not** generate, escape, assemble, or execute shell commands;
callers own execution and OS isolation.

## Pipeline

```text
  shell script + ShellDialect hint
                │
                ▼
       [1. Syntax Parser] ──▶ Layer 1: Syntax IR (IrProgram)
                                     │
                                     ▼
  IntentHints ──▶ [2. Intent Lowering + Catalog + Network Analysis]
                                     │
                                     ▼
                              Layer 2: Intent IR (IntentProgram)
                                     │
             ┌───────────────────────┴───────────────────────┐
             ▼                                               ▼
   [3. Risk Scorer (0-99)]                       [4. Cedar Safety Check]
             │                                               │
             ▼                                               ▼
  RiskScore (Abalone::score)              check/evaluate decision + violations
```

## Workspace crates

The repository is a Cargo workspace with four library sub-crates and a facade crate:

- `abalone-syntax` (`crates/abalone-syntax/`) — Layer 1 Syntax IR (`ir.rs`,
  including `ShellDialect` feature capabilities) and parser (`parser.rs`).
- `abalone-intent` (`crates/abalone-intent/`) — Layer 2 Intent IR (`intent/`
  modules), standardized vocabulary (`vocab.rs`), network target analysis
  (`network/` modules), source-inventory command catalog
  (`catalog/{mod.rs,specs/,sources/}`), coreutils classification
  (`coreutils.rs`), and lowering from Syntax IR.
- `abalone-scorer` (`crates/abalone-scorer/`) — Deterministic risk scoring over Intent IR.
- `abalone-policy` (`crates/abalone-policy/`) — Cedar policy validation of Syntax IR and Intent IR.
- `abalone` (repository root) — Facade crate preserving the public module paths,
  flat re-exports, `Abalone` engine, and top-level errors.

Dependencies flow one way:
`abalone-syntax` <- `abalone-intent` <- `abalone-scorer` <- `abalone-policy` <-
`abalone`. `abalone-policy` also depends on `abalone-syntax` to evaluate Layer 1
syntax checks. There are no cyclic dependencies.

## Stages

### 1. Syntax parser (Layer 1)

`parse_script(script, dialect)` in `crates/abalone-syntax/src/parser.rs` and
`ir.rs` parse `sh`, `dash`, `ash`, `bash`, `zsh`, `ksh`, and `mksh` scripts
according to a `ShellDialect` hint into `IrProgram`.

- All POSIX-compatible flavors parse the full syntax tree: functions, variables,
  conditionals, loops, pipelines, lists, subshells, brace groups, redirections,
  command substitutions, and `trap` statements whose static handlers are
  recursively parsed.
- `IrPipeline.pipes` retains connector identity (`|` vs `|&`); `RedirectKind`
  distinguishes `>|` clobber and `<>` read-write opens, and canonical JSON
  validates connector counts. `|&` combined-output pipelines are accepted for
  Bash/Zsh and rejected fail-closed for other dialects (Ksh/Mksh use `|&` for
  coprocess semantics); `>|`/`<>` are accepted for POSIX-compatible dialects
  and rejected by the limited Fish frontend.
- Bash/zsh/ksh/mksh extensions (`function`, `[[ ... ]]`, `(( ... ))`, arithmetic
  `for (( ... ))`, process substitutions, here-strings, `select`, and `coproc`)
  are gated by `ShellDialect` capability methods. `repeat` is Zsh-only.
- Dynamic `trap` handlers are preserved as `TrapAction::Dynamic`.
- Unsupported syntax and unsupported dialect extensions fail closed with
  `ParseError`; parser depth and work budgets reject pathological nesting. See
  the [IR Specification](ir-spec.md) for the capability matrix, limits, and
  tree types.

### 2. Intent lowering (Layer 2)

`crates/abalone-intent/src/` converts `IrProgram` into `IntentProgram` using an
`IntentHints` flavor hint (`Auto`, `Gnu`, `Bsd`, or `BusyBox`) through
`lower_to_intent_with_hints(&syntax_ir, dialect, hints)`.

Lowering resolves each command through source-inventory catalogs and attaches:

- a primary-first list of standardized `IntentKind` values and verbs;
- primary-purpose command tags (`CatalogEntry.tags`, `CommandIntent::tags()`);
- structured `Effect` values; and
- normalized network targets (domains, IP addresses, ports, and operations).

Lowering also builds `IntentProgram.canonical`, a bounded directed dataflow
graph of occurrences, typed endpoints, provenance, and edges for command-origin
file effects, redirects (`>|`, `<>`, descriptor duplication/closure, combined
output, heredocs/here-strings, network redirects), pipes (`|`, `|&`), command/
process substitutions, compound/subshell boundaries, and SSH remote scopes.
Canonical facts carry exact operator/program provenance and expose correlated
generic/exact facts to Cedar through compact deduplicated match records
independent of bounded edge-fact materialization; dynamic/truncated evidence is
unresolved and
`CanonicalGraph::project_equivalence()` returns a `CanonicalProjectionReport`
(with explicit search-incompleteness) for the abstract read → decode/encode →
write relation over connected paths. See [IR Specification](ir-spec.md).

Catalog inventories and specifications are split into bounded source/category
modules; intent lowering, classification, effects, wrappers, Git, and download
options are separate responsibility modules; network analysis is split into
target, option, and port modules.

#### Catalog sources

Catalog sources are independent inventories combined by one lookup:

| Source | Count | Notes |
| --- | --- | --- |
| GNU coreutils | 107 | `GNU_COREUTILS` programs (`catalog/sources/gnu_coreutils.rs`) |
| BSD coreutils | 321 | `BSD_COREUTILS` FreeBSD `bin`/`usr.bin` utilities and extras (`catalog/sources/bsd_coreutils.rs`) |
| BusyBox applets | 309 | `BUSYBOX_APPLETS` (`catalog/sources/busybox_applets.rs`), including `ash`, `sh`, `hush`, `reboot`, `poweroff`, `halt`, `busybox` |
| Shell built-ins | 119 | Unique union of `SHELL_SH_BUILTINS`, `SHELL_BASH_BUILTINS`, `SHELL_ZSH_BUILTINS`, and `SHELL_ASH_BUILTINS` (`catalog/sources/shell_builtins.rs`) |
| External top-250 | 250 | `TOP_250_COMMANDS` (`catalog/sources/top250_commands.rs`), the first 250 entries of the former top-500 list |

The 100 newly cataloged entries beyond the prior subset are specified in
`catalog/specs/tools.rs`:

- cloud/deploy/automation tools (including `aws-vault`) carry `ArbitraryExec`
  plus `NetworkSend`/`NetworkReceive`;
- IaC scanners and dependency/security audit tools carry `ReadFiles` plus
  network send/receive;
- `ansible-vault` carries `ReadFiles`/`WriteFiles` with `encrypt_string`
  plaintext filtered;
- `vault` carries network send/receive without positional file inference;
- language runtimes, package managers, builders, and test tools carry
  `ArbitraryExec` plus file/network intents;
- version managers carry `ArbitraryExec`/`ModifyFiles` plus network send/receive;
- formatters carry `ReadFiles`/`ModifyFiles`/`WriteFiles`;
- linters/type checkers carry `ReadFiles`, with explicit report destinations
  lowering to `WriteFiles`; IaC scanners add `WriteFiles` for ansible-lint
  `--fix`/`--sarif-file` and infracost `--out-file`;
- `sccache` carries `ArbitraryExec`/`ReadFiles`/`WriteFiles`; and
- sensitive operands for vault/poetry/uv/checkov/npm/ansible-vault are filtered.

See [Top 250 External Commands](top-250-commands.md) for the inventory and
tool-specific details.

#### Family and flavor resolution

A command may appear in multiple sources. `CoreutilFamily` is derived from
source membership (shell built-in, shared, GNU, BSD, BusyBox, or external),
while the resolved `flavor` prefers an explicitly hinted flavor when available
and otherwise falls back in `Gnu` -> `Bsd` -> `BusyBox` order. Shell built-ins
under `Auto` and unknown externals resolve to `Auto`.

`CommandIntent.family` treats qualified paths (`/bin/echo`) and builtin names
outside the selected `ShellDialect` builtin inventory as `External`.
`lookup_catalog_entry` remains a dialect-agnostic source-inventory view.

#### Wrappers and special commands

- `busybox <applet> ...` and `env [options] [VAR=val ...] <command> ...` classify
  the delegated command iteratively. Lowering consumes clustered `env` options
  and assignments, uses the delegated command's flags/profile for risk, keeps
  BusyBox-mediated assignment keys separate from delegated positional args, and
  exposes `delegated_program` to scoring and Cedar. Unknown or ambiguous `env`
  options and attached/separated/nested `env -S` forms lower conservatively to
  `ArbitraryExec`.
- `nice`/`nohup`/`setsid` with a delegated command replace their intents with
  primary `ArbitraryExec` and drop `ProcessControl`.
- `find` accumulates applicable predicates (`ArbitraryExec`, `DeleteFiles`,
  `WriteFiles`, and `ReadFiles`). GNU `sed` scans option operands and is
  conservative unless `--sandbox` is present.
- Git lowering is subcommand-aware: it skips global options with operands,
  resolves remote mutations, clone/fetch/pull/push destinations and write
  targets, execution-sensitive overrides, and SCP-style remote operands. See
  [IR Specification](ir-spec.md) for the current details.
- Download tools (`curl`, `wget`, `aria2c`) use centralized option arity across
  destination, download-output, and port scanning. Output uncertainty and
  unresolved expansions emit conservative targets and/or `Effect::Unknown`.
- Network listening ports are tracked separately from remote/destination ports;
  same-port bind/destination pairs are preserved for `ssh`, `socat`, and
  `docker`. Bash/Zsh `/dev/tcp` and `/dev/udp` redirects lower to network
  intents (other dialects treat those paths as files).

### 3. Risk scorer

`crates/abalone-scorer/src/lib.rs` returns five separately explained `0..=99`
axes and one unified `0..=99` score. `RiskAxis::ALL` fixes the radar-ready order:
damage, disclosure, uncertainty, target sensitivity, dangerous composition.
No chart UI or model-selected trust profile is part of the checker.

The headline uses **saturating accumulation**, not the maximum or an average:

```text
overall = ceil(99 * (1 - product(1 - axis / 99)))
        = 99 - product(99 - axis) / 99^4
```

The second expression uses integer division once, after the full `u64` product.
There is no floating point or intermediate rounding. All five axis inputs are
bounded first; `99^5 = 9,509,900,499` fits `u64`. A single nonzero axis retains
its score; multiple axes can raise the headline above every individual axis.
Every axis is a lower bound for the headline, and raising an axis cannot lower
it. Upward rounding and saturation can cause ties. This is an ordinal heuristic,
not a probability calculation or a claim that the axes are independent.

Each command contributes capped subtotals on the five axes. Take the highest
command subtotal **on each axis**, then add program-level contributions with
per-axis saturation. Delegated wrappers use the delegated program profile.
Base catalog risk is attributed by primary intent: file reads/network intents
to disclosure, arbitrary/unmodeled execution to uncertainty, other commands to
damage (a legacy intrinsic-impact baseline, not evidence of an actual write).
Deletion/privilege/write redirects contribute to damage; network/port exposure
to disclosure; variables/arbitrary execution to uncertainty; substitutions and
shell structure to dangerous composition. Existing individual weights remain.

`Effect::Unknown` adds 15 uncertainty points once per command; an incomplete
canonical graph adds 20 once per script. Known complex syntax is **not** itself
an analysis gap. Target sensitivity takes only the highest matching file-effect
or redirect finding once per script:

| Target class | Points |
| --- | --- |
| Ordinary files and exact `/dev/null` | 0 |
| Other `/dev` devices | 15 |
| `/dev/{tcp,udp,fd,stdin,stdout,stderr}` or `.git` path components | 20 |
| Absolute `/etc` or `/boot` paths | 25 |
| Filesystem root; `.ssh`, `.aws`, `.kube`, `.gnupg` components; `.env`/`.env.*` basenames; `/etc/shadow` or `/etc/gshadow` | 35 |

These are bounded static path classes, not exhaustive secret detection.
Only actual file effects/redirect operands are classified, never literal output
arguments. No filesystem/symlink lookup is performed.

`IntentProgram.complexity` counts the original parsed syntax once, before
semantic lowering can duplicate inherited evidence. Each count saturates at 99;
the allocation-free pass does not measure source length, ordinary flags,
argument count, static assignments, or punctuation inside literal/quoted text.
Active expansions inside double quotes still count.

| Complexity factor | Contribution | Cap |
| --- | --- | --- |
| Commands beyond the first | 3 per additional command | 30 |
| Pipeline connectors beyond the first | 3 each, in addition to the existing first-pipe charge of 5 | 12 |
| Redirections, including input redirects | 3 each | 15 |
| Advanced redirects: descriptor duplication/close/move, explicit fd > 2, clobber override, read/write, combined streams, heredocs/here-strings | 5 each, in addition to redirection charge | 15 |
| Parameter/arithmetic expansions | 2 each | 12 |
| Command/process substitutions | 5 each | 20 |
| Compound constructs: conditionals, loops, groups, functions, traps, coprocesses | 4 each | 20 |
| Maximum execution nesting beyond the first level | 4 per additional level | 16 |

The command count is the maximum of syntax commands and lowered intents,
preserving conservative charges for synthetic carriers and discovered embedded
commands. Compound/substitution scopes increase nesting; quoting and branch
containers do not. Ordinary `/dev/null` use has no device surcharge, but its
redirection still counts. Device detection inspects file effects and redirect
targets, not literal output arguments; it ignores repeated slashes and `.`
components and conservatively treats parent traversal under `/dev` as device
access. It never consults the host filesystem or resolves symlinks.

Every observed contribution has a `RiskFactor` with a typed axis, raw `points`,
`applied_points`, reason, and `RiskEvidence`. Evidence identifies a command,
effect, redirect, parsed syntax summary, or canonical graph in the retained
`IntentProgram`; it is not runtime evidence or a fabricated source span.
Only the winning command's factors apply on an axis (ties choose the first);
other observations remain visible with zero applied points. Caps can also
reduce applied points to zero. Applied points sum **exactly to each axis**,
not to the nonlinear headline. Inspect `RiskScore::axes()`/`axis_score(...)`;
`score()` and `RiskLevel` refer to the unified headline.

Ordinary single-axis simple commands keep their scores. Cross-axis totals can
change in either direction compared with the former scalar additive scorer;
review existing maximum-risk thresholds. This does not change Cedar policy
precedence, uncertainty visibility, or default-deny. Trust and authorization
belong to externally supplied policy, not self-attestation by a proposing model.

The syntax pass does not reparse raw heredoc bodies, arithmetic-expression
internals, unstructured parameter suffixes, or interpreter payload strings.
Composition currently uses structural/substitution evidence, not a new detector
for secret-to-upload or download-to-execution flows. Cross-axis evidence overlap
is an acknowledged limitation of saturating accumulation.
[Issue #44](https://github.com/enosar/abalone/issues/44) records the long-term
evidence-aware aggregation goal: overlap groups, diminishing returns, calibrated
weights, and supported dataflow interactions, while retaining all five axes.
See [decision 0021](decisions/0021-five-axis-saturating-risk.md) and the
[Lean mapping](../lean/README.md).

`Abalone::score` and `Abalone::score_with_hints` expose this numeric assessment
alone; hints affect lowering and scoring only, and neither Cedar policies nor
the risk threshold are enforced.

### 4. Cedar safety check

`crates/abalone-policy/src/cedar_engine.rs` and `src/lib.rs` evaluate Syntax IR
and Intent IR against Cedar `permit`/`forbid` policies plus an optional risk
threshold. The engine exposes `Abalone::check`, `Abalone::evaluate`, and their
`_with_hints` variants.

- Execute checks evaluate `Action::"execute"` for each lowered `CommandIntent`
  and expose context fields including `program`, delegated wrapper identity
  (`delegated_program`), primary intent, all intents/verbs, command `tags`
  (union of wrapper and delegated tool tags), resolved `flavor`,
  `environment_flavor`, network operations, domains, IP addresses, ports,
  `network_raw_operands`, `has_unknown`, and correlated canonical dataflow
  facts (`canonical_operations`, `canonical_operators`, `canonical_matches`,
  `canonical_target_matches`, `canonical_unresolved`, `canonical_incomplete`).
  `evaluate()` additionally exposes `CommandEvaluation.canonical` and the full
  graph on `ScriptEvaluation.intent_ir.canonical`.
- Syntax checks evaluate `Action::"syntax"` with syntax features discovered
  recursively across substitutions and modifier words.
- Cedar evaluation diagnostics errors fail closed
  (`cedar_evaluation`/`cedar_syntax_evaluation`).

The full request model and policy guidance are in
[Permissions & Cedar Policy](permissions-spec.md).

## Non-goals and boundaries

`abalone` is a single static-analysis layer. It does not provide execution,
sandboxing, OS permissions, or complete runtime semantics. An `allowed`
decision must be combined with firewall rules, OS/container sandboxing,
least-privilege permissions, secrets isolation, egress controls, monitoring, and
human review where appropriate. See [Security Model](security-model.md),
[Trusted Computing Base](tcb.md), and [Known Gaps](known-gaps.md).
