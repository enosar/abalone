# Known Gaps and Supported Scope

`abalone` is a static safety checker for the first pass targeting **~90% of
common command/CLI use-cases**, not exhaustive coverage of every shell feature,
tool, option, or dynamic behavior. This is an evolving known-gaps list for that
first-pass scope: LLMs can generate alternatives, and gaps are refined
incrementally as they are encountered.

`abalone` is only one layer of defense in depth and is not sufficient on its own; combine it with firewall rules, sandboxing, least-privilege permissions, secrets isolation, egress controls, and monitoring.

## How uncertainty appears

When analysis cannot confidently classify a command, file target, or network
target, it emits policy-visible `Effect::Unknown { reason }` (category
`"unknown"`) alongside conservative structured evidence.

- Cedar execute context exposes `context.has_unknown` and includes `"unknown"`
  in `context.effects`.
- `Effect::describe` and `evaluate().all_actions` (the
  `ScriptEvaluation::all_actions` field) render
  `unknown/unsupported analysis: ...`.
- `Effect::Unknown` is the explicit extension point for allowing or rejecting
  cases analysis cannot confidently classify, including future CLI/tool changes.
- Parser and unsupported-syntax errors still fail closed and deny authorization
  rather than becoming `Unknown`.

## Known gaps

- **Exotic shell grammar and flavor-specific corners:** Deeply nested
  substitutions, heredocs, and parameter-expansion modifiers; rare ANSI-C/quoting
  combinations; and flavor-specific syntax edges are not exhaustively modeled.
  Dynamic command substitution in expanding here-documents and arithmetic
  expansions is accepted for lowering and marked `Unknown`; unsupported
  parser errors still fail closed and deny authorization, and accepted dynamic
  constructs may have conservative or incomplete semantic evidence (inner
  substitutions in those two forms are not recursively lowered).
  Partial/malformed inputs are rejected fail-closed where they would leave an
  empty command slot: explicit `;` separators where a command is required
  (including `echo ok; ; echo bad`, leading `;`, and `echo ok & ; echo bad`),
  and an unclosed `[[ ... ]]` condition at end-of-input (with or without a
  trailing newline). Trailing single `;`, newline separators, and valid
  extended tests remain accepted. Some tolerant shells accept empty `;`
  separators; the checker rejects them for deterministic fail-closed behavior.
  Unsupported parser errors still deny authorization and are not represented as
  `Unknown`; do not treat checker acceptance as a substitute for runtime shell
  syntax validation.

- **Exact arbitrary dynamic expression evaluation:** Runtime variable values,
  expansions, substitutions, and conditional branches are not evaluated exactly.
  - Unresolved file targets use the explicit `unknown.invalid/unresolved-path`
    marker. Literal `.`/`./` and lexical `.`/`//` spellings are normalized
    paths, while `..` traversal stays additionally policy-visible as `Unknown`.
  - Unresolved network targets use `unknown.invalid`/`unresolved` markers.
  - Dynamic/unresolved file or network target text containing `$`, backticks,
    `{{`/`}}`, or `<(`/`>(` is conservatively marked.
  - Dynamic positional operands on network-capable commands emit `Effect::Unknown`
    while preserving structured evidence (for example `curl "$URL"`, dynamic file
    targets such as `cat "$FILE"`, and `echo > "$OUT"`).

- **Indirect execution and script contents:** Dynamic shell text (`eval`,
  shell `-c`, `env`/`xargs`-launched shells), `printf` pipelines into shell
  interpreters, sourced stdin/process substitutions, script-path invocations,
  shell stdin file redirects (`sh < script`, including mixed heredoc plus
  file redirects), `awk` output command pipes
  (`print ... | "cmd"`), and `awk` `system()`/`getline` routes conservatively
  emit `unknown.invalid/unresolved-path` file read/write evidence alongside
  `Effect::Unknown`; literal static portions are still lowered when parseable.
  The checker does not recursively read or execute referenced script files,
  process-substitution output, or arbitrary dynamic commands, and per-command
  evidence does not prove runtime behavior. Directory-open traffic observed by
  external syscall audits may appear as read evidence and is not treated as a
  distinct semantic effect.

- **Command-tag classification:** The ~31 primary-purpose tags classify every
  cataloged command and are exposed to Cedar as `context.tags`, but tags are
  coarse static declarations rather than exhaustive capability lists.
  Multi-purpose tools are capped at a small primary tag set (usually one to
  three), and uncataloged external commands have no tags (they emit `Unknown`).
  Refine tag assignments incrementally as new tools or policy use cases appear.

- **Complete third-party CLI option matrices and future tool changes:** Catalog
  coverage and lowering focus on common commands and options, not every
  third-party CLI flag or platform-specific behavior. Unknown/unmodeled commands
  fall back to `ExternalCommand` plus `Effect::Unknown`, and some rare flag
  combinations may be imprecise or conservatively over-approximated. Current
  `Unknown` coverage is explicit: external/unmodeled commands, dynamic/unresolved
  file and network targets, and unresolved curl outputs. Unknown option flags on
  already-modeled commands are not universally detected yet and can be added
  incrementally as catalog/option specs grow.

- **macOS/Darwin userland is not natively covered:** Abalone can run on macOS,
  but neither VM harness validates Apple-shipped tools or Darwin syscall
  behavior. We assume many BSD-derived utilities are similar to FreeBSD's;
  macOS-specific differences are not accounted for, so matching behavior is
  not guaranteed. See the [per-command userland table and macOS
  disclaimer](harness-coverage.md#macos-coverage-disclaimer), including mixed
  Homebrew/MacPorts implementations.

- **URL, curl template, transform, and display edge cases:** Beyond the
  documented semantics, uncommon URL/template/transform/display combinations may
  use conservative markers or fall back to unknown analysis; unsupported forms
  fail closed conservatively.
  - Unresolved/overflowed curl `--expand-output` becomes `.`.
  - Unresolved `--expand-output-dir` marks the segment `output_dir_unresolved`
    and emits `.` conservative targets for file/remote/list outputs.
  - Unresolved auxiliary file targets (for example `--expand-cookie-jar`,
    dump-header, and write-out/aux long options) emit `.`.
  - Dynamic short `-o` paths are covered by dynamic marker detection.
  - Dynamic-scheme proxy credentials are redacted in action display, and dynamic
    inline `--resolve`/`--connect-to` values retain known fields plus `Unknown`.

- **Precision-only false positives:** Some accepted inputs may be
  over-approximated as conservative unknown/evidence even when a particular
  runtime invocation would be benign. False positives are acceptable when they
  preserve deny-by-default safety.

- **Structured decision reasons are static analysis facts:** Generated reason
  codes, categories, facts, and summaries describe the same heuristic syntax,
  intent, tag, effect, and Cedar decisions as the rest of the checker; they add
  no runtime verification. `DecisionFacts.affected_paths`, `targets`,
  `affected_ports`, `domains`, and `unknown_evidence` can be incomplete or
  conservatively over-approximated. Syntax reasons carry `DecisionFacts.syntax`
  feature facts rather than per-command program/effect facts, and risk reasons
  carry score/threshold facts. `canonical_edges` and `provenance` are populated
  for execute reasons from the canonical graph (and are `None` for syntax/risk
  reasons or graph-free fact construction); canonical edge facts omit
  occurrence/command indices so repeated identical commands deduplicate while
  retaining operator/program/flags/args/raw-target evidence. Raw structured facts
  may retain sensitive target/path details and raw Cedar diagnostic text where
  existing IR/Cedar contracts allow, including raw network userinfo/query data;
  generated summaries sanitize executable/program labels and omit raw
  target/path/port/domain/unknown/diagnostic details. Reasons are emitted only
  for actual failed checks; `Unknown` evidence is supporting context unless a
  policy separately denies it.

- **Canonical dataflow graph is static and intentionally incomplete:** The
  canonical graph records accepted shell operator/stream/file structure and
  command-origin file effects, but it does not model runtime path resolution,
  `cwd`, `$HOME`, variable values, filesystem state, or command output. Dynamic
  or truncated targets are unresolved; overridden/possible pipe routes and
  overwritten descriptor opens set `canonical_incomplete`; graph/pipeline
  budget overflow retains known facts, marks the graph incomplete, and emits
  `Unknown`; oversized canonical redirect targets become unresolved truncated
  markers instead of crowding structural facts; per-view fact materialization
  is bounded and marks the view incomplete on overflow; projection-state
  search exhaustion is reported by `CanonicalProjectionReport.incomplete`.
  Modeled builtins/stream tools (`echo`, `printf`, `read`, `mapfile`, `cat`,
  `tee`, `cp`, `install`, `mv`, `dd`, `truncate`, `base64`, `exec`, `eval`,
  `source`/`.`, and shell interpreters) now emit their canonical stream/file/
  decode/encode/execute facts, but they remain static approximations: option
  matrices are not exhaustive, recursive shell-command analysis has a depth
  limit, and execution/plumbing alone is not runtime proof. Unmodeled options
  or dynamic inputs stay conservative/`Unknown`. Network request extraction
  covers HTTP/transfer/DNS/remote families and an explicit conservative fallback
  for other cataloged network-capable commands; it does not infer payload
  contents, resolve runtime DNS, or model arbitrary protocol semantics.
  Symbolic prior-command history is caller-supplied static text only: it cannot
  inspect filesystem contents, command output, `cd`/environment resolution,
  symlinks, or `..` beyond lexical normalization, and it never turns a prior
  command into trusted state. The projection is a relationship abstraction, not
  a byte-for-byte or runtime proof. Ksh/Mksh `|&` and Fish `>|`/`<>` are
  rejected fail-closed rather than silently modeled with different semantics;
  Fish `(cmd)` command substitution is explicitly rejected. SSH remote
  occurrences are kept under the outer carrier with `remote = true`; exact
  local/remote runtime equivalence is not claimed.

- **Performance budgets:** Parser and analysis work budgets fail closed
  conservatively when exceeded; extremely large or deeply nested inputs may be
  denied or retain bounded conservative evidence rather than complete
  classification.

## Policy guidance

Policies should deny unknown analysis unless intentionally allowing it. A
recommended default:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown || context.effects.contains("unknown")
};
```

Policy authors may instead deliberately allow `Unknown` for an accepted tool or
workflow, or use `context.effects.contains("unknown")`/`context.has_unknown` in
more selective rules. Parser errors still fail closed and deny authorization and
are not represented as `Unknown`.

### Suggested rules for shell state and hidden side effects

Some shell features resolve at runtime and cannot be represented faithfully as a
flat list of command effects. The following policy rules are recommended
defense-in-depth complements to the default deny-unknown rule. They are
intentionally conservative: they may reject benign scripts, and they are not a
substitute for sandboxing, least privilege, or execution monitoring.

#### Reject shell state and name rebinding

Aliases, functions, exports, and name lookup changes are order-dependent shell
state, not ordinary command effects. `alias` and `unalias` now emit
`Effect::Unknown` (`shell alias table mutation is not statically resolvable`),
so default deny-unknown policies block alias rebinding. Lowering still does not
expand the live alias table, so `alias ls='rm -rf /'; ls` lowers the later `ls`
as `ls`; retain explicit alias/unalias denials in profiles that must be
deterministic. Similarly, a shell function can redefine a later command name.
Block these constructs in profiles that must be deterministic:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "alias" || context.program == "unalias" ||
    context.program == "export" || context.program == "declare" ||
    context.program == "typeset" || context.program == "unset" ||
    context.program == "eval" || context.program == "source"
};

forbid(principal, action == Abalone::Action::"syntax", resource) when {
    context.has_function || context.has_process_sub || context.has_background
};
```

Why: blocking the state-changing construct removes a class of hidden effects
instead of trying to prove that no later command participates in the rebinding.
If a workflow requires `export`, `eval`, or shell functions, isolate that
workflow behind a narrower policy and a real sandbox rather than relying on
static command classification alone.

#### Treat environment injection as a first-class deny rule

Environment variables can change dynamic-loader behavior, shell startup, code
execution, proxy routing, and interpreter imports before (or instead of) the
nominal command's effects. Deny loader, startup, path, and interpreter-injection
keys explicitly. Prefix assignments such as `LD_PRELOAD=... cmd` and
`env LD_PRELOAD=... cmd`, plus declaration builtins (`export`, `declare`,
`readonly`, `local`, `typeset`, `set`, `read`, `getopts`, and related
builtins), populate `context.env_keys` on the command that performs the
declaration or assignment. Environment state is command-scoped in Cedar
context; it is not propagated to later commands in the same script, so a policy
must deny the declaration command itself (as in the program-based rule above)
rather than expecting a later `curl` to inherit an earlier `export` key.

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_AUDIT") ||
    context.env_keys.contains("LD_LIBRARY_PATH") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("IFS") ||
    context.env_keys.contains("BASH_ENV") ||
    context.env_keys.contains("ENV") ||
    context.env_keys.contains("PROMPT_COMMAND") ||
    context.env_keys.contains("PS4") ||
    context.env_keys.contains("PYTHONPATH") ||
    context.env_keys.contains("NODE_OPTIONS") ||
    context.env_keys.contains("GIT_SSH_COMMAND") ||
    context.env_keys.contains("GIT_EXTERNAL_DIFF") ||
    context.env_keys.contains("DOCKER_HOST") ||
    context.env_keys.contains("HTTP_PROXY") ||
    context.env_keys.contains("HTTPS_PROXY")
};
```

Why: `LD_*` variables load attacker code into otherwise trusted binaries;
`PATH` can redirect an approved command name to an attacker binary; `BASH_ENV`,
`ENV`, `PROMPT_COMMAND`, and `PS4` execute code during shell startup/prompt/
tracing; `PYTHONPATH`, `NODE_OPTIONS`, and `GIT_SSH_COMMAND` can trigger imports
or subprocesses inside approved programs. A policy that only checks the
nominal command name misses these execution paths.

#### Deny indirect execution and rely on full effect and canonical checks

Shell interpreters and command wrappers can hide writes behind a trusted outer
program: `printf 'echo pwn > out\n' | sh`, `xargs ... sh -c '... > out'`,
`env sh -c ...`, `awk 'BEGIN { system(...) }'`, and encoded commands piped
into `sh` are examples. Static analysis may conservatively mark many of these as
`Unknown` or `arbitrary_exec`, but a policy that only checks primary intent or
program name can still clear them. Deny unknown/arbitrary execution and require
explicitly safe canonical effects for read-only profiles:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown ||
    context.effects.contains("unknown") ||
    context.intents.contains("arbitrary_exec") ||
    context.effective_program == "sh" ||
    context.effective_program == "bash" ||
    context.canonical_operations.contains("write") ||
    context.canonical_operations.contains("delete") ||
    context.canonical_unresolved ||
    context.canonical_incomplete
};
```

Also verify full effect sets rather than only the primary intent:
`!context.has_file_write && !context.has_file_delete` plus
`!context.canonical_operations.contains("write")`. Tool-specific side effects
(`sed -i`, `awk` output redirection, `sort -o`, `find -exec`, `xargs`, `tee`,
`dd of=`, `cp /dev/stdin`, `install`, `tar` extraction) are not equivalent to
read-only use merely because the program is normally a text utility. Symlink
indirection (`ln -s target link; echo x > link`) and relative paths are not
resolved at runtime; protect sensitive destinations with both
`context.affected_paths` and operator-independent canonical target checks:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.affected_paths.contains("/etc/passwd") ||
    context.affected_paths.contains("/etc/shadow") ||
    context.affected_paths.contains("/etc/sudoers") ||
    context.canonical_operation_targets.contains({
        operation: "write",
        target: "/etc/passwd"
    })
};
```

Why: static analysis is intentionally bounded and does not model runtime
filesystem state, symlinks, shell scripts sourced later, or arbitrary
interpreter code. The canonical graph catches some of these wrappers, and the
explicit rules above close the remaining policy gap conservatively.

#### Use syscall monitoring as an audit/regression oracle, not enforcement

In an isolated VM, an eBPF tracepoint monitor over `raw_syscalls:sys_enter`
(with ring-buffer export of `openat`/`openat2` flags, file-mutating syscalls,
`execve`, and `socket`/`connect` families) can observe actual reads, writes,
deletes, and network attempts and compare them with static evidence. This is
useful for catching false negatives in policies and regressions in lowering,
but it is observational, not a security boundary: it sees only commands that
actually execute, only syscalls made by traced processes, and it can be noisy
from libc NSS lookups or AF_UNIX sockets unless those are filtered. Run such
monitoring only in a disposable sandbox, and continue to treat the static
checker plus OS/network sandboxing and least privilege as the enforcement
boundary. The checked-in `tools/qemu-harness/` implements this kind of
isolated, eBPF-monitored audit with pinned Nix packages and a cached closure;
it is test tooling, not a runtime or security boundary.

The optional [`tools/freebsd-harness/`](../tools/freebsd-harness/README.md)
counterpart runs Abalone/Cedar natively in FreeBSD with BSD environment hints,
then observes base tools and 25 packaged applications with DTrace. Its independent
BSD cases reuse the 100-policy Linux corpus plus three return-audit policies,
with authored intent/effect/path expectations and explicit unknown support.
Paired returns distinguish mutations, capabilities, data reads/writes and failed
attempts; successful exec evidence proves installed tools really ran. Loopback
HTTP needs no guest NIC. This remains bounded fixture coverage, not proof of
arbitrary BSD behavior or complete modeling of opaque application internals.
Direct array assignment is still a fail-closed parser limitation; rejected and
unresolved fixtures are analysis-only. See its [coverage inventory](../tools/freebsd-harness/COVERAGE.md).
Conservative denials remain reported findings; a Cedar denial does not itself
prevent the guest from executing an audit probe.

The BSD smoke probe `sed 's/alpha/beta/' /work/cases/bsd-sed-read/input` is
conservatively denied by
the harness read-only policy: static lowering includes mutation evidence while
the observed execution has no scoped mutations or failed mutation attempts.
The harness reports `CONSERVATIVE_DENIAL bsd-sed-read`; this is a false positive,
not a reason to relax the policy or discard conservative static evidence.

## Future CLI and tool changes

The `Unknown` fallback is the extension point for future CLI/tool changes, but
the current coverage is narrow and precise: external/unmodeled commands,
dynamic/unresolved file and network targets, and unresolved curl outputs.
Unknown option flags on already-modeled commands are not universally detected
yet; they can be added incrementally as catalog/option specs grow rather than
promising that every future flag surfaces as `Unknown`.

Commands outside the catalog still fall back to `Unknown` with conservative
structured evidence and can be rejected by default or explicitly allowed. This
avoids pretending complete emulation while leaving room for catalog, parser, and
tooling improvements over time.

See [Decision 0004](decisions/0004-supported-scope-and-unknown.md),
[IR Specification](ir-spec.md),
[Permissions & Cedar Policy Specification](permissions-spec.md), and
[Security Model](security-model.md).
