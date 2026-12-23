# Trusted Computing Base (TCB) & Guarantee Boundaries

`abalone` establishes static safety decisions over clearly defined analysis
boundaries rather than claiming universal command safety.

`abalone` is one layer of defense in depth and is not sufficient on its own.
Its guarantees cover static parsing, lowering, scoring, and Cedar evaluation of
the supplied command text; they do not provide isolation, execution control, or
policy completeness. Combine `abalone` with firewall rules, OS/container
sandboxing, least-privilege permissions, secrets isolation, egress controls, and
monitoring so a missed analysis or policy mistake does not become a host or
network compromise.

## Trusted Computing Base (TCB)

The TCB consists of:

1. **Rust standard library and `rustc` compiler.**
2. **`cedar-policy` evaluator (`4.16.0`)** and the caller-supplied policy,
   optional schema, and optional entities in `ValidationSpec`, plus the caller's
   `ShellDialect` and `IntentHints`.
3. **Abalone's parser, catalog, network analysis, intent lowering, scorer, and
   Cedar checker:**
   - `crates/abalone-syntax/src/parser.rs`
   - `crates/abalone-syntax/src/ir.rs`
   - `crates/abalone-intent/src/catalog/`
   - `crates/abalone-intent/src/intent/`
   - `crates/abalone-intent/src/network/`
   - `crates/abalone-intent/src/vocab.rs`
   - `crates/abalone-scorer/src/lib.rs`
   - `crates/abalone-policy/src/cedar_engine.rs`
   - `src/lib.rs`

Outside the TCB are the operating system, shell runtime, external binaries,
network stack, and caller execution environment. `abalone` makes no guarantee
about how a command behaves after an `allowed` decision.

## Claimed guarantees and their limits

| Guarantee | Mechanism | Explicit limit |
| --- | --- | --- |
| **Execute authorization (default-deny)** | Cedar `Authorizer` evaluates `Action::"execute"` for each lowered `CommandIntent`; no matching `permit` denies, and `forbid` overrides `permit`. | Only as restrictive as the caller's Cedar rules. `ValidationSpec::with_schema` is used for entity loading and request construction, not policy type validation. Lowering and scoring are heuristic. |
| **Shell flavor gating** | `parse_script` uses the caller's `ShellDialect` and rejects extensions outside its feature matrix. | The dialect is declared, not probed. Parser acceptance is not full semantic analysis; accepted input may contain unrepresented runtime behavior. |
| **Command tag denylists** | Catalog entries carry `CommandTagSet` tags; `context.tags` exposes the union of wrapper and delegated-program tags; Cedar `forbid` can match tags. | Tags are coarse static labels, not complete capability lists. Uncataloged tools have empty tags and must be rejected via `Unknown`. |
| **Environment flavor resolution** | `IntentHints::flavor` (`Auto`/`Gnu`/`Bsd`/`BusyBox`) selects catalog flavor and exposes `flavor` and `environment_flavor`. | Hints are trusted declarations; static catalog inventories may misclassify commands or miss installation-specific behavior. |
| **Syntax gating** | Cedar `Action::"syntax"` blocks matching `forbid` policies, and request/context construction failures fail closed. | Forbid-only by default: a syntax `permit` is required only when `ValidationSpec::with_require_syntax_permit(true)` is set. |
| **Risk threshold** | `ValidationSpec::max_risk_score` (`0..=99`) is checked by `Abalone::check` and `Abalone::evaluate`. | `Abalone::score` and `Abalone::score_with_hints` skip Cedar and threshold enforcement; scoring is heuristic. |
| **Validation scope** | Syntax IR plus lowered Intent IR, including nested substitutions, redirects, traps, wrappers, Git, downloads, and network listener evidence. | Not every construct produces a separate execute intent; deny unanalyzable syntax. See [Validation scope details](#validation-scope-details). |
| **Policy-visible unknown analysis** | Conservative fallbacks emit `Effect::Unknown { reason }`, category `"unknown"`, and `context.has_unknown`, while retaining structured evidence. | An explicit decision point, not a completeness guarantee; policies must reject it unless intentionally allowing it. See [Known Gaps](known-gaps.md). |
| **Policy evaluation errors** | Execute and syntax evaluations surface Cedar diagnostics errors as `cedar_evaluation` / `cedar_syntax_evaluation` and deny even alongside a matching permit. | Request/context errors are also fail-closed; policy authors must test policies and keep schemas/entities consistent. |
| **Fail-closed parsing** | `parse_script` rejects detected malformed/unsupported syntax, unsupported dialect extensions, dynamic `trap` signal operands, unsupported dynamic expansions, and bounded-input overruns. | Detection is syntactic and bounded. Accepted syntax may still lower conservatively. See [Fail-closed parsing details](#fail-closed-parsing-details). |
| **Static analysis only** | No command generation, escaping, assembly, or process execution code is part of the library. | Callers own execution, sandboxing, and TOCTOU-safe invocation; combine `abalone` with independent controls. |

### Validation scope details

- Every lowered `CommandIntent` in the final `IntentProgram` is validated by
  Cedar, including nested command substitutions lowered from command words,
  environment assignments, and arguments. SSH inline remote commands are a
  deliberate exception to separate per-program intents: their intents/effects
  are merged into the outer SSH transport `CommandIntent`, so remote programs
  are not independently submitted to Cedar `Action::"execute"` (policies see the
  transport command's merged context, `remote_hosts`, and `has_unknown`).
- Assignment, compound, and trap redirects are represented explicitly.
  Effect-free compound redirects are skipped; redirect-only commands emit
  bounded synthetic `:redirect` intents; effectful container redirects preserve
  their targets and fail closed with `Effect::Unknown` on overflow. A literal
  executable named `:redirect` remains external.
- Dynamic `trap` handlers emit `ArbitraryExec` and `Effect::Unknown`. Trap
  prefix assignments emit `EnvMutation` once on the first handler-depth/dynamic
  intent, with key-free markers on later intents, or on a synthetic `trap`
  intent when no command exists. Empty or non-static evidence is bounded and
  fails closed when over budget.
- Wrapper delegation covers `busybox`/`env` (including clustered, unknown, and
  ambiguous options and `delegated_program`), and `nice`/`nohup`/`setsid`
  delegated commands lower to primary `ArbitraryExec` while dropping
  `ProcessControl`.
- Analysis covers operand-aware GNU `sed`, `find` predicates, subcommand-aware
  Git options and destinations, download output/credential handling, SSH
  forwarding and jump hosts, Docker publication and daemon endpoints, socat/ncat
  execution options, and transfer running listeners.
- Bash/Zsh `/dev/tcp` and `/dev/udp` file-opening redirects become network
  intents; other dialects treat those paths as files. Here-string/heredoc
  delimiters are not network redirects.

### Fail-closed parsing details

- `parse_script` rejects dialect extensions outside the feature matrix
  (including `coproc` headers in non-supporting dialects), unsupported
  dynamic braced parameter expansions containing `$` or backticks (other than
  `${$}`), executable braced forms containing whitespace/control characters,
  dynamic arithmetic commands/expansions containing `$(...)`, `${...}`, or
  backticks, and expanding here-document content with dynamic substitutions or
  control forms.
- Dynamic/non-static `trap` signal operands are rejected. `$-` is parsed as a
  special parameter, Bash single-operand named signal resets are recognized
  case-insensitively, and numeric signal operands are bounded to `0..=64`.
- Raw NUL bytes are rejected globally, including inside quoted and unquoted
  here-document bodies. Parser depth (64 scopes) and work (2,000,000 units)
  budgets, plus the canonical JSON container-depth limit, bound nesting.
- Nested substitution and recursive static `trap` handler errors are rebased to
  enclosing offsets with UTF-8-safe spans. Keyword recognition requires lexically
  bare words, and empty top-level scripts are rejected while empty static
  `trap` handlers remain valid.
- Accepted syntax is not full semantic analysis: unresolved dynamic words and
  other accepted constructs may still lower conservatively. See
  [IR Specification](ir-spec.md) and [Security Model](security-model.md).
