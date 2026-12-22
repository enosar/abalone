# Architecture

`abalone` is structured as a multi-instance, two-layer IR pipeline for coding harnesses that statically decides whether a shell command is safe to execute:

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

## Workspace Crates

The repository is a Cargo workspace with four library sub-crates and a facade crate:

- `abalone-syntax` (`crates/abalone-syntax/`) — Layer 1 Syntax IR (`ir.rs`, including `ShellDialect` feature capabilities) and parser (`parser.rs`).
- `abalone-intent` (`crates/abalone-intent/`) — Layer 2 Intent IR (`intent/` modules), standardized vocabulary (`vocab.rs`), network target analysis (`network/` modules), source-inventory command catalog (`catalog/{mod.rs,specs/,sources/}`), coreutils classification (`coreutils.rs`), and lowering from Syntax IR.
- `abalone-scorer` (`crates/abalone-scorer/`) — Deterministic risk scoring over Intent IR.
- `abalone-policy` (`crates/abalone-policy/`) — Cedar policy validation of Syntax IR and Intent IR.
- `abalone` (repository root) — Facade crate preserving the public module paths, flat re-exports, `Abalone` engine, and top-level errors.

Dependencies flow one way: `abalone-syntax` <- `abalone-intent` <- `abalone-scorer` <- `abalone-policy` <- `abalone`, with `abalone-policy` also depending on `abalone-syntax` to evaluate Layer 1 syntax checks. There are no cyclic dependencies.

## Stages

1. **Layer 1 Syntax Parser (`crates/abalone-syntax/src/parser.rs`, `ir.rs`)**: Parses `sh`, `dash`, `ash`, `bash`, and `zsh` scripts according to a `ShellDialect` hint into `IrProgram`. All POSIX-compatible flavors parse the full syntax tree (functions, variables, conditionals, loops, pipelines, lists, subshells, brace groups, redirections, command substitutions). Bash/zsh extensions — `function` keyword, `[[ ... ]]`, `(( ... ))`, process substitutions, here-strings, and `select` — are gated by `ShellDialect` capability methods; `repeat` is Zsh-only. Unsupported extensions produce `ParseError`. Nested substitution parse errors are rebased to enclosing offsets with UTF-8-safe spans, and a shared per-thread parse depth/work budget (64 scopes, 2,000,000 work units) rejects deeply nested input including Zsh alternate `repeat` bodies; braced parameter expansions include multi-digit positional parameters such as `${10:-...}`, modifiers inside double quotes preserve quote context so single quotes do not hide substitutions, ANSI-C quoting `$'...'` is recognized only outside double quotes so it cannot hide substitutions inside double quotes and its escapes are decoded before classification, unsupported dynamic or executable braced forms (whitespace/control characters) are rejected while `${$}` is allowed, dynamic arithmetic commands/expansions containing `$(...)`, `${...}`, or backticks are rejected, backslash-newline continuations are removed outside single quotes and here-document bodies (including within double quotes), and here-document delimiter quoting is tracked lexically (unquoted delimiters such as `$EOF` expand and are checked; backslash-, single-, or double-quoted delimiters keep the body literal), with expanding bodies checked as logical lines after continuation joining.
2. **Layer 2 Intent Lowering (`crates/abalone-intent/src/intent/`, `network/`, `catalog/{mod.rs,specs/,sources/}`, `vocab.rs`)**: Converts `IrProgram` into `IntentProgram` using an `IntentHints` flavor hint (`Auto`, `Gnu`, `Bsd`, `BusyBox`). Resolves each command through source-inventory catalogs and attaches a primary-first list of standardized `IntentKind`s, verbs, structured `Effect`s, and normalized network targets (domains, IP addresses, ports, operations). Catalog inventories and specifications are split into bounded source/category modules; intent lowering, classification, effects, wrappers, Git, and download options are bounded responsibility modules; network analysis is split into target, option, and port modules.

   Catalog sources are independent inventories combined by one lookup:

   | Source | Count | Notes |
   | --- | --- | --- |
   | GNU coreutils | 107 | `GNU_COREUTILS` programs (`catalog/sources/gnu_coreutils.rs`) |
   | BSD coreutils | 321 | `BSD_COREUTILS` FreeBSD `bin`/`usr.bin` utilities and extras (`catalog/sources/bsd_coreutils.rs`) |
   | BusyBox applets | 307 | `BUSYBOX_APPLETS` (`catalog/sources/busybox_applets.rs`), including `ash`, `sh`, `hush`, `reboot`, `poweroff`, `halt`, `busybox` |
   | Shell built-ins | 119 | Unique union of `SHELL_SH_BUILTINS`, `SHELL_BASH_BUILTINS`, `SHELL_ZSH_BUILTINS`, and `SHELL_ASH_BUILTINS` (`catalog/sources/shell_builtins.rs`) |
   | External top-150 | 150 | `TOP_150_COMMANDS` (`catalog/sources/top150_commands.rs`) additional list (first 150 entries of the former top-500 list) |

   A command may appear in multiple sources. `CoreutilFamily` is derived from source membership (shell built-in, shared, GNU, BSD, BusyBox, or external), while the resolved `flavor` prefers an explicitly hinted flavor when available, otherwise falls back in `Gnu` -> `Bsd` -> `BusyBox` order; shell built-ins under `Auto` and unknown externals resolve to `Auto`. Layer 2 also handles BusyBox multicall and `env` delegation (consuming clustered `env` options and assignments, forcing unknown/ambiguous options and `env -S` to `ArbitraryExec`, using the delegated command's flags/profile for risk, keeping BusyBox-mediated assignment keys separate from delegated positional args, and exposing `delegated_program` to scoring/Cedar), Git remote/subcommand/submodule/option-terminator handling and output files (including `submodule foreach` `ArbitraryExec`, clone option operands such as `-u`/`--upload-pack`/`--filter`, option-arity-aware remote operands with `git@host:repo` and userless `host:repo` SCP remote targets on port 22, execution-sensitive `-c`/`--config-env`/`--exec-path`/`--upload-pack` overrides as primary `ArbitraryExec`, local pathspecs containing `@`, and clone directory derivation from real URL/scp paths), `nice`/`nohup`/`setsid` delegated commands as primary `ArbitraryExec`, download/rewrite output files (centralized command-specific option arity across destination/download/port scanning including curl/wget/aria2c credential options such as curl proxy TLS credentials and aria2c proxy/RPC credentials, parsed URL operands including `--url=`, bare-host `wget`, and bare `host:port`, ordered duplicate destinations, per-transfer curl `-o`/`-O` with positional/unresolved transfer positions, `--next`/`-:` segment resets and `--remote-name-all`, known dotless filenames, auxiliary curl/wget/aria2c file outputs, conservative writes for unresolved wget/aria2c inputs including attached input-file/stdin forms, `wget -P` excluded as a port, `--` terminators, and credential-safe implicit names), `gpg`/`openssl` credential operand filtering before file effects, `find` read/write/exec predicates including after `--` and `-fprint -`, operand-aware conservative GNU `sed` (non-sandbox `ArbitraryExec` + one deduplicated `WriteFiles`; `--sandbox` drops that pair, with `-i` writes preserved), effect-free compound redirect skipping and direct `:redirect` synthetic construction, Bash/Zsh `/dev/tcp`/`/dev/udp` network redirects with here-string/heredoc delimiters excluded, Bash combined-output `>&file`, protocol-aware socat (including `UDP4-LISTEN`/`UDP6-LISTEN`, `UDP4:`/`UDP6:` destinations, and `EXEC:`/`SYSTEM:`/`SHELL:` endpoints becoming primary `ArbitraryExec`), `ncat`/`nc` execution options becoming primary `ArbitraryExec`, SSH option-arity forwarding extraction and clustered transport (`-Np2222`), Docker `container run`, `-p=` equals syntax, `--detach-keys` and health/runtime/value-taking options, deduplicated complete port-range expansion (including overlapping ranges), and `--publish-all` (`true`/`t`/`1`, including `=false` and `-P=false`) publication parsing only before the image with global options and daemon ports isolated, URL schemes recognized only at the start and compared case-insensitively for default ports, scheme-less and URL authorities terminating at `/`, `?`, or `#`, and scheme-less `path@host` authority parsing (userinfo only before path `@`) with authority-scoped action redaction, bracketed IPv6 classification and bare `host:port` candidates, listener bind ports separated from destination ports (filtered from destinations including address-qualified HTTP binds, with same-port bind/destination pairs preserved for `ssh`/`socat`/`docker`), command-specific option arity, and separate destination vs bind ports; shell-builtin family resolution uses the selected dialect's builtin inventory, and Zsh `zpty` is cataloged as `ArbitraryExec`.
3. **Risk Scorer (`crates/abalone-scorer/src/lib.rs`)**: Scores `IntentProgram` on a `0..=99` risk scale from its standardized intents, flags, effects, variables, substitutions, pipes, and redirections with saturating, capped accumulation. Delegated wrapper commands are scored using the delegated program profile. `Abalone::score` and `Abalone::score_with_hints` expose this numeric assessment alone without enforcing Cedar policies or the risk threshold; hints only affect lowering/scoring.
4. **Cedar Safety Check (`crates/abalone-policy/src/cedar_engine.rs`, `src/lib.rs`)**: Evaluates syntax and intent IR against Cedar `permit`/`forbid` policies plus an optional risk threshold, exposing `Abalone::check`, `evaluate`, and their `_with_hints` variants. The execute context exposes `program`, delegated wrapper identity (`delegated_program`), primary intent, all intents/verbs, resolved `flavor`, `environment_flavor`, network operations, domains, IP addresses, and ports. Syntax feature discovery recursively visits substitutions and modifier words. Cedar evaluation diagnostics errors fail closed (`cedar_evaluation`/`cedar_syntax_evaluation`). Schema validation is optional, `Action::"syntax"` is forbid-only unless `require_syntax_permit` is enabled, and only lowered commands are checked; see [Security Model](security-model.md) for coverage limits.

`abalone` does not generate, escape, assemble, or execute shell commands after the decision; callers own execution and OS isolation.
