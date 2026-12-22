# IR Specification

`abalone` has two IR layers: a pure shell **Syntax IR** in `crates/abalone-syntax/src/ir.rs` and a semantic **Intent IR** in `crates/abalone-intent/src/intent/`. Both are deterministic, cloneable, and comparable; `IrProgram` round-trips through canonical JSON (`canonical_serialize` / `from_canonical_json`).

The formal models in `lean/AbaloneProofs/Invariants.lean` and `lean/AbaloneProofs/ShellSyntax.lean` define the standardized intent, network, environment flavor, shell flavor feature, and safety-check rules at an abstract level.

## Layer 1 — Syntax IR

### Shell flavor (`ShellDialect`)

`parse_script(script, dialect)` takes the shell flavor explicitly. `ShellDialect` variants are `Sh`, `Dash`, `Ash`, `Bash`, `Zsh`, and the retained legacy `Fish` variant. Capability methods gate syntax features per flavor:

| Feature | `Sh` / `Dash` / `Ash` | `Bash` / `Zsh` | `Zsh` only | `Fish` |
| --- | --- | --- | --- | --- |
| POSIX functions (`name() { ... }`) | yes | yes | — | no |
| Variables, assignments, expansions | yes | yes | — | no |
| Conditionals (`if`, `case`, `&&`, `||`) | yes | yes | — | no |
| Loops (`for`, `while`, `until`) | yes | yes | — | no |
| `function` keyword | rejected | yes | — | rejected |
| Extended test `[[ ... ]]` | rejected | yes | — | rejected |
| Arithmetic command `(( ... ))` | rejected (parses as nested subshells if valid POSIX) | yes | — | rejected |
| Process substitution `<(...)` / `>(...)` | rejected | yes | — | rejected |
| Here-string `<<<` | rejected | yes | — | rejected |
| `select` loop | rejected | yes | — | rejected |
| `repeat` loop | rejected | rejected | yes | rejected |

All POSIX-compatible flavors parse the full syntax tree, including function definitions, variables and `KEY=VALUE` assignments, parameter expansions, conditionals, loops, pipelines, lists, subshells, brace groups, command substitutions, arithmetic expansion `$(( ... ))`, and redirections. Unsupported extensions return `ParseError`; this includes newline-terminated here-strings and `;;&` in POSIX flavors. In non-supporting dialects, `select`/`repeat` remain available as ordinary command or function identifiers unless used in loop syntax (`select var in ...`, `repeat count do ...`/`repeat count { ... }`). Zsh `repeat` supports both `do ... done` and the alternate sublist form (`repeat 3 { echo hi; }`).

### Parser limits and diagnostics

Nested command/process/backtick substitutions, parameter-expansion modifiers, and Zsh alternate `repeat` bodies share a per-thread parser scope budget: parsing is limited to 64 nested scopes and 2,000,000 work units, and exceeding either returns `ParseError`. Parse errors inside nested substitutions are rebased to enclosing-script offsets, and `ParseError` spans are clamped to UTF-8 character boundaries (with rebased positions on char boundaries). Backslash-newline continuations are removed outside single quotes and here-document bodies before words and operators are formed (including within double quotes), while single-quoted text and here-document bodies preserve them. Braced parameter expansions recognize multi-digit positional parameter names (for example `${10:-...}`). Parameter-expansion modifiers inside double quotes preserve the enclosing quote context while parsing modifier parts, so single quotes within a double-quoted modifier are literal and do not hide substitutions such as `"${X:-'$(touch marker)'}"`. Unsupported dynamic braced parameter forms whose body contains `$` or a backtick (for example `${arr[$(...)]}` or `${VAR/$(...)/...}`) are rejected as unsupported parameter expansions instead of being treated as opaque names, except for the accepted special `${$}` parameter expansion. Unsupported executable braced forms containing whitespace or `;`, `|`, `&`, `(`, `)`, `{`, or `}` are also rejected. ANSI-C quoting (`$'...'`) is recognized only outside double quotes, so inside double quotes `$'` is not treated as ANSI-C quoting and does not hide nested substitutions such as `"$'$(...)'"`; recognized ANSI-C escapes are decoded before classification, so `$'-\x65xec'` is classified as `-exec`. Arithmetic expansions `$(( ... ))` whose expression text contains `$(...)`, `${...}`, or a backtick are rejected, and Bash/Zsh arithmetic commands `(( ... ))` with such dynamic content are likewise rejected. An expanding here-document is checked as logical content after backslash-newline continuations are joined: a body containing `$(...)`, a backtick, or `${...}` together with `;`, `|`, or `&` is rejected. Delimiter quoting is tracked lexically from the raw delimiter word: unquoted delimiters (including `$EOF`) expand and are checked, while backslash-, single-, or double-quoted delimiters keep the here-document body literal.

### Syntax tree types

- `IrProgram { statements: Vec<IrStatement> }`.
- `IrStatement`:
  - `List(IrList)` — pipelines connected by `;`, `&&`, `||`, or `&` (`IrListOp`).
  - `If(IrIf)` — `if/elif/else/fi` branches and optional else.
  - `For(IrFor)` — `for var in words...; do body; done` (`items: Option<Vec<IrWord>>`).
  - `Select(IrFor)` — bash/zsh `select var in words...; do body; done`.
  - `While(IrLoop)` / `Until(IrLoop)` — condition and body programs.
  - `Repeat(IrRepeat)` — zsh `repeat count do body done` (`count: IrWord`, `body: IrProgram`).
  - `Case(IrCase)` — word, patterns, and arm bodies (`IrCaseArm`).
  - `Function(IrFunction)` — name and boxed body statement.
  - `Arithmetic(String)` — bash/zsh `(( ... ))`.
  - `ExtendedTest(Vec<IrWord>)` — bash/zsh `[[ ... ]]`.
  - `Subshell(IrProgram)` / `BraceGroup(IrProgram)`.
- `IrPipeline { negated, elements: Vec<IrPipelineElement> }`; an element is either `Command(IrCommand)` or `Compound { stmt, redirects }`.
- `IrCommand { env_assignments, program: Option<IrWord>, args: Vec<IrWord>, redirects }`; `IrCommand::extract_flags` normalizes GNU/BSD flags.
- `IrRedirect { fd, kind: RedirectKind, target: IrWord, here_doc_body }`, with `RedirectKind`: `Stdin`, `StdoutTruncate`, `StdoutAppend`, `DupIn`, `DupOut`, `StdoutStderrTruncate`, `StdoutStderrAppend`, `HereString`, `HereDoc`, `HereDocStrip`.
- `IrWord { parts: Vec<IrWordPart> }`; parts are `Literal`, `SingleQuoted`, `AnsiCQuoted`, `DoubleQuoted`, `Variable(VarExpansion)` (with optional `VarModifier`: `Default`, `Assign`, `Error`, `Alt`), `Arithmetic`, `CommandSub(Box<IrProgram>)`, and `ProcessSub { is_output, program }`.
- `IrProgram::collect_dynamic_expressions()` walks the tree and reports unresolved variables, arithmetic expansions, command substitutions, and process substitutions with role and quoting context.

## Layer 2 — Intent IR

### Hints and vocabulary

- `IntentHints { flavor: EnvironmentFlavor }` defaults to `EnvironmentFlavor::Auto`; `IntentHints::new().with_flavor(...)` sets `Auto`, `Gnu`, `Bsd`, or `BusyBox`.
- `IntentVerb`: `read`, `write`, `modify`, `delete`, `send`, `receive`, `resolve`, `listen`, `execute`, `signal`, `elevate`, `inspect`, `output`, `check`, `assign`.
- `NetworkOperation`: `send`, `receive`, `resolve`, `listen`.
- `NetworkTargetKind`: `domain`, `ip_address`, `url`, `host`; `classify_network_target(raw)` classifies raw target arguments.

### Intent program and commands

- `IntentProgram { dialect, hints, intents: Vec<CommandIntent>, has_pipes, has_conditionals, has_subshells, has_background }`. `hints` records the lowering hints.
- `CommandIntent`:
  - `program`, `family: CoreutilFamily`, `flavor: EnvironmentFlavor`;
  - `intents: Vec<IntentKind>` — primary intent first; every lowered command has at least one intent (`ExternalCommand` fallback, preserved as primary for unknown commands even with redirects);
  - `delegated_program: Option<String>` — target command for wrappers such as `busybox <applet>` and `env [opts] <command>` (used for delegated risk scoring while `program` retains wrapper identity);
  - `effects: Vec<Effect>`;
  - `flags`, `positional_args` (delegated effective flags/positionals for wrappers), `env_keys`, `redirects`, `variables_used`;
  - `has_command_sub`, `in_pipeline`, `in_conditional`, `in_subshell`, `in_background`.
- `RedirectIntent { fd, kind, target, is_write, network_operation }` — lowered redirect record; `network_operation` is `Some(Receive)` for stdin-side and `Some(Send)` for stdout-side Bash/Zsh `/dev/tcp` or `/dev/udp` targets, and `None` otherwise.
- Helper methods: `primary_intent`, `primary_intent_name`, `intent_names`, `verbs`, `network_operations`, `network_domains`, `network_ip_addresses`, `network_targets`, `affected_paths`, `affected_ports`, `has_file_write`, `has_file_delete`, `has_dns_resolve`, `has_network_send`, `has_network_receive`, `has_network_listen`, `has_port_bind`.

### Lowering notes

- Assignment-only commands emit `VariableAssignment` with redirect intents appended (`WriteFiles`/`ReadFiles`), so `X=1 > out` still exposes a file write.
- Compound statements with redirects (`if ... fi > out`, `{ ...; } > out`, loop redirects) append redirect intents in addition to lowering body commands. Redirect-bearing compounds that produce intents are constructed directly as synthetic `CommandIntent`s with program `:redirect`, shell-builtin family/risk, and redirect-only intents; effect-free descriptor redirects (for example `2>&1`, `>&-`) produce no intents and emit no synthetic command, and a literal executable named `:redirect` is classified normally as external. Nested substitutions in redirect targets are still lowered. In Bash/Zsh dialects, file-opening redirect targets under `/dev/tcp/` or `/dev/udp/` lower to `NetworkSend` or `NetworkReceive` intents and network effects rather than file intents, recorded by `RedirectIntent.network_operation`; here-string and here-document redirects (`HereString`/`HereDoc`/`HereDocStrip`) are not network redirects even when their target or delimiter text resembles `/dev/tcp/...`.
- Wrapper commands `busybox <applet> ...` and `env [options] [VAR=val ...] <command> ...` classify the delegated command iteratively over borrowed argument slices, consuming `env` option operands such as `-u NAME`/`-C DIR` (including clustered short options such as `-iu`/`-iS`) and assignments after `--`, and preserving delegated flags/positionals. `env` records only valid assignment keys (including BusyBox-mediated `env` assignments) and retains `VariableAssignment` when assignments are present; assignment operands are not added to the delegated positional args or mutation effects. Attached (`-S...`), separated, and nested `env -S` split-string invocations, as well as unknown or ambiguous `env` options, lower conservatively to `ArbitraryExec` while retaining the wrapper identity. Unresolved wrapper execution preserves the wrapper's delegated identity (`delegated_program`, e.g. `env`).
- `find` scans expression predicates from raw arguments, including after `--`, and accumulates all applicable actions (`ArbitraryExec` for `-exec`/`-execdir`/`-ok`/`-okdir`, `DeleteFiles` for `-delete`, `WriteFiles` for `-fprint`/`-fprint0`/`-fprintf`/`-fls` targets including `-`, which GNU find treats as a filename), plus `ReadFiles`. GNU `sed` scans options operand-awarely, consuming operands of `-e`/`--expression`, `-f`/`--file`, and `-l`/`--line-length` (including clustered short options) so option values are not mistaken for `--sandbox` or `-i`/`--in-place`; without `--sandbox` it conservatively emits `ArbitraryExec`, one deduplicated `WriteFiles`, and `ReadFiles` (reflecting script commands that can execute or write); `--sandbox` drops the conservative execution/write pair to `ReadFiles`, while an explicit `-i`/`--in-place` still records one `WriteFiles`. Git `remote` mutations/global options are resolved before subcommand classification. Git read commands honor `--output`/`-o` writes; Git output-option scanning stops at `--`, pathspecs after `--` remain local targets, and clone/fetch/pull write targets are local paths (URLs are not copied into file targets). Clone directory derivation from the remote requires a real URL path or scp-style `user@host:path` and otherwise falls back to `.`; an explicit non-remote destination operand is used directly, and clone consumes option operands such as `--filter`/`--reference`/`--separate-git-dir`/`-u`/`--upload-pack` before locating the repository and destination. Git network analysis parses remote operands with option arity (consuming value-taking options such as `-C`/`-c`, `--git-dir`, `--work-tree`, `--namespace`, `--exec-path`, `--config-env`, and clone options, and collecting operands after `--`) so option operands are not treated as remotes, and recognizes both userless `host:repo` and `user@host:repo` (for example `git@host:repo`) SCP-style remotes as host targets on port 22. `git ls-remote` operands after `--` are not file targets; `git submodule add`/`update`/`sync` expose network intents alongside writes, and `git submodule foreach` emits `ArbitraryExec`. Remote inspection options `show -n` remain offline while `show`/`add -f`/`update` expose network intents.
- Download tools (`curl`/`wget`/`aria2c`) share centralized command-specific option arity across destination, download-output, and port scanning, including value-taking credential/header options such as `curl --oauth2-bearer`/`--proxy-user`/`--proxy-pass`/`--proxy-tlsuser`/`--proxy-tlspassword`, `wget --ftp-user`/`--ftp-password`, and `aria2c` proxy/RPC credentials (`--rpc-secret`/`--rpc-user`/`--rpc-passwd`, `--all-proxy-user`/`--all-proxy-passwd`, and `--http-proxy-*`/`--https-proxy-*`/`--ftp-proxy-*` user/password options), so option operands are not scanned as output switches or ports (for example `wget -P` is not treated as a port). `gpg` `--passphrase`/`--passphrase-file`/`--passphrase-fd`/`--passwd` and `openssl` `-passin`/`-passout`/`-pass` operands (separated, attached, or `=` forms) are likewise filtered before file-effect and path classification. Explicit output options include curl short-option clusters (`-sLo`, `-sLO`); auxiliary file outputs emit `WriteFiles` (`curl` `--dump-header`/`--cookie-jar`/`--trace`/`--trace-ascii`/`--stderr`/`--etag-save`/`--libcurl`/`--hsts`/`--alt-svc` and `-D`/`-c`; `wget` `--output-file`/`--append-output`/`--save-cookies`/`--warc-file`/`--hsts-file` and `-o`/`-a`; `aria2c` `--log`/`--save-session`/`--save-cookies`). Implicit download filenames are derived from parsed destination/URL operands (including `curl --url=`, bare-host `wget` destinations, and bare `host:port` candidates), preserving known filenames without dots (for example `Makefile`) and falling back to `.` only when no filename is available; curl positional and `--url` operands (including unresolved/dynamic URL words) keep their transfer positions, `curl --next` or `-:` starts a new transfer segment that resets output pairing, and curl `-o`/`-O` modes are paired per ordered transfer (duplicate URL occurrences remain distinct, and `--remote-name-all` enables remote naming for transfers without an explicit output entry); unresolved download inputs (`wget`/`aria2c` with `-i`/`--input-file` in attached, separated, or `=` form, stdin `-`, or unresolved operands and no parsed URL operand) conservatively write `.`; and unresolved `-O` still records `.`, so credentials in `-u` or other option values are not treated as file paths. Text/rewrite tools (`sort`, `shuf`, `uniq`) emit `WriteFiles` for output options/operands, respect `--` option terminators, and recognize clustered short options such as `sort -ro out`. Parameter-expansion modifiers are recognized immediately after the parameter name (`${VAR:-...}`, `:=`, `:?`, `:+`, and POSIX non-colon `-`, `=`, `?`, `+`), including multi-digit positional parameter names such as `${10:-...}`, and store structured word parts so nested substitutions and variables remain visible to dynamic analysis and Cedar traversal; modifier and nested substitution parse errors are rebased to enclosing-script offsets with boundary-safe spans.
- Bash combined-output filename redirection `>&file` (without an fd prefix, non-numeric target) lowers to `StdoutStderrTruncate`; numeric descriptor duplication (`2>&1`) and close (`>&-`) remain non-writes.
- Network listening ports (`IntentKind::NetworkListen` / `Effect::PortBind`) are tracked separately from remote/destination ports (`NetworkSend`/`NetworkReceive`/`DnsResolve` / `Effect::Network.ports`), listener bind ports are removed from destination ports (including address-qualified HTTP bind destinations), except that same-port bind/destination pairs are preserved for `ssh`, `socat`, and `docker`, and `affected_ports()` returns the union. A command may be simultaneously outbound and listening; `Effect::Network.outbound` and `listen` are independent. SSH forwarding detection uses SSH option arity (consuming separated and attached value-taking option operands such as `-o` arguments or attached `-iD` so they are not mistaken for `-L`/`-R`/`-D` forwarding switches), parses optional bind addresses/bracketed IPv6 and clustered short options (for example `-NL 8080:host:80`), and SSH transport parsing handles clustered short options such as `-Np2222`, keeping the SSH transport port separate; Docker parsing consumes clustered and value-taking options (including `--runtime`, `--detach-keys`, health-check options such as `--health-interval`/`--health-timeout`/`--health-retries`/`--health-start-period`/`--health-start-interval`, and `--init-path`/`--cpu-rt-period`/`--cpu-rt-runtime`/`--memory-swappiness`), supports `container run` and `-p=`/`--publish=` equals syntax, expands complete publication port ranges (for example `8000-8300:8000-8300`, deduplicating overlapping ports via set membership), and recognizes `--publish-all` (`true`/`t`/`1`), including `--publish-all=false` and `-P=false`, only before the image, separates host bind ports from container ports even when Docker global options such as `--host` precede the subcommand, and avoids treating daemon endpoint ports as published binds; socat listener detection reuses the protocol-aware `TCP-LISTEN`/`UDP-LISTEN`/`TCP4-LISTEN`/`TCP6-LISTEN`/`UDP4-LISTEN`/`UDP6-LISTEN` parser, recognizes `UDP4:`/`UDP6:` destinations alongside TCP/UDP forms, preserves same-port bind/destination pairs, and separates binds from destinations.
- Network target extraction parses ordered raw arguments (preserving duplicate occurrences), includes destination-bearing options (`curl --url`, `dig -q`/`-x`, Kubernetes `--server`, Docker `--host`) in separated and attached forms, excludes option operands using centralized command-specific option arity (including credential options such as `curl --oauth2-bearer`/`--proxy-user`/`--proxy-pass`/`--proxy-tlsuser`/`--proxy-tlspassword`, `wget --ftp-user`/`--ftp-password`, and `aria2c` `--rpc-secret`/`--rpc-user`/`--rpc-passwd` and proxy user/password options; boolean flags such as `wget -p`/`scp -p` do not consume the following destination, and `wget -P` is not a port), recognizes URL schemes only at the start of a candidate (a valid leading `scheme://`; an embedded `://` in a path or query is not a scheme) and compares schemes case-insensitively for default ports, classifies domains and IP addresses canonically (lowercase DNS names, canonical IP text), handles bracketed IPv6 hosts, terminates scheme-less authorities and URL authorities at the first `/`, `?`, or `#`, treats `@` as authority userinfo only within that authority (a path `@` is not userinfo), uses authority-scoped userinfo for both target extraction and action-description redaction, collects multiple destinations including user-qualified destinations and bare `host:port` candidates, and defaults `https://` URLs to 443 and `http://`/scheme-less curl/wget/aria2c destinations (including `--url=host/path`, `user@host/path`, bare hosts, and bare IP addresses) to 80, with SSH transport defaulting to 22.
- Dialect resolution: `CommandIntent.family` treats qualified paths (`/bin/echo`) and builtin names outside the selected `ShellDialect`'s builtin inventory as `External`; `lookup_catalog_entry` remains a dialect-agnostic source-inventory view.

### Intent kinds

| `IntentKind` | `as_str()` | Verb |
| --- | --- | --- |
| `ReadFiles { targets }` | `read_files` | `read` |
| `WriteFiles { targets, append }` | `write_files` | `write` |
| `ModifyFiles { targets, recursive }` | `modify_files` | `modify` |
| `DeleteFiles { targets, recursive, force }` | `delete_files` | `delete` |
| `NetworkSend { targets, domains, ip_addresses, ports }` | `network_send` | `send` |
| `NetworkReceive { targets, domains, ip_addresses, ports }` | `network_receive` | `receive` |
| `DnsResolve { domains, ip_addresses, ports }` | `dns_resolve` | `resolve` |
| `NetworkListen { ports }` | `network_listen` | `listen` |
| `ProcessControl { targets, signal }` | `process_control` | `signal` |
| `PrivilegeEscalation` | `privilege_escalation` | `elevate` |
| `ArbitraryExec { runner }` | `arbitrary_exec` | `execute` |
| `SystemInspect` | `system_inspect` | `inspect` |
| `TextOutput` | `text_output` | `output` |
| `ControlFlowCheck` | `control_flow_check` | `check` |
| `VariableAssignment` | `variable_assignment` | `assign` |
| `ExternalCommand` | `external_command` | `execute` |

Catalog entries carry a primary-first list of catalog intents; lowering can append dynamic intents discovered from flags or arguments (for example `find -exec`, `sed` script behavior, `git` subcommands, execution-sensitive Git overrides such as `-c`/`--config-env`/`--exec-path`/`--upload-pack`/`-u`, `nice`/`nohup`/`setsid` delegated commands, redirects, network operations, and `ncat` `--exec`/`-e` or `socat` `EXEC:`/`SYSTEM:`/`SHELL:` endpoints becoming primary `ArbitraryExec`). Zsh `zpty` is cataloged as `ArbitraryExec`. DNS resolution exposes only domain and IP-address targets; network intents carry normalized domains, IP addresses, and ports where applicable.

### Effects

`Effect` annotates the semantic consequence of a command:

- `FileRead { paths }`, `FileWrite { paths, append }`, `FileDelete { paths, recursive }`, `FileMetadata { paths }`.
- `Network { targets, domains, ip_addresses, ports, operations, outbound, listen }`.
- `PortBind { ports }`.
- `ProcessSignal { targets, signal }`, `ProcessExec { runner }`, `PrivilegeChange`.
- `EnvMutation { keys }`, `SystemRead`.

### Invariants

1. Every `CommandIntent` has a nonempty `intents` list with the primary intent first.
2. A command with `DnsResolve` exposes only domain/IP-address network targets.
3. Canonical Syntax IR JSON round-trips deterministically; variable names and environment keys follow shell identifier rules during parsing.
4. Every lowered `CommandIntent` (including nested command substitutions lowered from command words, environment assignments, and arguments) is validated by Cedar `Action::"execute"` before callers execute the original script. This does not guarantee a separate intent for every shell construct; see [`security-model.md`](security-model.md).
