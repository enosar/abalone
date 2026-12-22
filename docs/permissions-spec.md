# Permissions & Cedar Policy Specification

`abalone` uses [Cedar](https://www.cedarpolicy.com/) via `ValidationSpec` (`crates/abalone-policy/src/cedar_engine.rs`) to evaluate Layer 1 **Syntax IR** (`Action::"syntax"`) and Layer 2 **Intent IR** (`Action::"execute"`).

The Cedar check plus the optional maximum risk threshold is the library's combined safety decision: `Abalone::check` and `Abalone::evaluate` return `allowed = true` only when no syntax, execute, or risk-threshold violations are present. `Abalone::check_with_hints` and `Abalone::evaluate_with_hints` accept `IntentHints` and expose the environment flavor hint to Cedar; `Abalone::score_with_hints` accepts `IntentHints` only to lower intents for risk scoring and does not evaluate Cedar or apply the risk threshold. `abalone` does not generate or execute commands.

## Configuration Notes

- `ValidationSpec` defaults to no Cedar schema and empty entities; `with_schema` and `with_entities_json` opt in. The schema is used for entity loading and request construction, not policy-set type validation; policy/schema consistency is the caller's responsibility.
- `Action::"execute"` is default-deny: each lowered `CommandIntent` is allowed only when Cedar returns `Allow` (a matching `permit` and no matching `forbid`).
- `Action::"syntax"` is forbid-only by default: matching `forbid` policies deny syntax, while an explicit syntax `permit` is required only when `ValidationSpec::with_require_syntax_permit(true)` is set.
- `Abalone::score` and `Abalone::score_with_hints` only compute the risk score; they do not invoke Cedar or enforce `max_risk_score`. Cedar authorization and risk-threshold enforcement happen in `Abalone::check*` and `Abalone::evaluate*`.
- Cedar evaluation diagnostics are fail-closed: if Cedar reports any policy evaluation error (`response.diagnostics().errors()`), the request is denied with `cedar_evaluation` (execute) or `cedar_syntax_evaluation` (syntax) even when another policy would permit it.
- Accepted parser constructs may not be fully modeled, and intent lowering may not emit a separate execute intent for every shell construct. See [Security Model](security-model.md) for the resulting limitations.
- `context.intents` is an unordered Cedar string set; `context.intent` carries the deterministic primary intent. Use `allowed.containsAll(context.intents)` for an all-intents allowlist rather than checking only `context.intents.contains(...)` or the primary `context.intent`.
- Raw network targets (`network_targets`, raw `IntentKind::NetworkSend`/`NetworkReceive::targets`, `Effect::Network::targets`) can retain URL userinfo/query data for policy matching. URL schemes are recognized only at the start of a candidate (an embedded `://` in a path or query is not a scheme) and compared case-insensitively for default ports, authority parsing for URL and scheme-less candidates terminates at the first `/`, `?`, or `#`, and `@` is userinfo only within that authority. Credential operands consumed by centralized option arity (curl proxy/TLS/oauth options, aria2c proxy/RPC credentials, `gpg --passphrase*`, `openssl` single-/double-dash `-passin`/`-passout`/`-pass`/`-password`/`-k`/`-K` and `-psk`/`--psk` and `proxy_pass`/`--proxy_pass`) are excluded from network targets and file-effect/path classification, while `openssl passwd` stops option parsing at `--` or the first positional password so subsequent password operands are filtered and earlier `-in` file targets remain. Curl `--resolve`/`--connect-to` connection overrides and `openssl s_client` synthetic endpoint-only extraction from explicit `-connect`/`--connect` and `-proxy`/`--proxy` (separated, equals, attached forms) add actual endpoint hosts/IPs and ports to network targets, while credentials such as `-pass pass:1234` are never endpoints, ports, or actions, and `s_client` normalizes explicit endpoints with default port 4433 from `-connect`/`-host`+`-port`/positional `host[:port]`/`-proxy` forms while endpoint values and `proxy_user` are excluded from file operands, paths, and actions; curl proxy/DoH options contribute actual endpoints/ports with credentials redacted in action descriptions, curl `--dns-servers` comma-separated resolver endpoints (entries without ports contributing resolver default port 53 while explicit ports are preserved) contribute resolver targets separately from URLs, curl `--proto-default` supplies the default scheme/port for scheme-less destinations per transfer segment (reset by `--next`/`-:`) and explicit non-HTTP schemes use mapped protocol defaults (`ftp://` 21, `ftps://` 990, `ssh://`/`sftp://` 22, `git://` 9418, `ws://` 80, explicit ports win, so `ftp://host` no longer falls back to 443 and `ssh://` Git clones default to 22), aria2c proxy options (`--all-proxy`/`--http-proxy`/`--https-proxy`/`--ftp-proxy`) contribute endpoint targets with credentials redacted, curl `--url-query`/`--request-target` operands are treated as option values rather than network targets, HTTPie request-content/value option operands (`--raw`, `-p`/`--print`, `-P`/`--history-print`, `-s`/`--style`, `--format-options`, etc.) and HTTPie certificate/proxy-certificate options (`--cert-key-pass`, `--proxy-cert-key-pass`, `--proxy-cert-key`) are excluded from endpoint candidates, SCP-style Git repository sources preserve path `@` (`blocked.example:group/project@v2.git` retains host/port 22 and implicit destination) and SCP numeric path components are not ports (`host.example:2026/repo.git` resolves only to port 22), userless SCP recognition is confined to repository-source operands, curl central `--expand-*` value handling with `--expand-url`/`--expand-output` destination/output pairing and added arity (`--rate`, `--proxy-cert-type`, `--proxy-key-type`, `--proxy-pinnedpubkey`, `--parallel-max`) stays out of endpoint candidates, SSH URI `ssh://host:port` uses the explicit transport port over default 22 with `-p`/`-o Port` overriding, SSH `-J`/`ProxyJump` jump hosts add outbound destinations/ports with each jump host resolving its own port/default 22 independently of the final destination's `-p`/`-o Port`, SSH `-o HostName=...` and `-W host:port` contribute actual host/forwarding endpoints, SSH `-B`/`-I`/`-O`/`-P` values are excluded as option operands and SSH scanning stops at the remote command boundary, and implicit curl filenames strip userinfo only within the authority so path `@` characters are preserved. Human-readable action descriptions redact authority-scoped URL userinfo and query/fragment data in network and URL-like file targets while preserving `@` in local filenames; do not log raw IR fields without redaction.

## Cedar Request Model

For each `CommandIntent` in `IntentProgram`:
- **Principal**: Configured via `ValidationSpec::principal` (default `Abalone::Principal::"harness"`).
- **Action**: `Abalone::Action::"execute"`.
- **Resource**: `Abalone::Command::"<program>"`.
- **Context**:
  - `dialect`: shell flavor string `"sh" | "dash" | "ash" | "bash" | "zsh" | "fish"`
  - `program`: command name (wrapper identity for `busybox`/`env`)
  - `delegated_program`: delegated target command name exposed by wrappers, or `""` when the command is not delegated; policies can distinguish `program == "env"` from `delegated_program == "rm"`
  - `intent`: primary standardized intent name (defaults to `"external_command"`): `"read_files"`, `"write_files"`, `"modify_files"`, `"delete_files"`, `"network_send"`, `"network_receive"`, `"dns_resolve"`, `"network_listen"`, `"process_control"`, `"privilege_escalation"`, `"arbitrary_exec"`, `"system_inspect"`, `"text_output"`, `"control_flow_check"`, `"variable_assignment"`, `"external_command"`
  - `intents`: Cedar string set of all deduplicated standardized intent names (unordered; primary intent is also exposed as `context.intent`)
  - `verbs`: Cedar string set of deduplicated standardized verbs (`"read"`, `"write"`, `"modify"`, `"delete"`, `"send"`, `"receive"`, `"resolve"`, `"listen"`, `"execute"`, `"signal"`, `"elevate"`, `"inspect"`, `"output"`, `"check"`, `"assign"`)
  - `family`: `"shared_coreutils" | "gnu_coreutils" | "bsd_coreutils" | "busybox" | "shell_builtin" | "external"`
  - `flavor`: resolved command environment flavor: `"auto" | "gnu" | "bsd" | "busybox"`
  - `environment_flavor`: caller-supplied `IntentHints::flavor`: `"auto" | "gnu" | "bsd" | "busybox"`
  - `effects`: Cedar string set of annotated effect categories (`"file_read"`, `"file_write"`, `"file_delete"`, `"file_metadata"`, `"network"`, `"port_bind"`, `"process_signal"`, `"process_exec"`, `"privilege_change"`, `"env_mutation"`, `"system_read"`)
  - `affected_paths`, `network_targets`, `domains`, `ip_addresses`: Cedar string sets
  - `affected_ports`: Cedar long set of port numbers
  - `network_operations`: Cedar string set of `"send"`, `"receive"`, `"resolve"`, `"listen"`
  - `has_network`, `has_dns`, `has_network_send`, `has_network_receive`, `has_network_listen`, `has_port_bind`, `has_file_write`, `has_file_delete`: Cedar booleans
  - `flags`, `args`, `variables`, `env_keys`, `redirect_targets`: Cedar string sets
  - `arg_count`, `risk_score`: Cedar longs (`risk_score` in `0..=99`)
  - `has_pipe`, `has_conditional`, `has_redirect`, `has_write_redirect`, `has_variable`, `has_command_sub`, `in_subshell`, `in_background`: Cedar booleans

Example using standardized intents and flavor hints (all-intents allowlist):

```cedar
permit(principal, action == Abalone::Action::"execute", resource) when {
    ["read_files", "text_output"].containsAll(context.intents) &&
    context.flavor == "bsd" &&
    context.environment_flavor == "bsd" &&
    !context.has_dns
};
```

A primary-only shorthand such as `["read_files", "text_output"].contains(context.intent)` is weaker: `curl -o out URL` has primary `network_send` plus secondary `write_files`, and `git clone URL` has primary `network_send` plus secondary `write_files`. Checking only `context.intent` can miss writes or other secondary effects. Prefer `containsAll(context.intents)` or explicit prohibitions (`!context.has_file_write`, `!context.has_network`) when denying secondary effects.

Syntax checks (`Action::"syntax"`) evaluate `context.dialect` and syntax features derived from the parsed `IrProgram` (pipes, conditionals, loops, functions, variables, substitutions, subshells, background, redirections, and dynamic expressions).
