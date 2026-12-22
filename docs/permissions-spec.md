# Permissions & Cedar Policy Specification

`abalone` uses [Cedar](https://www.cedarpolicy.com/) via `ValidationSpec` (`crates/abalone-policy/src/cedar_engine.rs`) to evaluate Layer 2 **Intent IR** (`IntentProgram`).

The Cedar check plus the optional maximum risk threshold is the library's combined safety decision: `Abalone::check` returns `allowed = true` only when no syntax, execute, or risk-threshold violations are present. `abalone` does not generate or execute commands.

## Configuration Notes

- `ValidationSpec` defaults to no Cedar schema and empty entities; `with_schema` and `with_entities_json` opt in. The schema is used for entity loading and request construction, not policy-set type validation; policy/schema consistency is the caller's responsibility.
- `Action::"execute"` is default-deny: each lowered `CommandIntent` is allowed only when Cedar returns `Allow` (a matching `permit` and no matching `forbid`).
- `Action::"syntax"` is forbid-only by default: matching `forbid` policies deny syntax, while an explicit syntax `permit` is required only when `ValidationSpec::with_require_syntax_permit(true)` is set.
- `Abalone::score` returns only the risk score; Cedar authorization and risk-threshold enforcement happen in `Abalone::check` and `Abalone::evaluate`.
- Cedar authorizer error-skipping semantics apply, accepted parser constructs may not be fully modeled, and intent lowering may not emit a separate execute intent for every shell construct. See [Security Model](security-model.md) for the resulting limitations.

## Cedar Request Model

For each `CommandIntent` in `IntentProgram`:
- **Principal**: Configured via `ValidationSpec::principal` (default `Abalone::Principal::"harness"`).
- **Action**: `Abalone::Action::"execute"`.
- **Resource**: `Abalone::Command::"<program>"`.
- **Context**:
  - `dialect`: `"sh" | "bash" | "zsh"`
  - `program`: command name
  - `intent`: semantic intent (`"read_files"`, `"write_files"`, `"delete_files"`, `"change_permissions"`, `"process_control"`, `"privilege_escalation"`, `"arbitrary_exec"`, `"system_inspect"`, `"text_output"`, `"control_flow_check"`, `"external_command"`)
  - `family`: `"shared_coreutils" | "gnu_coreutils" | "bsd_coreutils" | "shell_builtin" | "external"`
  - `effects`: Cedar string set of annotated effect categories (`"file_read"`, `"file_write"`, `"file_delete"`, `"file_metadata"`, `"network"`, `"port_bind"`, `"process_signal"`, `"process_exec"`, `"privilege_change"`, `"env_mutation"`, `"system_read"`)
  - `affected_paths`, `network_targets`: Cedar string sets
  - `affected_ports`: Cedar long set of port numbers
  - `has_network`, `has_port_bind`, `has_file_write`, `has_file_delete`: Cedar booleans
  - `flags`, `args`, `variables`, `env_keys`, `redirect_targets`: Cedar string sets
  - `arg_count`, `risk_score`: Cedar longs (`risk_score` in `0..=99`)
  - `has_pipe`, `has_conditional`, `has_redirect`, `has_write_redirect`, `has_variable`, `has_command_sub`, `in_subshell`, `in_background`: Cedar booleans
