# Permissions & Cedar Policy Specification

`abalone` uses [Cedar](https://www.cedarpolicy.com/) via `ValidationSpec` (`src/cedar_engine.rs`) to evaluate Layer 2 **Intent IR** (`IntentProgram`).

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
