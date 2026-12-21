# Trusted Computing Base (TCB) & Guarantee Boundaries

`abalone` establishes formal, enforceable guarantees over clearly defined execution boundaries rather than claiming universal command safety.

## Trusted Computing Base (TCB)

The local TCB consists of:
1. **Rust standard library & `rustc` compiler**
2. **Linux/Unix kernel** (`execve`, `pipe`, `openat`/`O_NOFOLLOW`, `setpgid`, `setrlimit`, `prctl(PR_SET_NO_NEW_PRIVS)`, `kill`)
3. **`cedar-policy` evaluator** (`4.16.0`) and the compiled `ABALONE_CEDAR_SCHEMA`
4. **Abalone's parser, static planner, SHA-256 digest binding, and contract verifier** (`src/parser.rs`, `src/planner.rs`, `src/auth.rs`, `src/runtime.rs`, `src/contracts.rs`)
5. **The authorized executable binaries themselves** (within the granted OS capability/rlimit/filesystem boundaries)

## Claimed Guarantees and Their Limits

| Guarantee | Mechanism | Explicit Limit |
| --- | --- | --- |
| **Authorization (Default-Deny)** | Cedar `Authorizer` against `ABALONE_CEDAR_SCHEMA` for both `Action::"execute"` and `Action::"plan_execute"` | Policy is only as restrictive as the caller's Cedar rules; unknown executables are flagged (`has_unknown_executables = true`) and must be explicitly permitted or denied by policy. |
| **Execution Fidelity** | SHA-256 `canonical_digest` on `ExecutionPlan` + `AuthorizationReceipt::verify_for_plan` | Protects against in-process plan tampering and post-auth optimization drift; does not protect against a compromised host kernel or root attacker modifying process memory. |
| **Fail-Closed Parsing & Planning** | Unresolved variables, command substitutions, background `&`, and unsupported dialect syntax are rejected in `parse_script` and `build_execution_plan` | Dialects outside `sh`/`bash`/`zsh`/`dash`/`ash`/`fish` are rejected; complex control flow (`if`/`for`/`while`/`case`) is parsed into Syntax IR for Cedar inspection but rejected by the flat deterministic `ExecutionPlan` executor. |
| **Capability Containment** | `Command::new` (no `sh -c`), `env_clear()`, `O_NOFOLLOW` + canonicalized workspace containment on redirections, `PR_SET_NO_NEW_PRIVS`, `setpgid`, `setrlimit` | Applies to child processes spawned by `runtime::execute_plan`. Note: `O_NOFOLLOW` prevents symlink traversal on the final path component of redirections, while `Command::args` passes path arguments directly to binaries (which may themselves open paths unless further confined by OS namespaces/seccomp/Landlock). |
| **Verification & Evidence Integrity** | Mandatory `OperationContract` rules + `PreExecutionSnapshot` staleness check + SHA-256 `evidence_digest` | Postconditions verify observable filesystem/exit-code/output state; they cannot observe arbitrary external side effects (e.g., remote API mutations) unless modeled as assertions. |
| **Remote Honesty (SSH)** | `RemoteTarget::guarantee_report` & `check_guarantees` | Without a trusted remote Abalone runtime (`has_trusted_runtime == false`), `capability_containment` and `postcondition_verification` are reported as `Unverified` and `execution_fidelity` as `BestEffort`. Any policy requiring higher guarantees is rejected fail-closed. |
