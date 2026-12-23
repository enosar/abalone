# 0010 — SSH inline remote-command policy visibility

- **Date:** 2026-12-23
- **Status:** Accepted
- **Decision source:** Erik request on 2026-12-23: apply Cedar policies to SSH inline commands run on other hosts, including a policy that blocks SSH to listed hosts when the remote command reads `/etc/passwd`.

## Context

Agents can SSH to other hosts and run inline commands such as
`ssh user@prod cat /etc/passwd` or `ssh user@prod 'cat /etc/passwd'`. Layer 2
lowering previously treated SSH as a network transport command: the remote
command text was skipped at the remote-command boundary and contributed no
file/network/process evidence or standardized intents. Policies could inspect
SSH transport targets and ports, or raw `context.args` strings, but could not
reliably correlate an SSH destination host with effects from the remote command
(and quoted remote commands hid operands inside one argument).

## Alternatives considered

1. **Document raw `context.args` matching only.** Existing raw args include
   unquoted remote words, but quoted remote shell commands hide flags/paths,
   shell operators are not analyzed, and matching cannot distinguish transport
   hosts from arbitrary argument text. Rejected.
2. **Emit separate top-level `CommandIntent`s for remote commands.** This would
   expose remote `program` names directly, but adds extra Cedar execute
   decisions and changes `IntentProgram` command counts for existing SSH
   scripts, and requires a separate remote-host correlation field on each
   remote intent. Rejected as a larger compatibility change.
3. **Merge remote evidence into the SSH transport `CommandIntent` and expose
   `remote_hosts` separately.** Preserves one execute intent per local command,
   keeps existing SSH network/forwarding/log behavior, and lets policies
   correlate remote transport hosts with merged remote effects/intents/tags.
   Chosen.

## Choice

- When an SSH command (including an `env`-wrapped/delegated SSH, or a
  path-qualified executable such as `/usr/bin/ssh`) has inline remote command
  words, join the post-destination words with spaces (matching OpenSSH
  remote-command forwarding) and parse/lower them with the invoking script's
  shell dialect. Skip non-shell SSH modes (`-s`, `-G`, `-N`, `-W`, `-O`, `-Q`,
  `-V`, `-Z`, or effective `-o SessionType=none|subsystem` with first-value
  semantics, where unresolved earlier config prevents unsafe suppression) and
  zero-length joined commands (interactive sessions); quoted, partially quoted,
  and one-leading-`=` config keywords are accepted with OpenSSH closing-quote
  boundaries; dynamic option names/values are unresolved before suppression.
- Merge the remote command's intents, effects, tags, flags, positional
  arguments, environment keys, redirects, variables, and unknown evidence into
  the SSH `CommandIntent`.
- Add `CommandIntent.remote_hosts` and Cedar `context.remote_hosts` containing
  only SSH transport hosts: lowercased complete static destination alias/host
  after expansion-aware last-`@` userinfo removal (including non-DNS and
  delimiter-bearing/root-dot/bracketed SSH config aliases; only `ssh://` URIs
  are URL-normalized, using SSH-specific last-`@` URI parsing and empty
  explicit/named service-port handling) and any `-o HostName` override
  (quoted/partially quoted/leading-`=` config keywords accepted; supported
  `%h`/`%%` tokens expanded before normalization within the shared synthesis
  budget, other/oversized tokens fail closed). Exclude jump hosts, forwarding
  destinations, nested SSH destinations, and network domains contributed only
  by the remote command.
- Add `CommandIntent::effective_program` and Cedar `context.effective_program`
  (delegated wrapper basename or final `program` path component) so policies
  apply consistently across wrappers and path-qualified executables.
- Fail closed with `Effect::Unknown` when the remote command cannot be parsed,
  its lowered program is dynamic, transport host attribution or `-o`
  configuration is dynamic/unparseable, or nesting exceeds 8 remote-command
  levels.
- Treat `context.affected_paths` as a conservative affected-path restriction
  (local SSH effects plus merged remote effects), not a remote-read-only
  signal; document the outermost-only nested-host attribution limitation.
- Document and provide executable example policy
  `examples/policies/09-ssh-remote-command-policy.cedar`:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" && context.has_unknown
};
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" &&
    (
        context.remote_hosts.contains("prod") ||
        context.remote_hosts.contains("staging")
    ) &&
    context.affected_paths.contains("/etc/passwd")
};
```

## Rationale

The policy question is a conjunction of transport destination and remote
operation evidence. Keeping `remote_hosts` separate from merged `domains`
prevents a remote command's own network destinations (for example
`ssh dev "curl https://prod.example && cat /etc/passwd"`) from masquerading as
the SSH transport host. Merging remote effects into the existing SSH intent
preserves existing command counts, network/port/forwarding evidence, and local
SSH log-file behavior while making quoted and multi-command remote shell
scripts policy-visible.

## Consequences

- Existing SSH lowering behavior for transport targets, ports, forwarding, and
  `-E` logging is preserved; remote command evidence is additive on the same
  intent.
- Risk scoring tracks recursive and forced deletion evidence independently
  across all merged intents, so merging a remote command sequence cannot make
  its score depend on operation order.
- Policies can express host-and-path, host-and-intent, tag, and effect
  restrictions for inline remote commands; use `context.effective_program == "ssh"`
  to cover direct, path-qualified, and wrapper-delegated SSH consistently.
- Remote-command analysis remains heuristic: remote shell quoting/aliases and
  nested interpreters are not a runtime guarantee, and policies should reject
  `context.has_unknown` unless intentionally accepting gaps.
- Remote shell text is parsed with the invoking dialect, so exotic remote shell
  syntax can fail closed to `Effect::Unknown` rather than being silently
  ignored.
- OpenSSH option/config/URI parsing is heuristic after repeated correctness
  passes: common forms are modeled, ambiguous shell-expanded option clusters and
  malformed/dynamic supported option tokens fail closed with `Unknown`;
  validation covers tokenization plus SessionType/host/jump/port attribution,
  not every OpenSSH option value (for example an out-of-range numeric `Port`),
  and uncommon or version-specific OpenSSH syntax is documented as a known
  limitation to be paired with firewall/sandbox controls rather than treated as
  exact emulation.

## Links and verification

- Lean model: [`lean/AbaloneProofs/SshRemote.lean`](../../lean/AbaloneProofs/SshRemote.lean)
  with `SshEvidence`, `SshPolicy.hostPathForbidden`, host-attribution separation,
  fail-closed `RemoteStatus`, and executable `decide` witnesses for quoted and
  unquoted SSH commands, listed/unlisted hosts, unrelated paths, no remote
  command, remote network-domain separation, `HostName` overrides, parse
  failures, nesting limits, and preserved local SSH behavior.
- Lean check: `lake build` in the pinned Lean 4.14.0 toolchain and
  `forge-check lean -- lean/AbaloneProofs/SshRemote.lean` passed on the proposed
  change.
- Rust regression tests: `tests/ssh_remote_policy.rs` (lowering evidence,
  Cedar host/path policy, quoted commands, wrappers, forwarding/jump/HostName
  separation, remote tags/args, fail-closed parse/dynamic unknowns, policy
  example) and `tests/example_policies.rs::example_09_blocks_ssh_remote_commands_touching_sensitive_paths`.
- Documentation: [`docs/permissions-spec.md`](../permissions-spec.md),
  [`docs/ir-spec.md`](../ir-spec.md),
  [`docs/security-model.md`](../security-model.md),
  [`examples/policies/09-ssh-remote-command-policy.cedar`](../../examples/policies/09-ssh-remote-command-policy.cedar).
