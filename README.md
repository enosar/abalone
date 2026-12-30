# abalone

> **Experimental:** `abalone` is early-stage and **should not be relied on for security yet**.
>
> **Defense in depth required:** `abalone` is one layer of a layered security
> strategy, not a complete security boundary or a substitute for firewall
> rules, OS/container sandboxing, least-privilege permissions, secrets
> isolation, egress controls, monitoring, or human review. Never rely on
> `abalone` alone to protect a host, credentials, or network.

`abalone` is a Rust library for checking shell commands before a coding
harness runs them. It parses a command or script, works out what it would do
(files, network targets, ports, processes, and risk), and asks a
[Cedar](https://www.cedarpolicy.com/) policy whether the result is allowed.

It is a static checker: it does not generate, sandbox, or execute commands.
Use it alongside—not instead of—firewall rules, sandboxing, and other security
controls.

## Why

Agent harnesses often give a model a shell. `abalone` gives the harness a
policy layer between the model and that shell: readable Cedar rules can allow
ordinary commands, block writes to sensitive paths, restrict network access,
or reject anything the analyzer cannot confidently classify.

## What it does

1. **Parses** `sh`, `dash`, `ash`, `bash`, `zsh`, `ksh`, and `mksh` into a
   syntax tree covering pipelines, conditionals, loops, functions, `coproc`,
   `trap` handlers, substitutions, and redirections.
2. **Lowers** the tree into semantic intents and effects using catalogs for
   GNU coreutils, BSD coreutils, BusyBox applets, shell builtins, and a curated
   set of common developer/network/cloud tools. Each command gets standardized
   intents, tags, file/network/port evidence, and an `Unknown` marker when
   analysis is uncertain. Lowering also builds a canonical read/write/stream
   dataflow graph with exact operator/program provenance for generic and
   correlated exact Cedar rules.
3. **Scores** damage, disclosure, uncertainty, target sensitivity, and dangerous
   composition separately on `0..=99`, then combines them into one deterministic
   headline score using saturating accumulation. Factors identify their axis,
   evidence, and applied points.
4. **Checks** the syntax and lowered intents against Cedar policies, optionally
   with a maximum risk score. Policy results include matched policy IDs,
   author-written `@reason`/`@explanation`/`@advice` annotations, and structured
   decision reasons (generated codes/categories, structured facts, and generated
   summaries) for denied checks.

See [Permissions & Cedar Policy](docs/permissions-spec.md),
[Command Tags](docs/command-tags.md), and
[Known Gaps](docs/known-gaps.md) for the details.

## Quick start

Add `abalone` to your project and build an `Abalone` engine from a Cedar
policy:

```rust
use abalone::{Abalone, ShellDialect, ValidationSpec};

let policy = r#"
    @id("allow-read-only")
    @reason("Only read-only commands below risk 50 are allowed.")
    permit(principal, action == Abalone::Action::"execute", resource) when {
        ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
        context.risk_score < 50 &&
        !context.has_file_write &&
        !context.has_unknown
    };
    forbid(principal, action == Abalone::Action::"syntax", resource) when {
        context.has_subshell || context.has_background
    };
"#;

let engine = Abalone::new(ValidationSpec::from_policy(policy))?;

let allowed = engine.check("ls -la | grep Cargo", ShellDialect::Bash)?;
assert!(allowed.allowed);

let denied = engine.check("rm -rf /tmp/x", ShellDialect::Bash)?;
assert!(!denied.allowed);
if let Some(violation) = denied.violations.first() {
    // Legacy compatibility text; `reasons` below carry structured, sanitized summaries.
    println!("{}: {}", violation.rule, violation.detail);
}
for reason in &denied.reasons {
    println!(
        "{} ({}): {}",
        reason.code.as_str(),
        reason.category().as_str(),
        reason.summary
    );
    if !reason.matched_policy_ids.is_empty() {
        println!("  matched policies: {}", reason.matched_policy_ids.join(", "));
    }
}
# Ok::<(), abalone::AbaloneError>(())
```

Flavor hints are optional:

```rust
use abalone::{EnvironmentFlavor, IntentHints};

let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
let result = engine.check_with_hints("ls -la", ShellDialect::Bash, hints)?;
// Optional untrusted prior-command history (same dialect/hints):
// engine.check_with_history("sh script", ShellDialect::Bash, &prior_commands)?;
// engine.evaluate_with_history("./script", ShellDialect::Bash, &prior_commands)?;
assert_eq!(result.intent_ir.intents[0].flavor, EnvironmentFlavor::Bsd);
# Ok::<(), abalone::AbaloneError>(())
```

`engine.evaluate(...)` returns per-command actions, effects, paths, ports,
network targets, policy IDs, explanations, and per-command/overall structured
reasons.

The unified score and its five-axis breakdown are available together:

```rust
let risk = engine.score("cat input > output", ShellDialect::Bash)?;
println!("overall: {}", risk.score());
for (axis, value) in risk.axes().iter() {
    println!("{}: {value}", axis.as_str());
}
for factor in &risk.factors {
    println!(
        "{}: {} ({} applied points; evidence: {:?})",
        factor.axis.as_str(), factor.reason, factor.applied_points, factor.evidence
    );
}
# Ok::<(), abalone::AbaloneError>(())
```

Axis order and scale are fixed for future radar-chart consumers; no chart UI is
included. These are heuristic scores, not probabilities. Applied points reconcile
each axis, not the nonlinear headline. See [scoring rules](docs/architecture.md#3-risk-scorer)
and [the long-term evidence-aware scoring goal](https://github.com/enosar/abalone/issues/44).

Each denial also carries a structured decision reason on `CheckResult.reasons`,
`ScriptEvaluation.reasons`, `CommandEvaluation.reasons`, and
`ValidationViolation.reason`. A `DecisionReason` contains a generated
`code`/`category` (Cedar forbid, missing permit, Cedar evaluation diagnostic,
syntax policy violation, or risk threshold exceeded), structured `facts` for the
failing check, a generated `summary`, deterministically matched
`matched_policy_ids`, and separate author `annotations`. Reasons are produced
only for actual failed checks: allowed decisions have no denial reasons; reasons
are deterministically ordered and deduplicated; and `Unknown` analysis evidence
is a supporting fact unless a policy separately denies it. Syntax reasons carry
structured `SyntaxFacts` (dialect, statement count, and `has_*` feature flags).
Generated summaries sanitize executable/program labels for URL and credential
display and omit raw target/path/domain/port details and raw Cedar evaluation
diagnostic text; raw structured facts retain policy-visible values where
existing contracts allow. Legacy `ValidationViolation.detail` remains
compatibility display text and is not a sanitized rendering contract. Parser and
Cedar specification errors remain `AbaloneError` variants rather than reasons,
and `abalone` does not suggest replacement commands or execute commands.

For a selection of runnable policies, from simple denylists to layered
sandboxes, see [`examples/policies/`](examples/policies/README.md).

## Pre-execution hook

`abalone-hook` is a small CLI for Bash pre-execution hooks, including Claude
Code `PreToolUse` hooks. Generate the local lockfile first (it is git-ignored),
then build with `cargo build --release --locked`:

```sh
cargo generate-lockfile
cargo build --release --locked
```

```sh
# Raw command on stdin
printf 'rm -rf /tmp/x\n' | target/release/abalone-hook \
  --policy examples/policies/01-deny-dangerous-and-unknown.cedar

# Claude-style hook JSON on stdin
printf '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | \
  target/release/abalone-hook \
  --policy examples/policies/01-deny-dangerous-and-unknown.cedar
```

- Claude Code, Codex, and Gemini CLI hook JSON: exit `0` allows; exit `2`
  blocks or reports errors with the reason on stderr.
- Cursor hook JSON: prints Cursor's `{ "permission": "allow" | "deny", ... }`
  response to stdout and exits `0`.
- Raw command input: exit `0` allows; exit `1` blocks or reports errors.
- Non-shell tool JSON exits `0` without analyzing a command.
- Options: `--policy` (`ABALONE_POLICY`), `--shell` (`ABALONE_SHELL`),
  `--flavor` (`ABALONE_FLAVOR`), `--max-risk`
  (`ABALONE_MAX_RISK_SCORE`), `--command`, and `--verbose`.

<details>
<summary>Claude Code</summary>

Add to `.claude/settings.json` (or `~/.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/abalone-hook --policy /path/to/policy.cedar"
          }
        ]
      }
    ]
  }
}
```

Claude Code treats exit `1` as a non-blocking hook error, so `abalone-hook` uses
exit `2` with stderr for blocked Claude hook JSON. See the
[Claude Code hooks reference](https://code.claude.com/docs/en/hooks).

</details>

<details>
<summary>OpenAI Codex</summary>

Add to `.codex/hooks.json` (project) or `~/.codex/hooks.json` (user):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/abalone-hook --policy /path/to/policy.cedar",
            "statusMessage": "Checking Bash command"
          }
        ]
      }
    ]
  }
}
```

Codex requires reviewing/trusting new non-managed hooks via `/hooks` before they
run. It accepts exit `2` with the blocking reason on stderr. See the
[Codex hooks documentation](https://developers.openai.com/codex/hooks).

</details>

<details>
<summary>Cursor</summary>

Add to `.cursor/hooks.json` (project) or `~/.cursor/hooks.json` (user):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "/path/to/abalone-hook --policy /path/to/policy.cedar",
        "failClosed": true
      }
    ]
  }
}
```

Cursor `beforeShellExecution` and `preToolUse` use a different input schema
(`{"command": ...}`); `abalone-hook` detects it and returns Cursor's JSON
permission response. `failClosed` keeps hook failures blocking. See the
[Cursor hooks docs](https://cursor.com/docs/hooks).

</details>

<details>
<summary>Gemini CLI</summary>

Add to `.gemini/settings.json`:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {
            "type": "command",
            "name": "abalone",
            "command": "/path/to/abalone-hook --policy /path/to/policy.cedar"
          }
        ]
      }
    ]
  }
}
```

Gemini CLI's shell tool is `run_shell_command`; blocked calls use exit `2` with
the reason on stderr. See the
[Gemini CLI hooks reference](https://geminicli.com/docs/hooks/reference/).

</details>

## Caveats

- **Binary names are assumptions.** `abalone` classifies commands by the binary
  name it sees (for example `curl`, `rm`, `sed`, `tar`) and assumes the common
  GNU/BSD/BusyBox behavior and option semantics for that name. Different
  versions, vendor builds, wrappers, aliases, functions, or Lookalike binaries
  may interpret flags or subcommands differently, so the analysis may not match
  your environment.
- **Be careful about `PATH`.** Policies do not verify which executable actually
  resolves for a bare command name. When running analyzed commands, keep `PATH`
  clean and trusted, avoid untrusted directories or user-writable binaries ahead
  of system paths, and consider requiring trusted absolute paths in policies for
  security-sensitive tools.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

If Lean 4 is installed, run the formal models:

```sh
cd lean && lake build
```

Optional isolated QEMU/eBPF audit harness (Nix; disposable no-network guest):

```sh
nix run .#qemu-harness -- --mode smoke
```

See [`tools/qemu-harness/README.md`](tools/qemu-harness/README.md) for matrix
and broken-command modes, isolation details, and Nix package-closure caching.

Workspace crates:

- `abalone` — public facade and `abalone-hook` binary; runs the pipeline and
  exposes the checking/evaluation API.
- `abalone-syntax` — shell parser and Syntax IR, including shell dialect
  handling.
- `abalone-intent` — lowers Syntax IR into semantic intents/effects, command
  catalogs, tags, and network target analysis.
- `abalone-scorer` — deterministic `0..=99` risk scoring.
- `abalone-policy` — Cedar policy compilation, evaluation, and violation
  reporting.

Design notes and decisions are in [`docs/`](docs/), with the index in
[`docs/decisions/README.md`](docs/decisions/README.md).

## Contributing

Pull requests are welcome. Please include a short human-written note at the
top explaining the use case and why the change is proposed, along with tests
and the checks you ran. AI-assisted contributions are accepted under the same
expectations; see [`CONTRIBUTING.md`](CONTRIBUTING.md).

For vulnerability reporting and the project's security posture, see
[`SECURITY.md`](SECURITY.md).

## License

Apache License 2.0 (`Apache-2.0`). See [`LICENSE`](LICENSE).

You are free to use, modify, and redistribute `abalone`, including in
proprietary applications, subject to the Apache-2.0 notice and attribution
terms. This summary is not legal advice.
