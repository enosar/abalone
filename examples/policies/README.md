# Example Cedar policies

These files are executable examples of `abalone` authorization rules. They are
not a default policy pack; load them with `ValidationSpec::from_policy` (for
example via `include_str!`) and adapt them to your harness.

Every rule carries `@id("...")` and `@reason("...")` annotations. `abalone`
returns those matched annotations in `CheckResult`/`CommandEvaluation`/
`ScriptEvaluation` (`policy_ids`, `explanations`) and on `ValidationViolation`,
and `abalone-hook` prints them to stderr on denials. Cedar annotations are
arbitrary key/value metadata; `abalone` recognizes `@id`, `@reason`,
`@explanation`, and `@advice`.

| File | Complexity | What it demonstrates |
| --- | --- | --- |
| `01-deny-dangerous-and-unknown.cedar` | Basic | Broad permit plus denylist for dangerous intents and unmodeled analysis (`context.has_unknown`). |
| `02-readonly-allowlist.cedar` | Basic | Default-deny read-only allowlist using `containsAll(context.intents)`, explicit effect booleans, risk score, and tag exclusions. |
| `03-protect-sensitive-paths.cedar` | Intermediate | Correlates file operations with exact `context.affected_paths` values from redirects and arguments. |
| `04-network-egress.cedar` | Intermediate | Denies all network-capable activity except `curl` invocations without upload/body/config flags (using the tool's flag set and wrapper delegation). |
| `05-tag-denylist.cedar` | Intermediate | Blocks whole tool categories via `context.tags` without listing binaries; recognized wrappers keep delegated tags. |
| `06-syntax-sandbox.cedar` | Advanced | Uses Layer 1 `Action::"syntax"` checks for shell constructs plus Layer 2 execute checks. |
| `07-strict-read-only-sandbox.cedar` | Advanced | Combines syntax restrictions, intent allowlist, environment flavor, risk threshold, effects, tags, and unknown-analysis rejection. |
| `08-trusted-tool-paths.cedar` | Advanced | Blocks `PATH`/loader environment mutation, relative or writable-directory executable paths, and network tools not resolved through a known bare name or trusted absolute path. |
| `09-ssh-remote-command-policy.cedar` | Intermediate | Correlates SSH transport hosts (`context.remote_hosts`) with conservative merged file effects (`context.affected_paths`) to block touching sensitive paths on selected hosts, and denies unresolved SSH remote-command analysis. |
| `10-canonical-dataflow-policy.cedar` | Advanced | Uses canonical operations for generic writes, correlated `canonical_matches`/`canonical_target_matches`/`canonical_operation_targets` records for exact provenance and operator-independent sensitive targets, and `canonical_unresolved`/`canonical_incomplete` for uncertain routing. |

## Evaluation rules to remember

- `Action::"execute"` is default-deny: a command needs a matching `permit` and
  no matching `forbid`. `forbid` always overrides `permit`.
- `context.intents` is an unordered set; use `allowed.containsAll(context.intents)`
  for allowlists instead of checking only the primary `context.intent`.
- `context.has_unknown` / `context.effects.contains("unknown")` marks analysis
  the library could not confidently model. Reject it unless intentionally
  allowing it.
- Syntax checks (`Action::"syntax"`) are forbid-only unless you enable
  `ValidationSpec::with_require_syntax_permit(true)`, but the examples include an
  explicit syntax `permit` to show the intended allowlist form.
- Risk thresholds can be enforced either in Cedar (`context.risk_score < N`) or
  with `ValidationSpec::with_max_risk_score(N)`; both are combined with Cedar
  authorization.
- These policies express static analysis facts, not runtime guarantees. See
  `docs/security-model.md` and `docs/known-gaps.md` for limits.
- `abalone` is one layer of defense in depth and is not sufficient on its own.
  Combine policies with firewall rules, sandboxing, least-privilege permissions,
  secrets isolation, egress controls, and monitoring.
