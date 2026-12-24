# 0014 — Contributor precision, path normalization, wrapper lowering, and dynamic parser acceptance

- **Date:** 2026-12-24
- **Status:** Accepted
- **Decision source:** User request to document blocked canonical-flow review
  findings as issues and continue implementing open contributor issues #15–#20.

## Context

Issues #15–#20 (reported against `ba44f59`) covered:

- valid dynamic Bash rejected by the parser (#15);
- false `Unknown`/`arbitrary_exec` results for literal `.`, systemctl/jq/journalctl,
  git branch/version, print-only sed, and Python `json.tool` (#16);
- strict example policy gaps for `rsync --delete`, block-device writes, and
  git push rewrites (#18);
- path spelling/normalization and policy context sets for descendants and file
  names (#19);
- commands hidden inside common wrappers (#20);
- a fresh-clone README command using `--locked` before creating the ignored
  lockfile (#17).

## Choice

- Unresolved file targets use the explicit marker
  `unknown.invalid/unresolved-path`; literal `.`/`./`/`/./` and lexical
  `.`/`//` file paths are normalized instead of treated as unresolved. `..`
  components are normalized for policy matching but still emit `Unknown`.
- Cedar execute context adds `affected_path_ancestors` (including the path and
  each parent) and `file_names`; it also exposes `has_block_device_write`,
  `has_git_push_rewrite`, and `has_truncate`. The strict example policy denies
  block-device writes and git push rewrites; `rsync --delete*`/`--del` emits
  recursive `DeleteFiles`; `truncate` remains policy-visible via `has_truncate`
  rather than being denied by default.
- Common wrappers (`sudo`/`doas`, `timeout`, `nohup`, `nice`, `setsid`, `time`,
  `command`, `watch`, `flock`, `systemd-run`, `xargs`, `docker`/`podman exec`)
  strip known options and recursively lower the literal delegated command with
  a bounded wrapper loop; wrapper catalog intents are preserved in addition to
  the delegated command.
- Parser accepts expanding heredoc command substitutions and dynamic arithmetic
  expansions that are not `${...}`-braced, and accepts dynamic suffix/substring
  braced parameters such as `${l%%$x}` and `${l: -5}`. Lowering marks dynamic
  here-document/arithmetic/parameter forms `Unknown` so policies fail closed.
- README generates the git-ignored lockfile before building with `--locked`.

## Alternatives

- Keep `.` as both literal path and unresolved sentinel: rejected because it
  creates false `Unknown` results for common reads.
- Deny every wrapper at the example-policy level: rejected because it hides the
  delegated command from policies that intentionally allow a wrapper.
- Execute/evaluate dynamic shell expressions: out of scope; checker remains
  static-only.

## Consequences and limits

- Inner commands inside dynamic heredoc/arithmetic text are not recursively
  lowered; they surface as `Unknown` (conservative denial by fail-closed
  policies).
- `cd` state and brace/glob expansion are not tracked; relative path protection
  still relies on policies denying `Unknown` or matching the resulting path.
- Wrappers beyond those listed (for example `su -c` command strings and
  `find -exec` delegated programs) continue through existing unknown/exec
  evidence.
- Follow-up review findings are tracked in issues #25–#29: dynamic arithmetic
  in loop/case words, dynamic heredoc bodies on compound statements,
  Docker/Podman wrapper network operands, ancestor-set materialization bounds,
  and quoted-heredoc expansion-mode precision.
- Existing Lean models were not extended for these new context fields and
  parser cases; this is a documented formalization gap for follow-up.

## Proof and verification links

- `tests/contributor_issues.rs` (new regressions for #15, #16, #18, #19, #20).
- `tests/property_policy.rs` schema updated with new context fields.
- `tests/regressions.rs`, `tests/pr5_review_fix9_classify.rs`,
  `tests/pr5_review_fix17_core.rs`, `tests/decision_reasons.rs` updated for the
  explicit unresolved marker and wrapper contract.
