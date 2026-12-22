# 0004 — Supported analysis scope and explicit Unknown effects

- **Date:** 2026-12-22
- **Status:** Accepted
- **Decision source:** Erik scope direction on 2026-12-22 (corrected): first pass targets ~90% of common command/CLI use-cases, not exhaustive coverage; LLMs can generate alternatives, and gaps will be refined incrementally as encountered. The explicit Unknown category lets users allow or reject cases analysis cannot confidently classify and leaves room for future CLI/tool changes.

## Context

Iterative adversarial review kept finding increasingly exotic parser, option, and display combinations beyond practical analysis. The checker is heuristic static analysis of shell syntax and standardized command intent, not a proof of runtime behavior. Trying to model every shell corner, third-party option matrix, dynamic expansion, and display edge case indefinitely would block useful policy enforcement and create unbounded review churn.

The first pass should instead focus on ~90% of common command/CLI use-cases, document known gaps, and make unclassified cases policy-visible so callers can decide whether to reject or intentionally allow them. Gaps will be refined incrementally as they are encountered, including for future CLI and tool changes.

## Alternatives considered

1. **Continue exhaustive per-case chasing.** Rejected: adversarial review always finds more exotic combinations, and complete parsing/emulation of every shell, tool, and future option is not a realistic first-pass contract.
2. **Reject every unknown case without policy visibility.** Rejected: callers would have no explicit category to allow a deliberately accepted tool or workflow, and policies could not distinguish an analyzed command from an unmodeled fallback.
3. **First-class `Effect::Unknown` with user policy choice (chosen).** Reject or allow unknown cases directly in Cedar while retaining conservative structured evidence.

## Choice

`abalone` targets ~90% of common command/CLI use-cases as its first-pass supported contract and documents known gaps in [Known Gaps](../known-gaps.md).

- `Effect::Unknown { reason }` is a first-class effect with category `"unknown"`. `Effect::describe` renders `"unknown/unsupported analysis: ..."`, and `CommandIntent::has_unknown()` reports whether the effect is present.
- Cedar execute context exposes `has_unknown: bool` and includes `"unknown"` in `context.effects` when the effect is present. Policies can decide with `context.has_unknown` or `context.effects.contains("unknown")`, and `evaluate().all_actions` includes the descriptive action.
- `Unknown` is emitted alongside conservative evidence, not as a replacement for it:
  - external/unmodeled commands (`ExternalCommand`) emit `Unknown` noting that the command is not fully modeled by the catalog;
  - unresolved file targets marked `.`/`./` or suffix `/.`/`/./`, and dynamic file target text containing `$`, backticks, `{{`/`}}`, or `<(`/`>(`, emit `Unknown` while preserving structured path effects;
  - unresolved network targets (`unknown.invalid`/`unresolved` or dynamic target text containing `$`, backticks, `{{`/`}}`, or `<(`/`>(`), and dynamic positional operands on network-capable commands, emit `Unknown` while preserving structured network evidence;
  - unresolved curl outputs emit `Unknown` and `.` conservative targets: unresolved/overflow `--expand-output` becomes `.`; unresolved `--expand-output-dir` marks the segment `output_dir_unresolved` and emits `.` for file/remote/list outputs; unresolved auxiliary file targets (such as `--expand-cookie-jar`, dump-header, and write-out/aux long options) emit `.`; dynamic short `-o` paths are covered by dynamic marker detection.
- Sensitive credential/passphrase operands are excluded before positional/file classification: `ssh-keygen` `-N`/`-P`/`--new-passphrase`/`--passphrase` operands (separated, attached, clustered short options such as `-qN`, or `=` forms) are filtered while actual key paths remain, using ssh-keygen short-option value arity so attached `-f$KEY` paths do not hide following `-N` passphrases.
- Dynamic URL and proxy endpoints retain known hostname/port evidence alongside dynamic target markers: `curl --url "https://api.example:8443/$id"` keeps `api.example`/8443 plus `Unknown`; inline `--proxy="$PROXY"`/`-x"$PROXY"` preserve dynamic proxy evidence plus `Unknown` rather than dropping the endpoint; dynamic-scheme proxy credentials are redacted in actions by `split_sanitized_url`; inline `--resolve`/`--connect-to` dynamic values are treated as unresolved recovery preserving known fields plus `Unknown`.
- Known gaps are documented in [docs/known-gaps.md](../known-gaps.md). Parser and unsupported-syntax errors still fail closed and deny authorization; they are not converted into `Unknown`.
- Current `Unknown` coverage is limited to external/unmodeled commands, dynamic/unresolved file and network targets, and unresolved curl outputs. Unknown option flags on already-modeled commands are not universally detected yet; they can be added incrementally as catalog/option specs grow rather than promising `Unknown` for every future flag.

## Rationale

Policy authors choose whether an unclassified case is allowed or rejected, which supports both strict default-deny harnesses and deliberate exceptions. Existing analyzed commands remain ordinary commands with `has_unknown == false`, so policies only opt into unknown handling when needed. Treating unknown as an explicit extension point accommodates future CLI/tool changes and avoids an unbounded exhaustive-review loop for the first-pass ~90% scope.

## Consequences

- Policies should deny unknown analysis unless intentionally allowed; a recommended rule is `context.has_unknown || context.effects.contains("unknown")` in a Cedar `forbid`.
- Normal analyzed commands have `has_unknown == false`; unmodeled commands, dynamic/unresolved file and network targets, and unresolved curl outputs have `has_unknown == true`, category `"unknown"`, and an `"unknown/unsupported analysis: ..."` action in `Effect::describe` and `evaluate().all_actions`.
- Structured conservative evidence remains available to policies alongside `Unknown`, and known gaps are expected to evolve as common use-cases are refined.
- Parser errors remain fail-closed and deny authorization.
- This is a supported-scope decision for the first pass, not a claim of exhaustive coverage or complete future-tool emulation.

## Decision source

Erik scope direction on 2026-12-22: the first pass focuses on ~90% of common command/CLI use-cases; LLMs can generate alternatives, gaps will be refined incrementally as encountered, and extreme cases remain an explicit unknown type users can allow or reject, leaving room for future CLI/tool changes.

## Links and verification

- [Known Gaps](../known-gaps.md), [IR Specification](../ir-spec.md), [Permissions & Cedar Policy Specification](../permissions-spec.md), [Security Model](../security-model.md), [Architecture](../architecture.md), and [TCB](../tcb.md) document the effect, Cedar context, conservative evidence, and policy guidance.
- `tests/regressions.rs::review55_unknown_effect_is_policy_visible_and_allows_or_rejects` covers `has_unknown` and category visibility for normal analyzed commands, external/unmodeled commands, unresolved expanded outputs, and dynamic file/network targets (`curl "$URL"`, `cat "$FILE"`, `echo > "$OUT"`); both deny and allow policies via `context.has_unknown || context.effects.contains("unknown")`; and `evaluate().all_actions` containing `unknown/unsupported analysis`.
- `tests/regressions.rs::review56_sensitive_operands_and_curl_output_uncertainty` covers `ssh-keygen` separated/clustered passphrase filtering from paths/effects/actions, unresolved output-dir/auxiliary/overflow curl outputs emitting `.` and `Effect::Unknown`, dynamic `--url`/proxy destinations retaining known domains/ports plus Unknown, both Cedar predicates (`context.has_unknown` and `context.effects.contains("unknown")`) independently, an allow policy, and retained structured effects.
- `tests/regressions.rs::review57_attached_key_dynamic_scheme_and_inline_dynamic_overrides` covers attached `-f` dynamic key path plus following `-N` filtering, dynamic-scheme proxy credential redaction in effect/evaluate actions with Unknown, and dynamic inline `--resolve`/`--connect-to` Unknown retention.
- Current verification counts: `tests/regressions.rs` (68 tests), inline syntax tests (59), inline intent tests (302).
