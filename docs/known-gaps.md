# Known Gaps and Supported Scope

`abalone` is a static safety checker for the first pass targeting **~90% of common command/CLI use-cases**, not exhaustive coverage of every shell feature, tool, option, or dynamic behavior. This is an evolving known-gaps list for that first-pass scope: LLMs can generate alternatives, and gaps are refined incrementally as they are encountered.

When analysis cannot confidently classify a command, file target, or network target, it emits the policy-visible `Effect::Unknown { reason }` (category `"unknown"`) alongside conservative structured evidence. Cedar execute context exposes `context.has_unknown` and includes `"unknown"` in `context.effects`; `Effect::describe` and `evaluate().all_actions` render `unknown/unsupported analysis: ...`. This is the explicit extension point for allowing or rejecting cases analysis cannot confidently classify, including future CLI/tool changes. Parser and unsupported-syntax errors still fail closed and deny authorization rather than becoming `Unknown`.

## Known gaps

- **Exotic shell grammar and flavor-specific corners:** Deeply nested substitutions, heredocs, and parameter-expansion modifiers; rare ANSI-C/quoting combinations; and flavor-specific syntax edges are not exhaustively modeled. Unsupported dynamic constructs fail parsing and deny authorization; accepted constructs may still have conservative or incomplete semantic evidence.
- **Exact arbitrary dynamic expression evaluation:** Runtime variable values, expansions, substitutions, and conditional branches are not evaluated exactly. Unresolved file targets use conservative `.`/`./` markers and unresolved network targets use `unknown.invalid`/`unresolved` markers, each paired with `Effect::Unknown` while retaining structured evidence.
- **Complete third-party CLI option matrices and future tool changes:** Catalog coverage and lowering focus on common commands and options, not every third-party CLI flag or platform-specific behavior. Unknown/unmodeled commands fall back to `ExternalCommand` plus `Effect::Unknown`, and some rare flag combinations may be imprecise or conservatively over-approximated.
- **URL, curl template, transform, and display edge cases:** Beyond the documented semantics, uncommon URL/template/transform/display combinations may use conservative markers or fall back to unknown analysis; unsupported forms fail closed conservatively.
- **Precision-only false positives:** Some accepted inputs may be over-approximated as conservative unknown/evidence even when a particular runtime invocation would be benign. False positives are acceptable when they preserve deny-by-default safety.
- **Performance budgets:** Parser and analysis work budgets fail closed conservatively when exceeded; extremely large or deeply nested inputs may be denied or retain bounded conservative evidence rather than complete classification.

## Policy guidance

Policies should deny unknown analysis unless intentionally allowing it. A recommended default:

```cedar
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown || context.effects.contains("unknown")
};
```

Policy authors may instead deliberately allow `Unknown` for an accepted tool or workflow, or use `context.effects.contains("unknown")`/`context.has_unknown` in more selective rules. Parser errors still fail closed and deny authorization and are not represented as `Unknown`.

## Future CLI and tool changes

The `Unknown` fallback is the extension point for future CLI/tool changes: new commands, flags, or platform-specific options that are not modeled surface as `Unknown` with conservative structured evidence and can be rejected by default or explicitly allowed. This avoids pretending complete emulation while leaving room for catalog, parser, and tooling improvements over time.

See [Decision 0004](decisions/0004-supported-scope-and-unknown.md), [IR Specification](ir-spec.md), [Permissions & Cedar Policy Specification](permissions-spec.md), and [Security Model](security-model.md).
