# 0016 — Hardening issue fixes: parser separators, indirect execution evidence, env keys, aliases, and proxy policy coverage

- **Date:** 2026-12-24
- **Status:** Accepted
- **Decision source:** Erik's request to fix issues #38–#42 after the
  hardening/audit findings.
- **Builds on:** [0004](0004-supported-scope-and-unknown.md),
  [0013](0013-canonical-dataflow-edges.md),
  [0015](0015-remaining-issues-and-fixture-contract.md).

## Context

Audit testing against broken partial commands, an isolated eBPF syscall run,
and environment/alias contrarian cases produced five open issues:

1. (#38) Malformed partial commands (empty semicolon separators, `& ;`, and an
   unclosed `[[` at EOF without a trailing newline) could be accepted by the
   parser and evaluated solely by policy effects.
2. (#39) Indirect execution routes (dynamic shell text, `printf ... | sh`,
   source/stdin and script paths, `awk system`/`getline`) did not consistently
   expose conservative write/read evidence to Cedar.
3. (#40) Declaration builtins produced `Effect::EnvMutation` keys but those
   keys were not mirrored into `CommandIntent.env_keys` / `context.env_keys`.
4. (#41) `alias`/`unalias` were cataloged as harmless `SystemInspect` commands,
   so strict deny-unknown policies did not block alias rebinding.
5. (#42) Proxy/cloud environment policy checks had no deterministic corpus
   coverage exercising env-only and env-plus-network decision paths; the
   policies referenced in the audit were ad-hoc VM fixtures rather than
   checked-in repository fixtures.

## Alternatives considered

1. **Keep lenient separator parsing and rely on policies.** Rejected: empty
   command slots are shell syntax errors in Bash/POSIX shells and should fail
   closed at parse time instead of producing policy-dependent decisions.
2. **Treat indirect execution as `Unknown` only.** Rejected: policies keyed on
   `has_file_write`/file-read effects would still be bypassed; conservative
   unresolved read/write evidence must accompany `Unknown`.
3. **Only document alias/environment gaps as policy guidance.** Rejected for
   alias and declaration keys; the checker can expose concrete evidence now.
   Policy guidance remains for explicit deny rules and command-scoped caveats.
4. **Rely on the ad-hoc VM policies for #42.** Rejected: those files were not
   in the repository; checked-in regression tests are required.

## Choice

- **Parser (#38):** Use strict semicolon separator handling for non-Fish
  scripts: reject explicit `;` wherever a command is required or after a
  separator (`; ;`, leading `;`, `cmd & ; cmd`, `cmd ;;`, `&& ;`, `| ;`,
  newline-then-`;`), while preserving a single trailing `;`, newline
  separators, and separator-only inputs' empty-program diagnostic with source
  span. Reject an unclosed `[[` in command position at EOF (and with trailing
  newline) with `unterminated [[ ... ]]`. Fish keeps its separate parser path.
  Stricter-than-zsh rejection of empty separators is intentional fail-closed
  behavior.
- **Indirect execution evidence (#39):** Dynamic shell command text is still
  parsed/lowered for static portions when possible, and always additionally
  gets unresolved file read/write evidence and `Unknown`; unparseable dynamic
  text gets the same unresolved evidence. `printf` literal pipes into stdin
  shells are decoded (single literal format operands) and lowered, with
  conservative unresolved evidence; unmodeled shell-stdin pipelines get
  unresolved evidence. `source`/`.` stdin here-strings lower their body and
  retain unresolved evidence; script paths (`source file`, `sh file`, process
  substitution) get a script-path `FileRead` (literal when known) plus
  unresolved read/write and `Unknown`; shell stdin from a `< file` redirect or
  otherwise unmodeled stdin source gets the same conservative script/unknown
  evidence; mixed heredoc/here-string plus `< file` redirects mark both routes
  conservatively. `awk system(...)` adds an unresolved write intent; `awk` output
  command pipes (`print ... | "cmd"`, `|&`) add unresolved read/write
  evidence; `awk getline` adds literal read targets where present plus
  unresolved read evidence. The explicit unresolved path marker is
  `unknown.invalid/unresolved-path`. No runtime script execution or filesystem
  resolution is added.
- **Declaration env keys (#40):** After `effects_from_intents`, mirror every
  `Effect::EnvMutation` key into `CommandIntent.env_keys` (deduplicated with
  prefix/env wrapper keys). This covers `export`, `declare`, `readonly`,
  `local`, `typeset`, `set`, `read`, `getopts`, etc. Keys remain scoped to the
  declaring command; shell-state propagation across commands is intentionally
  not synthesized.
- **Alias state (#41):** `alias` and `unalias` emit `Effect::Unknown` with
  reason `shell alias table mutation is not statically resolvable` in
  `effects_from_intents`; strict deny-unknown policies block them. Alias
  expansion itself remains unmodeled, so explicit program denials remain
  recommended for deterministic profiles.
- **Policy coverage (#42):** Add `tests/hardening_issues.rs` with checked-in
  environment-policy constants covering the proxy/cloud key set
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `DOCKER_HOST`,
  `KUBECONFIG`, `AWS_PROFILE`, `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY`), export/env/prefix forms, and the combined
  env-and-network policy conjunction. The existing 250-file fixture corpus
  counts remain unchanged.
- **Lean 4:** Add `lean/AbaloneProofs/Hardening.lean` (imported by
  `AbaloneProofs.lean`) with executable models and witnesses for all five
  rules, plus `#print axioms` audit; document mapping and limits in
  `lean/README.md`.

## Rationale

- Fail closed at the parser boundary for malformed selector-heavy input.
- Preserve concrete static evidence while adding conservative unresolved
  read/write markers for indirect execution so both generic effect policies and
  deny-unknown policies can block bypasses.
- Make declaration env evidence consistent across effects and Cedar context.
- Treat alias/unalias as explicit uncertain state rather than harmless
  inspection.
- Keep the policy contract executable and versioned without changing the
  fixed-size legacy fixture counts.

## Consequences

- Scripts containing empty explicit semicolon slots are now rejected even in
  Zsh (where syntax may tolerate them); valid single-trailing-`;` and newline
  forms remain accepted.
- Dynamic/indirect execution scripts now produce extra `FileRead`/`FileWrite`
  effects using the unresolved marker and `Unknown`; read-only policies may
  deny benign dynamic shell snippets (accepted false-positive bias).
- `CommandIntent.env_keys` now includes declaration keys; policies checking
  `context.env_keys` must account for command-scoped declaration commands and
  cannot assume later commands inherit exported keys.
- `alias`/`unalias` now deny under default deny-unknown profiles; explicit
  alias expansion remains a known limitation.
- New regression coverage lives in `tests/hardening_issues.rs`, and the
  Lean model is part of the affected proof modules.

## Verification

- Lean: `lake build` (pinned Lean 4.14.0) succeeded for
  `lean/AbaloneProofs/Hardening.lean` and all imported modules; `#print axioms`
  reports no `sorry`/`admit`/custom axioms.
- Rust formatting and lint: `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings` passed.
- Rust tests: `cargo test --workspace --all-targets --locked` passed after the
  final edits, including the new `tests/hardening_issues.rs` suite.
- Documentation: `docs/known-gaps.md`, `docs/ir-spec.md`,
  `docs/permissions-spec.md`, `docs/decisions/README.md`, and
  `lean/README.md` updated.

## Links

- Lean: [`lean/AbaloneProofs/Hardening.lean`](../../lean/AbaloneProofs/Hardening.lean),
  [`lean/README.md`](../../lean/README.md).
- Rust: `crates/abalone-syntax/src/parser.rs`,
  `crates/abalone-intent/src/intent/{lower.rs,effects.rs,classify.rs}`.
- Tests: `tests/hardening_issues.rs`.
- Issues: [#38](https://github.com/enosar/abalone/issues/38),
  [#39](https://github.com/enosar/abalone/issues/39),
  [#40](https://github.com/enosar/abalone/issues/40),
  [#41](https://github.com/enosar/abalone/issues/41),
  [#42](https://github.com/enosar/abalone/issues/42).
