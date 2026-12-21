# Security Model & Alpha Limitations

> **WARNING:** `abalone` is currently in **early alpha** and **cannot be relied upon for security yet**.

## Intended Use

`abalone` is being built for a coding harness to mediate shell commands before execution by:
- Converting raw shell input into a constrained IR.
- Enforcing an explicit permissions script.
- Re-assembling a deterministically escaped `sh`/`bash`/`zsh` command.

## Current Alpha Limitations

- **Limited grammar:** Only simple commands, pipelines (`|`), `;`/newlines, literal words, `KEY=VAL` prefixes, and `<`/`>`/`>>` redirects are parsed.
- **No argument/path policy yet:** `allow cmd <prog>` currently permits any literal arguments to `<prog>` (e.g., flags or paths are not yet constrained).
- **No OS sandboxing:** `abalone` only validates and escapes command strings; it does not isolate processes, filesystems, or network access.
- **Lean proofs are scaffolded:** Formal specifications in `lean/` are initial definitions and theorem stubs, not yet verified end-to-end against the Rust implementation.
