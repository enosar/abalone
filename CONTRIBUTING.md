# Contributing to abalone

`abalone` is a static shell-safety checker. Contributions are welcome as issues
and pull requests.

## Ground rules

- Keep the project a static checker: do not add command generation, command
  execution, shell escape/quoting helpers, or execution-engine APIs (see
  `docs/decisions/0001-safety-checker-only.md`).
- Follow the repository's existing crate/module boundaries and update relevant
  tests, docs, and decision records (`docs/decisions/`).
- Do not include secrets, credentials, private URLs, or real customer data in
  issues, tests, examples, or policy fixtures. Use documentation/example
  addresses such as `example.com`, `192.0.2.0/24`, and `2001:db8::/32`.

## Development workflow

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
```

If Lean 4 is installed, also run the proofs:

```sh
cd lean && lake build
```

Add regression tests for behavior changes and fixtures for policy/analysis
corpus changes. Keep malicious-command tests static (analysis/hook checks only)
and never execute hostile command strings on a host.

## Commits and pull requests

- Use focused commits with Conventional Commit subjects (for example
  `fix(parser): ...`, `feat(intent): ...`, `docs: ...`).
- Sign commits if possible (`git commit -S`) and include a
  `Signed-off-by` line (`git commit -s`) certifying the Developer Certificate
  of Origin (DCO 1.1): you have the right to submit the contribution under the
  project license.
- Describe the observable behavior change, tests run, and any known limits in
  the pull request. Keep unrelated refactors out of behavior changes.
- For security-sensitive reports, avoid public disclosure until a fix is
  available; use the repository's private vulnerability reporting channel when
  enabled.

## License of contributions

By submitting a contribution, you agree that it is licensed under the project
license, the Apache License, Version 2.0 (`Apache-2.0`), and that you have the
right to license your contribution under those terms. No separate copyright
assignment or CLA is required.
