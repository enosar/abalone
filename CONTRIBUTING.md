# Contributing to abalone

`abalone` is a static shell-safety checker. Contributions are welcome as
focused pull requests with tests and a clear explanation of intent.

## Pull request expectations

- **Contribute through a pull request.** Include the change, its tests, and any
  required docs/decision-record updates in the same PR.
- **Lead with a human note.** At the top of the PR description, write a short
  note in your own words explaining:
  - the intended use case or problem being solved;
  - why this change is being proposed and what behavior should change;
  - a concrete example of expected before/after behavior (or an acceptance
    example).
  This helps the maintainer understand the purpose and evaluate the design,
  especially for larger or unusual changes.
- **AI-assisted contributions are welcome**, but they still need that human
  intent note. The human submitter remains responsible for reviewing the diff,
  checking the design against the use case, and answering review questions.
- Keep PRs focused. Avoid unrelated refactors or formatting churn in behavior
  PRs. Split independent changes into separate PRs when practical.

## Testing and regressions

- Add or update tests for every behavior change and edge case the PR claims to
  handle. New behavior without tests will generally be sent back for coverage.
- Run the relevant checks and record the commands and results in the PR:
  - `cargo fmt --all --check`
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`
  - `cargo test --workspace --all-targets --locked`
  - Lean proofs (`cd lean && lake build`) when Lean files or modeled behavior
    change.
- Changes must not introduce regressions. If a change intentionally alters
  existing behavior, update the affected tests/docs/decision records and
  explain the behavior change and why it is correct in the PR.
- Property tests in `tests/property_policy.rs` check Lean-backed reason,
  syntax, risk, diagnostics, SSH, and canonical-dataflow invariants over
  deterministic generated commands and policies. Extend their generators instead of adding
  timing-dependent or ad-hoc random tests, and keep the Lean mapping table in
  `lean/README.md` current.
- If a regression, unresolved conflict, or known limitation cannot be avoided,
  document it explicitly in the PR (what changed, what now fails or conflicts,
  and the intended follow-up). Do not hide failures or claim checks were run
  when they were not.
- AI agents preparing a contribution must run the checks they report, keep the
  diff reviewable, avoid inventing test results, and surface any unresolved
  conflicts or failed checks in the PR description.

## Ground rules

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

For the optional isolated QEMU/eBPF audit harness (Nix, no host command
execution or guest network):

```sh
nix run .#qemu-harness -- --mode smoke
nix run .#qemu-harness -- --mode broken
```

See [`tools/qemu-harness/README.md`](tools/qemu-harness/README.md) for full
matrix mode, isolation details, and the Nix closure cache script
(`tools/qemu-harness/cache.sh`). The generated hostile scripts must only ever
execute inside the disposable guest.

For native FreeBSD policy evaluation and BSD-tool behavior under DTrace:

```sh
nix run .#freebsd-harness -- --mode smoke
```

See [`tools/freebsd-harness/README.md`](tools/freebsd-harness/README.md) for
matrix mode, trace-return semantics, and focused companion tests. Do not run
the FreeBSD fixture scripts on the host.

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
  the pull request. Put the human intent/use-case note at the start of the
  description. Keep unrelated refactors out of behavior changes.
- For security-sensitive reports, avoid public disclosure until a fix is
  available; use the repository's private vulnerability reporting channel when
  enabled.

## License of contributions

By submitting a contribution, you agree that it is licensed under the project
license, the Apache License, Version 2.0 (`Apache-2.0`), and that you have the
right to license your contribution under those terms. No separate copyright
assignment or CLA is required.
