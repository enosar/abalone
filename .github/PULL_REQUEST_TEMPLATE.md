## Human intent note

<!--
Required: write this in your own words. Help the maintainer understand the
purpose and design of this change, especially for larger or unusual PRs.
-->

- **Use case / problem:**
- **Why this change is proposed:**
- **Expected before/after behavior (or acceptance example):**

## Summary

<!-- What changed? Keep unrelated refactors out of behavior PRs. -->

## Tests and checks

<!-- List the commands you actually ran and their results. Do not claim checks you did not run. -->

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cd lean && lake build` (when Lean files or modeled behavior change)

Additional tests/commands and results:

<!-- e.g. focused tests, new regression tests, edge cases verified -->

## Regressions, behavior changes, or limitations

<!--
Document any intentional behavior change or existing test/doc updated, and any
unresolved regression, conflict, or known limitation (what fails/conflicts and
the intended follow-up). Write "None" if none apply.
-->

## Contribution checklist

- [ ] Lead contains a human-written intent note (above), including for
      AI-assisted contributions.
- [ ] Focused PR with tests added or updated for behavior changes and edge cases.
- [ ] Relevant docs and decision records (`docs/decisions/`) updated where needed.
- [ ] No secrets, credentials, private URLs, or real customer data; examples use
      documentation addresses such as `example.com`, `192.0.2.0/24`, and `2001:db8::/32`.
- [ ] Malicious-command tests are static (analysis/hook checks only); no hostile
      commands were executed on a host.
- [ ] Human submitter reviewed the diff, verified the checks reported above, and
      is prepared to answer review questions.
- [ ] Commits use Conventional Commit subjects and include DCO `Signed-off-by`
      where possible.
- [ ] I agree my contribution is licensed under `Apache-2.0` (see
      `CONTRIBUTING.md`).
