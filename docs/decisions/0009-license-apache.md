# 0009 — Apache-2.0 license and contribution policy

- **Date:** 2026-12-23
- **Status:** Accepted
- **Decision source:** Erik request on 2026-12-23: choose a license allowing individuals to use the library freely, add contributions and license sections, then switch to Apache-2.0 and remove the earlier LGPL license change from history.

## Context

The workspace previously declared `MIT OR Apache-2.0`. A license and
contribution policy is needed that permits broad reuse (including proprietary
and open-source applications), provides an explicit patent grant and liability
terms, and keeps contribution terms simple.

## Alternatives considered

1. **LGPL-3.0-or-later.** Library copyleft requiring shared modifications and
   relinking relief; awkward for statically linked Rust crates and rejected
   after review.
2. **GPL-3.0-or-later / AGPL-3.0-or-later.** Strong copyleft across linked
   applications (and network use for AGPL); narrower adoption.
3. **MIT.** Permissive and short, but no explicit patent grant.
4. **Apache-2.0.** Permissive, OSI-approved, explicit patent grant, clear
   redistribution/notice terms, and compatible with a wide range of Rust
   ecosystem users.

## Choice

- License the workspace under **Apache-2.0** (`license = "Apache-2.0"` in
  `Cargo.toml`).
- Ship the standard Apache License 2.0 text in `LICENSE`.
- Document the policy and obligations in README `Contributing`/`License`
  sections and add `CONTRIBUTING.md` with development checks, signed
  Conventional Commits/DCO, and inbound=outbound contribution licensing under
  `Apache-2.0` with no CLA.
- Keep contribution rules aligned with the static-checker-only constraint and
  static-only malicious-command testing.

## Rationale

Apache-2.0 allows individuals and organizations to use, modify, and redistribute
`abalone` freely, including in proprietary projects, while providing explicit
patent and attribution terms. It is familiar in the Rust ecosystem and avoids
static-linking copyleft friction. Because Apache-2.0 is permissive, changes to
`abalone` are not required to be published.

## Consequences

- Workspace and sub-crate Cargo metadata declare `Apache-2.0`.
- Redistributors must retain license/notice information and state significant
  changes as required by the license.
- Contributions are accepted under `Apache-2.0` (DCO sign-off); no separate CLA.
- The earlier unreleased LGPL license commit was removed from `main` history at
  the maintainer's request.

## Links and verification

- [`LICENSE`](../../LICENSE), [`CONTRIBUTING.md`](../../CONTRIBUTING.md),
  [`README.md`](../../README.md#license).
- `Cargo.toml` workspace `license = "Apache-2.0"`.
