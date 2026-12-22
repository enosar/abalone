# 0005 — Top-250 external command catalog with standardized intents for new tools

- **Date:** 2026-12-22
- **Status:** Accepted
- **Decision source:** Erik request on 2026-12-22: expand the curated external command catalog from the top-150 list to the first 250 entries of the former top-500 list, assign standardized catalog intents to the 100 new commands, cover all 250 commands in the 1,000-case corpus, and update active documentation.
- **Supersedes:** the top-150 catalog portion of [0003](0003-standard-intents-catalog-flavors.md) (`TOP_150_COMMANDS`, `catalog/sources/top150_commands.rs`, and `docs/top-150-commands.md`). The rest of 0003 remains in force.

## Context

[0003](0003-standard-intents-catalog-flavors.md) replaced the flat top-500 catalog with source-inventory catalogs and an explicit 150-entry external subset. That subset stopped after `aws` and covered the complete Version Control (19), Networking (83), and Containers (47) groups plus one cloud entry, leaving common cloud/IaC, deployment, automation, secret-management, language runtime/build, formatter, linter, and audit tools outside the catalog. Those commands fell back to external/unmodeled handling even though coding harnesses commonly generate them.

The 1,000-case corpus also remained at 1,000 cases while command coverage grew. This decision takes the next bounded increment from the former top-500 list: the complete Cloud Providers & Infrastructure as Code section (40 entries) and the first 61 entries of the language toolchain section, for 250 total unique external commands. New entries need standardized catalog intents so Cedar policies, risk scoring, and intent lowering can distinguish cloud/automation execution, read-only scanning/linting, file modifiers, secret stores, and network access.

## Alternatives considered

1. **Keep the 150-entry external subset.** Rejected: leaves common cloud/IaC/deployment and language toolchain commands uncataloged contrary to the requested expansion.
2. **Adopt the full former top-500 list.** Not chosen in this increment: Erik selected the first 250 entries, giving a bounded expansion that completes the cloud/IaC group and the Rust/JS/TS/Python toolchain portion while leaving the remaining 250 less-common entries for a later decision.
3. **Add the 100 new names with generic external intents only.** Rejected: the new tools need explicit standardized intents (`ArbitraryExec`, `ReadFiles`, `WriteFiles`, `ModifyFiles`, `NetworkSend`, `NetworkReceive`) so policies and scoring can distinguish their roles instead of treating all as opaque external commands.
4. **Replace the source-inventory topology with per-flavor catalog tables.** Rejected: source inventories combined by one lookup remain the established topology from 0003; the new commands extend the bounded `catalog/specs/tools.rs` groups without duplicating flavor tables.
5. **Expand the corpus beyond 1,000 cases or drop command coverage.** Rejected: keep the 1,000-case corpus size by covering all 250 top commands and rebalancing pipelines from 500 to 400 while preserving the conditional, variable/redirection, and multi-statement groups.

## Choice

- **Catalog source:** replace `TOP_150_COMMANDS`/`catalog/sources/top150_commands.rs` with `TOP_250_COMMANDS`/`catalog/sources/top250_commands.rs`. The array contains the first 250 unique entries of the former top-500 list in order: 19 Version Control & Code Hosting, 83 Networking, Remote Access & Security, 47 Containers, Orchestration & Virtualization, 40 Cloud Providers & Infrastructure as Code, and 61 Rust, JS/TS, Python & Toolchains commands.
- **Standardized intents for the 100 new commands** in `crates/abalone-intent/src/catalog/specs/tools.rs`:
  - cloud/deploy/automation (32, including `aws-vault`): `ArbitraryExec`, `NetworkSend`, `NetworkReceive`;
  - IaC scanners (5): `ReadFiles`, `NetworkSend`, `NetworkReceive`;
  - secret manager `ansible-vault` (1): `ReadFiles`, `WriteFiles`;
  - `vault` CLI (1): `NetworkSend`, `NetworkReceive` (no positional file inference, avoiding token leakage);
  - language runtimes, package managers, builders, and test tools (41): `ArbitraryExec`, `ReadFiles`, `WriteFiles`, `ModifyFiles`, `NetworkSend`, `NetworkReceive`;
  - version managers (5): `ArbitraryExec`, `ModifyFiles`, `NetworkSend`, `NetworkReceive`;
  - formatters (7): `ReadFiles`, `ModifyFiles`, `WriteFiles`;
  - dependency/security audit tools (2): `ReadFiles`, `NetworkSend`, `NetworkReceive`;
  - compiler cache `sccache` (1): `ArbitraryExec`, `ReadFiles`, `WriteFiles`;
  - linters and type checkers (5): `ReadFiles`, with explicit report destinations (`--output-file`, `--output`, `--cache-dir`, `--junit-xml`, `--linecount-report`, `--linecoverage-report`, `--lineprecision-report`, `--cobertura-xml-report`, `--xslt-html-report`, `--xslt-txt-report` and related mypy reports, `--out`, bandit `-o`) lowering to `WriteFiles`; `pylint --init-hook`/abbreviated `--init-h` records `ArbitraryExec`; pylint `--output-format`/`-f` reporter destinations and literal `-` report paths are recognized; checkov `-o` format stays non-file. `ansible-vault` preserves `--vault-password-file`/`--output` file targets (separated and `=` forms) across subcommands while `encrypt_string` drops plaintext and network analysis operands; `poetry config`/`publish` drop sensitive positional/option operands (including `-p`/`--password`, `--token`) after global `-C`/`-P`/`--directory`/`--project` options and suppress sensitive network operands; `uv publish`/`auth` credentials (long/clustered short flags, after global options including `--color`/`--allow-insecure-host`) are filtered from files/network while explicit `--publish-url`/`--index`/`--check-url` endpoints (separated or inline; dynamic values mark Unknown and retain static authority/port when present) are retained; `uv pip install -t` target paths are preserved; ansible-vault preserves dash-prefixed file options; checkov `--bc-api-key` and npm/pnpm `//registry/...:_authToken` assignments (separate and `=` forms, preserving unrelated URLs) are filtered from file/network operands; vault data `key=value` operands are excluded from network candidates and dynamic operands no longer become generic targets; cargo login tokens (value-taking login options such as `--registry`, and clustered global `-Z`/`-C` arity before the subcommand accounted for; login-only filtering bound to the actual subcommand) and `--token`/`--registry-token` values are filtered from files/network; ansible-lint `--fix`/`--sarif-file` (bare `--fix` and option-only invocations use conservative `.`; option values excluded from lintable detection, including `-f`/`--format`, `--skip-list`, `--tags`/`-t`, `--warn-list`/`-w`, `--enable-list`, multi-value `--exclude`, and boolean `-p` does not consume lintables; `--generate-ignore` writes `.ansible-lint-ignore`) and infracost `--out-file` lower to `WriteFiles`; bandit clustered `-qo`/`-o=` output forms lower to `WriteFiles`, stopping short-option scanning at value-taking options while treating repeatable `-i` confidence flags as boolean. `ansible-vault` is read/write file-only; `sccache` records `ArbitraryExec`; mypy/flake8/pylint treat `-` report destinations as literal filenames.
- **Tests and corpus:** `tests/corpus_1000.rs` keeps 1,000 cases as 250 top-command cases + 400 pipelines + 150 conditional + 100 variable/redirection + 100 multi-statement/substitution cases. `tests/pipeline.rs` asserts `TOP_250_COMMANDS.len() == 250` and catalog inventory coverage; catalog source unit tests assert every top-250 entry resolves with non-empty standardized intents and common flags, and specification uniqueness still holds.
- **Documentation:** replace `docs/top-150-commands.md` with [`docs/top-250-commands.md`](../top-250-commands.md), listing all 250 grouped names and the standardized intent categories for the new entries; update [README](../../README.md), [docs index](../README.md), [architecture](../architecture.md), [security model](../security-model.md), and the [decision log](README.md). Preserve 0003's historical text with an explicit superseding status and fixed link.
- **Unchanged contracts:** `GNU_COREUTILS` (107), `BSD_COREUTILS` (321), `BUSYBOX_APPLETS` (307), `SHELL_BUILTINS` (119), flavor resolution/fallback order, lookup APIs, and the standardized vocabulary remain unchanged.

## Rationale

The 250-entry set reaches the full cloud/IaC inventory and the most common Rust, JavaScript/TypeScript, and Python tooling while keeping the catalog bounded and reviewable. Grouping the new commands by standardized intents gives policy authors and the scorer meaningful categories rather than a single external fallback, without adding a second catalog convention. Rebalancing the corpus keeps its size and validation cost stable while extending command coverage to every curated external entry.

## Consequences

- `TOP_250_COMMANDS` replaces `TOP_150_COMMANDS` in the public catalog module; commands are expected to resolve with non-empty standardized intents and common flags, and the catalog now contains 250 curated external entries.
- The 100 new commands gain explicit risk profiles/specs and standardized intents in `catalog/specs/tools.rs`; unmodeled commands outside the catalog still use the existing external fallback contract from [0004](0004-supported-scope-and-unknown.md).
- `tests/corpus_1000.rs` covers all 250 top commands plus 400 pipelines, 150 conditional scripts, 100 variable/redirection scripts, and 100 multi-statement/substitution scripts (1,000 total).
- Active documentation references `TOP_250_COMMANDS` and `docs/top-250-commands.md`; the 0003 historical record is retained with the catalog portion marked superseded.
- Verification counts: `tests/regressions.rs` 69 tests, inline syntax 59, inline intent 302; corpus 1,000 cases.

## Decision source

Erik request on 2026-12-22: replace the top-150 catalog with the first 250 entries of the former top-500 list, standardize intents for the 100 new commands, keep the corpus at 1,000 cases while covering all 250 top commands, and update active documentation and decision records.

## Links and verification

- Governing decisions and docs: [0003](0003-standard-intents-catalog-flavors.md) (standardized intents, source inventories, flavor hints; catalog subset superseded here), [0004](0004-supported-scope-and-unknown.md) (supported scope and `Unknown` fallback), [`docs/top-250-commands.md`](../top-250-commands.md), [Architecture](../architecture.md), [Security Model](../security-model.md), and [Decision Log](README.md).
- Lean models: `lean/AbaloneProofs/Invariants.lean` proves the standardized intent-to-verb and network-operation semantics reused by the new catalog specifications (see [`lean/README.md`](../../lean/README.md)); the catalog table itself is not formalized.
- Catalog unit tests (`crates/abalone-intent/src/catalog/mod.rs`): `source_inventories_are_cataloged` asserts every `TOP_250_COMMANDS` entry resolves with non-empty intents and common flags; `catalog_specifications_are_unique` guards against duplicate specs.
- Integration coverage: `tests/pipeline.rs::catalog_inventories_cover_coreutils_busybox_builtins_and_top250` asserts `TOP_250_COMMANDS.len() == 250` and inventory coverage; `tests/corpus_1000.rs::top_250_catalog_has_250_unique_entries` and `corpus_1000_parses_lowers_scores_and_validates` cover the 1,000-case corpus composition.
- `tests/regressions.rs::review58_top250_catalog_intent_classifications` covers `vault` token redaction, `aws-vault exec` arbitrary execution, formatter `WriteFiles`, and explicit linter report destinations (`flake8`/`pylint`/`mypy`/`bandit`) with Cedar write denial.
- `tests/regressions.rs::review59_top250_sensitive_operands_and_linter_execution_controls` covers `ansible-vault encrypt_string` / `poetry config` sensitive operand filtering, `pylint --init-hook` `ArbitraryExec`, mypy `--junit-xml` report write, and checkov `-o json` format non-write.
- `tests/regressions.rs::review60_ansible_vault_network_poetry_global_and_mypy_reports` covers Ansible Vault network plaintext exclusion plus file-option preservation, `poetry -C`/`-P` config and `publish --password`/`-p` filtering, `uv publish` global/cluster credential filtering while retaining publish endpoints and `uv pip install -t` paths, mypy `--linecount-report`/`--cobertura-xml-report`/`--junit-xml -`, flake8/pylint `-` literal report paths, pylint `--output-format=json:report.json` writes and abbreviated `--init-h` execution, dash-prefixed Ansible output, and `sccache` arbitrary execution.
- Verification counts: `tests/regressions.rs` (69 tests), inline syntax tests (59), inline intent tests (302), corpus 1,000 cases (250 top commands + 400 pipelines + 150 conditional + 100 variable + 100 multi).
