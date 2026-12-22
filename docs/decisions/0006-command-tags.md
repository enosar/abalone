# 0006 — Primary-purpose command tags and Cedar tag denylists

- **Date:** 2026-12-22
- **Status:** Accepted
- **Decision source:** Erik request on 2026-12-22: create a stacked branch from the top-250/intent branch, classify commands with ~30 primary-purpose tags (file operations, development, programming languages, utilities, parsers, encoders such as base64/OpenSSL, cryptography, network, and related bundles), expose them to Cedar filtering, and allow Cedar policies to denylist tools by tag. Tags should cover primary purposes (top 2–3), with a simple `programming_language_shells` category for shell languages.
- **Builds on:** [0003](0003-standard-intents-catalog-flavors.md), [0004](0004-supported-scope-and-unknown.md), and [0005](0005-top-250-command-catalog.md).

## Context

The standardized Intent IR describes what a command does (`read_files`, `network_send`, etc.), but policies also need to allow or deny groups of tools by what kind of tool they are. Listing tool names in every policy is brittle across the GNU/BSD/BusyBox/shell-builtin/top-250 catalogs, especially for multi-purpose tools such as `openssl` (cryptography and base64 encoding) or language shells (`sh`, `bash`, `zsh`, `ash`).

## Alternatives considered

1. **Derive all tool categories from intents only.** Rejected: intents already express file/network operations, while tags such as `cryptography`, `encoding`, `parsers`, `programming_languages`, and `programming_language_shells` classify tool identity and overlap intents (for example `openssl` encodes base64 and performs cryptography).
2. **Assign unrestricted tags for every capability.** Rejected: over-tagging every incidental feature makes bundles noisy and weakens the primary-purpose contract. Catalog commands carry a bounded primary set (one to three curated/derived tags; wrappers expose the union for the delegated tool).
3. **Use per-policy command allow/deny lists only.** Rejected: duplicated lists across coreutils, BusyBox, built-ins, and top-250 tools are hard to maintain and do not compose into reusable bundles.
4. **Expose tags only in Rust and not Cedar.** Rejected: the requested policy use case is Cedar tag denylists (`forbid` when a tool has a denied tag).
5. **Put a full per-command tag table in each spec group.** Rejected: large shared intent groups mix tool roles (for example the file-reading group contains `base64`, hashes, text filters, and general utilities); a separate curated tag module with explicit external coverage plus intent-derived operational tags keeps tagging reviewable and guarantees coverage by tests.

## Choice

- **Vocabulary:** 31 `CommandTag` variants / snake_case Cedar strings:
  `file_operations`, `filesystem`, `text_processing`, `archives_compression`, `encoding`, `cryptography`, `hashing`, `parsers`, `development`, `programming_languages`, `programming_language_shells`, `build_tools`, `package_management`, `version_control`, `utilities`, `shell_builtins`, `network`, `dns`, `remote_access`, `transfers`, `http`, `security`, `secrets`, `containers`, `orchestration`, `cloud_iac`, `deployment`, `virtualization`, `process_management`, `system_administration`, `monitoring`.
- **Classification (`catalog/tags.rs`):** curated primary-purpose lists are applied first; operational tags derived from catalog intents (`file_operations`, `network`, `dns`, `process_management`) and `shell_builtins` fill remaining slots up to three tags. Programming-language shells use `programming_language_shells`; uncategorized coreutils/BusyBox/shared commands fall back to `utilities`. Every external catalog command has explicit primary-purpose tags, enforced by tests. Version managers (`rustup`, `nvm`, `fnm`, `volta`, `pyenv`) are in `package_management`; HTTP server `httpd` is in `http`; dedicated encoding/encryption utilities `bintrans`/`vis`/`unvis` are tagged `encoding` and `enigma` is tagged `cryptography`; `bsdcat` shares `archives_compression`; `ansible-vault` is also `cryptography`; dependency audit tools `cargo-audit`/`cargo-deny` are `security`; `kubeseal` is `orchestration`, `cryptography`, and `secrets`; `mkdosfs` shares `filesystem`/`system_administration` with `mkfs.vfat`; `base32` and `base64` are added to the BusyBox applet inventory (309 applets) so `busybox base32`/`busybox base64` resolve to encoding rather than inert BusyBox commands. Repeated BusyBox dispatcher names (`busybox busybox ...`) are consumed iteratively; unrecognized BusyBox applets (for example `busybox git status`) are treated as unmodeled external commands with `Unknown` evidence, preserve the applet/operands and redirects, and do not inherit another tool's modeled tags/intents; `busybox --install` (including `env busybox --install`) is detected at the resolved BusyBox dispatcher, preserves installer flags/destination, and emits a `WriteFiles` intent for the destination directory (conservative `.` when omitted); a delegated applet argument named `--install` is not installer mode, and `env busybox --install` retains `delegated_program = busybox` without `env` ambiguity; `env busybox <unknown>` also retains `delegated_program = busybox` with `ExternalCommand`/`Unknown`; installer mode makes `WriteFiles` the primary intent and consumes only optional `-s` before the literal destination (including dash-prefixed directories). Qualified/dialect-external invocations such as `/bin/echo`, Bash `print`, and `/usr/bin/which` do not regain `shell_builtins`; cataloged commands stripped of builtin identity fall back to `utilities` (`which` is explicitly `utilities`).
  - `openssl` is tagged `cryptography`, `encoding`, and `file_operations` (including its base64 encoding role).
  - `base64` is tagged `encoding` and `file_operations`; `gpg`/`age` carry `cryptography` and `encoding`; `sed`/`grep`/`awk` carry `text_processing`/`parsers`.
  - `sh`, `bash`, `zsh`, `ash`, `dash`, `ksh`, `csh`, `tcsh`, `hush` carry only `programming_language_shells`.
- **Exposure:** `CommandTag` and `CommandTagSet` are public catalog types; `CatalogEntry.tags` exposes tags, `CommandIntent::tags()`/`tag_names()` expose lowered tags, `CommandEvaluation.tags` exposes string names, and Cedar execute context exposes `context.tags` as a string set. `CommandIntent::tags()` unions wrapper and `delegated_program` tags so `busybox`/`env` cannot bypass tag denylists.
- **Cedar policy:** tag denylists are ordinary `forbid` rules:
  `forbid(principal, action == Abalone::Action::"execute", resource) when { context.tags.contains("cryptography") || context.tags.contains("encoding") };`
  Unknown commands have empty tags and remain covered by the recommended `has_unknown`/`effects.contains("unknown")` rule.
- **Lean model (`lean/AbaloneProofs/Invariants.lean`):** added `CommandTag` with the same 31 string mappings, `CommandIntent.tags`, `Policy.denyTags`, `tagsDenied`, and the tag-deny check inside `commandAllowed`. Proofs `deny_tag_overrides_allow` and `commandAllowed_implies_no_denied_tags` establish deny precedence; `command_tag_witness` exercises denied cryptography and allowed encoding commands, and `command_tag_string_mapping_sound` checks all 31 mappings.
- **Documentation:** new [`docs/command-tags.md`](../command-tags.md) lists the vocabulary, classification rules, Rust API, and Cedar examples; update IR/permissions/security/TCB/architecture/README and known gaps.

## Rationale

Tags give policy authors reusable bundles for tool classes while standardized intents/effects continue to describe concrete file and network behavior. Making `openssl` both `encoding` and `cryptography`, and making shells a dedicated `programming_language_shells` bundle, avoids forcing multi-purpose tools into one ambiguous category. Wrapper tag union closes the obvious `busybox`/`env` bypass, and keeping unknown commands untagged plus `Unknown` preserves fail-closed policy guidance.

## Consequences

- `CatalogEntry` gains `tags: CommandTagSet`; `CommandIntent` gains `tags()`/`tag_names()`; `CommandEvaluation` gains `tags: Vec<String>`; Cedar execute context gains `tags` set. Existing fields remain unchanged.
- Every cataloged command has one to three primary tags (wrappers may expose additional delegated tags); tests guard coverage, external explicit classification, built-in `shell_builtins`, and per-command primary-purpose expectations.
- Policies can denylist tags (and allow per tag); tags are coarse static metadata, not complete capability proof—operational intent/effect checks remain the enforcement path for actual file/network actions and unknown commands.
- No tag mutation API or user-defined tags in this increment; tag vocabulary is static and versioned with the catalog.

## Links and verification

- [`docs/command-tags.md`](../command-tags.md), [`docs/permissions-spec.md`](../permissions-spec.md), [`docs/ir-spec.md`](../ir-spec.md), [`docs/known-gaps.md`](../known-gaps.md).
- Lean: `lean/AbaloneProofs/Invariants.lean` (`CommandTag`, `Policy.denyTags`, `deny_tag_overrides_allow`, `commandAllowed_implies_no_denied_tags`, `command_tag_witness`, `command_tag_string_mapping_sound`); build with `lake build` and `forge-check lean`.
- Rust tests: `crates/abalone-intent/src/catalog/mod.rs::command_tags_capture_primary_purposes`, `every_spec_has_primary_tags_and_external_commands_are_explicit`, `source_inventories_are_cataloged`; `tests/pipeline.rs::command_tags_reach_intents_evaluation_and_cedar_denylist` verifies `base64`/`openssl`/shells, Cedar cryptography/encoding denylists, `evaluate().tags`, and `busybox`/`env` wrapper tag union.
