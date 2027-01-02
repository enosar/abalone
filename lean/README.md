# Abalone Lean 4 Formal Models

This directory contains the Lean 4 formal specification of the retained
`abalone` static safety-check pipeline, the standardized Layer 2 command intent
and environment flavor models, and the Layer 1 shell flavor feature matrix.

The models are deterministic specifications, not mechanically extracted from
Rust.  Each definition maps to the retained source paths documented below.

## Files

- `AbaloneProofs/Invariants.lean`: standardized Layer 2 intents, network
  target semantics, catalog flavor selection, and the static safety-check
  model.
- `AbaloneProofs/ShellSyntax.lean`: Layer 1 shell flavor hints and syntax
  feature support matrix for `sh`, `ash`, `bash`, `zsh`, `ksh`, and `mksh`.
- `AbaloneProofs/SshRemote.lean`: SSH inline remote-command policy evidence,
  host/path blocking, host-attribution separation, and fail-closed lowering
  model.
- `AbaloneProofs/DecisionReasons.lean`: structured decision-reason contract
  (issue #10): generated reason codes/categories, structured facts, matched
  policy IDs, author Cedar annotations, deterministic collection, and
  per-command/overall aggregation.
- `AbaloneProofs/CanonicalFlow.lean`: canonical Layer 2 dataflow/effect graph
  (issue #7): redirect operands/access semantics, `|`/`|&` stream routing,
  descriptor binding snapshots, generic/exact provenance matching,
  substitutions/compound boundaries, and the semantic read → transform → write
  equivalence projection.
- `AbaloneProofs/RemainingFeatures.lean`: builtin/stream projection and
  execution-sink ownership (#8/#9), ordered network request direction/payload/
  URL-length/conservative-unknown model (#11), symbolic prior-command state and
  cross-command facts (#12), and history repetition signature/count/run model
  (#13).
- `AbaloneProofs/Hardening.lean`: malformed partial-command validation rules
  (#38), conservative indirect-execution evidence (#39), exported/declaration
  environment keys (#40), alias/unalias shell-state evidence (#41), and
  proxy/cloud environment policy coverage (#42).
- `AbaloneProofs/FreebsdAudit.lean`: optional FreeBSD harness return/exec,
  semantic-subset, static-only gating and comprehensive-coverage model.
- `AbaloneProofs/MacosHarness.lean`: bounded native macOS functional-test
  execution gates, non-vacuous functional assertions, and native report acceptance.
- `AbaloneProofs.lean`: library root importing all nine modules.

## Model (`AbaloneProofs/FreebsdAudit.lean`)

The optional test harness, not the product, executes bounded commands inside a
disposable FreeBSD guest. `Event` models paired syscall-return evidence from the
controlled process tree and fixture paths. `writeCapability` separates writable
opens from `successfulMutation`: positive-byte data writes, successful truncate
or exclusive-create opens, and successful metadata/namespace mutations.
`failedAttempt` never counts as successful mutation. `Audit.passes` requires
native FreeBSD evaluation, BSD hints, complete monitoring and positive control;
observed mutation must match expectations, have static mutation evidence, and
be denied by the read-only Cedar ruleset.

| Named rule / witness | Executable correspondence |
| --- | --- |
| `errno_failure_never_mutates`, `freebsd_audit_consistency_witness` | Companion `classify`; `freebsd_open_capability_is_not_actual_mutation`, `successful_bytes_and_metadata_require_successful_returns` |
| `unpaired_never_mutates`, `outside_scope_never_mutates` | DTrace entry/return state and `parse_serial`/`in_scope` |
| `missing_evidence_fails`, `trace_fault_fails`, `non_native_fails` | Native `evaluate`, strict serial protocol; `missing_corrupt_dropped_or_truncated_evidence_fails_closed` |
| `readonly_mutation_fails`, `readonly_attempt_fails` | Companion `compare_policy` compares observed mutations/attempts with native Cedar verdicts |
| Return/control consistency witnesses | `checker_counts_static_rejection_and_execution_evidence_are_authoritative`; strict positive-control and footer validation |
| `readonly_mutation_fails`, `readonly_attempt_fails` (conservative denial) | `conservative_denial_preserves_mutation_and_read_safety`; uncertainty is not silently relaxed |
| `namespace_mutation_consistency_witness` | `namespace_and_length_mutations_are_not_byte_writes`; link/FIFO/truncate families map to zero-return mutations |
| `semanticMatches`, missing expected intent/path rules, `expanded_semantics_consistency_witness` | `semantics`; `authored_semantic_expectations_do_not_repin_from_predictions` |
| `rejected_never_executes`, `static_only_never_executes` | `executable`, guest CASE gating and strict serial parser; `checker_counts_static_rejection_and_execution_evidence_are_authoritative` |
| `comprehensive`, missing tool/semantic coverage rules, `comprehensive_matrix_consistency_witness` | `validate_corpus`, `application_witnesses`, `policy::builtins`; exact executable witnesses and `builtin_matrix_covers_exact_catalog_without_running_shells` |
| `network_wrapper_semantics_witness` | Authored URL/port/env requirements in `semantics`; native `check_with_hints`/`evaluate_with_hints` comparisons |
| Read/network rules and `expanded_runtime_consistency_witness` | `classify`, `compare_policy`; `reads_and_network_failures_never_become_filesystem_mutations`, `conservative_denial_preserves_mutation_and_read_safety` |
| Descriptor transfer/invalid/unknown/retirement rules, `descriptor_identity_consistency_witness` | DTrace bounded `filedesc` lookup, shared `struct file *` open provenance and final-reference `_fdrop`; native Capsicum head/md5 and Ruby descriptor fixtures |
| `vnode_creation_failure_never_mutates`, `unpaired_vnode_creation_never_mutates`, `vnode_creation_consistency_witness` | Paired `tmpfs_create` callbacks and `classify`; `creation_return_proves_new_file_without_guessing_from_o_creat` |
| `wrong_path_operand_ignored`, `captured_path_is_immutable`, `empty_path_stays_unresolved`, `kernel_path_capture_consistency_witness` | DTrace matches the saved syscall operand pointer to `cache_fplookup`'s kernel-copied name, captures once before lookup, and rejects missing provenance; `proc:::exec` supplies the copied executable name |
| `missing_capture_never_empty`, `empty_operand_success_rejected`, `empty_operand_consistency_witness` | DTrace's positively captured `<empty-path>` marker and strict `-1/ENOENT` pathname validation; `known_empty_lookup_is_not_missing_or_successful_path_evidence` |
| `split_missing_read_effect_rejected`, `split_missing_read_intent_rejected`, `split_missing_positive_read_rejected`, `split_primary_write_preserved`, `split_read_write_consistency_witness` | Shared split/csplit catalog and input-operand projection; `split_csplit_input_read_intents_and_effects`, `split_csplit_dynamic_operands_remain_unknown`, `split_csplit_file_read_policies_reach_check_and_evaluate` |

Companion source:
`tools/qemu-harness/vm/driver/src/bin/freebsd-audit.rs`; monitor:
`tools/freebsd-harness/vm/audit.d`. All key model theorems print axiom dependencies;
the concrete consistency witnesses need no axioms. These are specification-level
proofs, not mechanically extracted proofs of Rust/DTrace, descriptor attribution,
package provenance, kernel behavior, ISO/QEMU isolation, or shell grammar. The
coverage model trusts summary counts/sets: Rust additionally requires at least
806 distinct fixture-root-normalized runtime bodies and exact successful exec
paths for all 25 applications. Required semantic subsets do not prove exact
full-IR equality or syscall-to-command attribution. Successful mmap reads are
not positive-byte read returns, and arbitrary mmap writes remain unmodeled.
Descriptor identity is abstract in Lean. Native tracing trusts the pinned kernel's
CTF layout and final-reference hook; live descriptor-table reads do not pin a
reference and are not a proof of arbitrary concurrent close/reuse safety.
Path capture additionally trusts the pinned kernel's namei/copy/fast-lookup
ordering and `proc:::exec` kernel filename contract. Raw pathname pointers are
correlation keys, not strings read from potentially nonresident user memory.
See [decision 0020](../docs/decisions/0020-freebsd-dtrace-audit-harness.md),
[decision 0021](../docs/decisions/0021-freebsd-expanded-policy-and-application-matrix.md)
and the [harness README](../tools/freebsd-harness/README.md).

## Model (`AbaloneProofs/MacosHarness.lean`)

This **tooling-only** model specifies the standalone `abalone-macos-audit`
binary, not Abalone product execution, a product safety specification, or a
Darwin syscall model. The gate/pass definitions model Boolean observations
provided by the harness. They are not mechanically extracted from Rust.
The existing FreeBSD models and their syscall-evidence semantics are unchanged.

Linux development can inspect the corpus, run static analysis and structurally
verify report evidence; it does not execute the analyzed macOS fixtures or
establish native success. Native runtime fixtures require Darwin, an explicit
VM acknowledgement, a non-root user, an existing APFS scratch location, the
CLT SDK/toolchain, the selected profile, and successful parsing. Full Xcode is
required only by the Xcode profile. Analysis-only and rejected fixtures never
execute, even when the native gates are satisfied. Cedar's read-only denial is
not a native execution gate: these are explicitly authored, bounded test
fixtures rather than permission to execute arbitrary analyzed input.

| Named rule / witness | Executable correspondence |
| --- | --- |
| `non_darwin_never_executes`, `missing_vm_ack_never_executes`, `root_never_executes` | `macos_audit/native.rs`: native platform, explicit acknowledgement, and unprivileged-user gates before active fixture state |
| `non_apfs_never_executes`, `missing_sdk_never_executes`, `missing_profile_never_executes` | `macos_audit/native.rs`: APFS helper observation, CLT SDK/tool resolution and selected CLT/full-Xcode prerequisites |
| `unparsed_never_executes`, `analysis_only_never_executes`, `rejected_never_executes` | `macos_audit/model.rs`: `CaseKind`; `macos_audit/corpus.rs`: authored fixture kinds; `macos_audit/native.rs`: parse/kind execution gating |
| `functional_pass_requirements`, `wrong_exit_fails`, `timeout_fails`, `output_cap_fails`, `empty_assertions_fail`, `failed_assertions_fail`, `false_assertion_fails` | `macos_audit/model.rs`: `CommandResult`, `AssertionResult`, `Execution`; `macos_audit/native.rs`: bounded execution and authored content/output/metadata assertion evaluation |
| `native_pass_requirements`, `static_only_report_fails`, `incomplete_report_fails`, `fixture_identity_mismatch_fails`, `missing_static_checks_fail`, `zero_executions_fail`, `failing_functional_row_fails` | `macos-audit.rs`: offline report verifier; `macos_audit/model.rs`: report records; `macos_audit/corpus.rs`: current fixture identity and independent expectations |
| `guarded_runtime_witness`, `safe_analysis_only_witness`, `positive_native_report_witness`, `static_report_rejection_witness` | Concrete `decide` witnesses: satisfiable guarded runtime and native pass, non-executing analysis-only/rejected cases, and static-only report rejection |
| `wrong_result_bytes_witness`, `timeout_witness`, `missing_toolchain_witness`, `apfs_gate_witness`, `macos_harness_consistency_witness` | Concrete `decide` witnesses: false destination-byte assertion despite correct exit, timeouts, missing SDK/profile, non-APFS, incomplete/mismatched/missing-static/empty reports, and absent assertions |

All executable paths in that table are under
`tools/qemu-harness/vm/driver/src/bin/`. The model preserves three separate
contracts: `mayExecute` is eligibility, `functionalPass` is per-execution
evidence, and `nativePass` is report acceptance. Passing a report Boolean does
not itself prove that the execution gates ran. The Rust structural/native
report verifier additionally validates current corpus identity, complete rows,
macOS metadata, and result statuses. Its evidence is **not cryptographic
attestation**; a serialized native flag is not proof of execution or ownership.

The concrete witnesses are nonempty and use authored assertion outcomes,
including wrong result bytes represented by a false assertion. They do not
prove shell parsing, Apple command behavior, actual byte comparisons, APFS
physical copy-on-write sharing, syscall coverage, sandboxing, VM ownership or
isolation, or refinement of the Rust implementation. Successful clone/copy
functional observations are not a proof of physical storage sharing. Key rules
and consistency witnesses include `#print axioms`; no custom axioms, `sorry`,
or `admit` are introduced.

Model mapping recorded 2027-01-01. Pinned Apple source references, research
dates, operational boundaries, and Linux-validation/native-VM instructions
belong to [decision 0022](../docs/decisions/0022-macos-userland-harness.md)
and the [macOS harness README](../tools/macos-harness/README.md).

## Model (`AbaloneProofs/Invariants.lean`)

### Standardized Layer 2 intents

- `IntentVerb`: standardized command verbs `read`, `write`, `modify`,
  `delete`, `send`, `receive`, `resolve`, `listen`, `execute`, `signal`,
  `elevate`, `inspect`, `output`, `check`, and `assign`.
- `IntentKind`: `readFiles`, `writeFiles`, `modifyFiles`, `deleteFiles`,
  `networkSend`, `networkReceive`, `dnsResolve`, `networkListen`,
  `processControl`, `privilegeEscalation`, `arbitraryExec`, `systemInspect`,
  `textOutput`, `controlFlowCheck`, `variableAssignment`, and
  `externalCommand`.  `modifyFiles` replaces the old `changePermissions`
  variant.
- `intentVerb`: deterministic mapping from every `IntentKind` to its
  `IntentVerb`; `externalCommand` and `arbitraryExec` both map to `execute`.
- `NetworkOperation`: `send`, `receive`, `resolve`, and `listen`.
- `NetworkTargetKind`: raw target kinds `domain`, `ipAddress`, `url`, and
  `host`.  `NetworkTargetKind.isDnsResolveTarget` accepts only `domain` and
  `ipAddress`.
- `NetworkTarget`: a classified target value with kind and string value.
- `CommandTag`: 31 standardized command tags mirroring the Rust names
  (`FileOperations` through `Monitoring`), with `CommandTag.asString` mapping
  each tag to its snake-case string (`file_operations`, ..., `monitoring`).
  `allCommandTags` lists all 31 in declaration order.
- `CommandIntent`: carries `program : String`, `intents : List IntentKind`
  (primary intent first), `tags : List CommandTag` (default empty), raw
  command-level `networkTargets : List NetworkTarget` (including targets
  merged from other intents such as Bash `/dev/tcp` redirects), DNS-specific
  `dnsTargets : List NetworkTarget` exposed by DNS resolve intents, and
  `rawOperands : List String` (default empty; rejected/unparsed operands such
  as malformed DNS operands kept separate from classified targets and exposed
  as `context.network_raw_operands`).  A well-formed cataloged command has a
  nonempty `intents` list
  (`CommandIntent.IsWellFormed`); `CommandIntent.wellFormedCheck` is its
  Boolean decision procedure and `primaryIntentVerb?` returns the primary
  verb when defined.
- `dnsResolveTargetsValid`: when `.dnsResolve` appears in `intents`, every
  DNS-specific `dnsTargets` entry must be classified as `domain` or
  `ipAddress`; raw `networkTargets` from other intents on the same command are
  not constrained by this predicate.

### Environment flavor hints and catalog selection

- `EnvironmentFlavor`: `auto`, `gnu`, `bsd`, and `busyBox`.
- `IntentHints`: carries `flavor : EnvironmentFlavor` with default `auto`.
- `IntentProgram`: carries `commands : List CommandIntent` and `hints :
  IntentHints` (default empty hints, i.e. `auto`).
- `CatalogEntry`: candidate command name, flavor, and standardized intent
  list.
- `autoFlavorOrder`: fallback order `gnu -> bsd -> busyBox`.
- `preferredFlavorOrder`: concrete hints try their own flavor first and then
  fall back to `autoFlavorOrder`; `auto` uses `autoFlavorOrder` directly.
- `selectCatalogEntry`: filters candidate entries by command name, prefers an
  entry matching the hinted flavor when present, and otherwise falls back in
  flavor order.  `firstMatching` preserves candidate order within one flavor;
  `selectInOrder` tries preferred flavors in order.

### Static safety-check pipeline

The check model corresponds to:

`parse_script` -> `lower_to_intent` -> `score_intent_program` -> Cedar
validation of `Action::"syntax"` and each `Action::"execute"`, plus the optional
maximum risk threshold.

- `RiskScore` as `Fin 100` (`0..=99`).
- `IrPipeline`: simplified command sequence (one pipeline per script).
- `Policy`:
  - `allowCommands` / `denyCommands`: permit/forbid decisions on the
    `Abalone::Command::"<program>"` resource for `Action::"execute"`;
  - `denyTags`: command tags forbidden by policy (default empty);
  - `allowIntents`: allowed `context.intent` kinds; every intent in a
    command's standardized intent list must be allowed;
  - `allowPipe`: whether multi-command pipelines are permitted, abstracting
    `has_pipe`;
  - `maxRiskScore`: optional threshold from `ValidationSpec::max_risk_score`.
  `Policy.empty` is fail-closed (default-deny), and `denyCommands` overrides
  `allowCommands`.
- `tagsDenied`: true when any tag on a command is in `Policy.denyTags`.
- `commandAllowed`: requires a well-formed intent list, no explicit program
  deny, no denied tag (`!tagsDenied`), an allowed program, all standardized
  intents allowed, and valid DNS resolve targets; deny tags override allow.
- `pipelineAllowed`: every command permitted, with pipe permission for
  multi-command pipelines.
- `riskWithinThreshold` and `checkScript`: combined deterministic decision
  matching `Abalone::check` and `Abalone::evaluate`.

## Theorems (`AbaloneProofs/Invariants.lean`)

### Intent and network semantics

- `well_formed_has_standard_intent`: a well-formed `CommandIntent` has a
  nonempty intent list, a primary intent, and a defined primary verb.
- `well_formed_check_eq_true_iff`: the Boolean well-formedness check agrees
  with `IsWellFormed`.
- `read_files_has_read_verb`, `write_files_has_write_verb`,
  `modify_files_has_modify_verb`, `delete_files_has_delete_verb`, and
  `file_verb_mapping_sound`: file intent verbs map soundly.
- `network_send_has_send_operation`,
  `network_receive_has_receive_operation`,
  `dns_resolve_has_resolve_operation`,
  `network_listen_has_listen_operation`, and
  `network_operation_mapping_sound`: standardized network intents carry their
  network operations.
- `dns_resolve_target_kind_sound`: a target kind accepted by the DNS filter is
  a domain or IP address.
- `dns_resolve_only_domain_or_ip_targets`: a valid DNS resolve intent exposes
  only domain or IP-address target kinds in `dnsTargets`; raw command-level
  `networkTargets` from other intents are not constrained by this predicate.
- `command_tag_string_mapping_sound`: all 31 `CommandTag` constructors map to
  their specified snake-case strings in declaration order.
- `tagsDenied_eq_true_iff`: `tagsDenied` is true exactly when some command tag
  is present in `Policy.denyTags`.

### Environment flavor selection

- `default_hints_flavor_auto`: default `IntentHints` uses `auto`.
- `intent_program_default_hints_auto`: default `IntentProgram` hints use
  `auto`.
- `firstMatching_exists_of_mem`: candidate lookup finds a matching entry when
  one exists.
- `matching_hint_flavor_selected`: a concrete non-`auto` flavor hint selects
  an entry with the matching flavor whenever a matching candidate exists,
  returning an entry with the same command name and hinted flavor.
- `flavor_selection_witness`: executable `decide` witness with the same
  command name (`ls`) available as GNU and BSD entries: GNU hint selects GNU,
  BSD hint selects BSD, `auto` selects GNU, and missing BusyBox falls back to
  GNU.
- `consistency_witness`: executable `decide` witness under one policy showing
  allowed read-only and DNS-resolve scripts and rejected delete, network, and
  invalid-DNS-URL scripts.
- `mixed_dns_redirect_witness`: executable `decide` witness showing a mixed
  `dnsResolve` + `networkSend` command can carry the raw Bash
  `/dev/tcp/localhost/8080` redirect target in `networkTargets` while its
  DNS-specific `dnsTargets` remain a valid domain, and a policy allowing both
  intents permits the script.

### Policy and safety checks

- `commandAllowed_implies_wellformed`,
  `commandAllowed_implies_all_intents_allowed`,
  `commandAllowed_implies_dns_targets_valid`,
  `commandAllowed_implies_standard_primary_intent`,
  `commandAllowed_implies_dns_targets_are_domain_or_ip`, and
  `commandAllowed_implies_no_denied_tags`: properties of permitted commands
  under the standardized model, including that no permitted command carries a
  tag from `denyTags`.
- `dns_resolve_targets_valid_ignores_raw_network_targets`: DNS target
  validation is independent of raw command-level `networkTargets`.
- `empty_policy_denies_all`: an empty policy denies every command.
- `deny_overrides_allow`: an explicit command deny makes the command denied.
- `deny_tag_overrides_allow`: if a command carries a tag in `denyTags`, the
  command is denied regardless of allow decisions.
- `command_tag_witness`: non-vacuous executable witness using `Cryptography`
  and `Encoding` tags; `openssl` (tagged `Cryptography`) is denied by a
  `Cryptography` deny tag and allowed when `denyTags` is empty, a mixed
  `Encoding`/`Cryptography` command is denied, and `base64` (tagged
  `Encoding`) is allowed under the tag-deny policy.
- `invalid_syntax_denied`: an invalid-syntax script is denied unconditionally.
- `pipeline_allowed_implies_every_command_allowed` and
  `validated_pipeline_commands_allowed`: every command in a permitted pipeline
  is allowed.
- `multi_command_pipeline_requires_allow_pipe`: a multi-command pipeline is
  only permitted when `allowPipe` is true.
- `check_allowed_implies`: an allowed script has valid syntax, every command
  permitted, and risk within threshold.
- `risk_above_threshold_denied`: a risk score above the configured threshold
  is denied.
- `risk_at_threshold_permitted`: a risk score exactly at the threshold is
  permitted when syntax and pipeline checks pass.

## Model (`AbaloneProofs/ShellSyntax.lean`)

- `ShellFlavor`: `sh` (plain POSIX shell), `ash`, `bash`, `zsh`, `ksh`, and
  `mksh`.
- `ShellFeature`: `posixFunctions`, `variables`, `conditionals`, `loops`,
  `functionKeyword`, `extendedTest`, `arithmetic`, `processSubstitution`,
  `hereString`, `select`, `coproc`, and `repeat`.
- `ShellFlavor.supportedFeatures` / `ShellFlavor.supports`: support matrix:
  - all flavors support `posixFunctions`, `variables`, `conditionals`, and
    `loops`;
  - `bash`, `zsh`, `ksh`, and `mksh` additionally support `functionKeyword`,
    `extendedTest`, `arithmetic`, `processSubstitution`, `hereString`, `select`,
    and `coproc`;
  - `zsh` additionally supports `repeat`;
  - `sh` and `ash` reject all bash/zsh/ksh/mksh-only extensions, and `bash`,
    `ksh`, and `mksh` reject `repeat`.
- `ShellSyntaxHints`: explicit shell flavor hint with default `sh`.

The Rust `ShellDialect` additionally retains `Dash` (same POSIX base as `sh`)
and the legacy `Fish` variant (non-POSIX base and no bash/zsh/ksh/mksh
extensions). The model's `sh` flavor represents plain POSIX-compatible
shells; integration tests exercise `sh`, `dash`, `ash`, `bash`, `zsh`, `ksh`,
and `mksh` against the Rust matrix.

### Theorems (`AbaloneProofs/ShellSyntax.lean`)

- `all_flavors_support_functions_and_variables`: all modeled flavors support
  POSIX functions and variables.
- `all_flavors_support_conditionals_and_loops`: all modeled flavors support
  conditionals and loops.
- `bash_zsh_support_extensions`: `bash` and `zsh` support the function
  keyword and all listed extensions.
- `ksh_mksh_support_extensions`: `ksh` and `mksh` support the same bash
  extension set as `bash`/`zsh` and reject `repeat`.
- `sh_ash_reject_extensions`: plain `sh` and `ash` reject all
  bash/zsh/ksh/mksh-only extensions.
- `repeat_only_in_zsh`: `repeat` is supported only by `zsh`, including
  rejection by `ksh`/`mksh`.
- `shell_flavor_witness`: concrete `decide` witness across `sh`, `bash`,
  `zsh`, `ash`, `ksh`, and `mksh`, including `ksh`/`mksh` extension and
  `repeat` behavior.
- `default_shell_syntax_hints_flavor_sh`: default shell hint is `sh`.

Every key theorem, both consistency witnesses, the mixed-redirect witness, the
command-tag witness, the flavor-selection witness, the shell matrix witnesses, the SSH remote
witnesses, and the safety-check theorems have `#print axioms` output during the
build.  The development uses no `sorry`, `admit`, custom axioms, or disabled
warnings; executable witnesses depend on no axioms, and other theorems depend
only on Lean's standard `propext`/`Quot.sound`.

## Model (`AbaloneProofs/CanonicalFlow.lean`, issue #7)

This abstract model corresponds to the Rust `CanonicalGraph` and
`CanonicalGraph::project_equivalence` surfaces in
`crates/abalone-intent/src/intent/canonical.rs` and the lowering/projection
fields documented in [`docs/ir-spec.md`](../docs/ir-spec.md).

- `Operation`: `read`, `write`, `modify`, `delete`, `streamTransfer`, `decode`,
  `encode`, and `execute`; `Operation.name` maps to the Cedar operation strings.
  `execute` is reserved for explicit future execution-sink edges and is not
  inferred from decoding/plumbing.
- `EndpointKind`/`Endpoint`: stream/fd, file, network, here-document/here-string,
  command substitution, process-substitution input/output, subshell/brace/
  compound boundaries, closed, and unknown; `unresolved` marks dynamic,
  unresolved, or truncated evidence.
- `AccessMode`: `read`, `write`, `append`, `clobber`, `readWrite`, `duplicate`,
  `close`, `transfer`; `Certainty`: `known`, `possible`, `unresolved`.
- `Provenance`: occurrence identity, exact operator (`>`, `>|`, `>>`, `<`, `<>`,
  `&>`, `&>>`, `2>&`, `2>&-`, `|`, `|&`, `<<`, `<<-`, `<<<`, `$(...)`,
  `<(...)`, `>(...)`, `command`), program, optional delegated program,
  flags/args, raw target, and remote scope. Occurrence identity is retained on
  graph edges but omitted from `CanonicalEdgeFact` equality so repeated
  identical commands still deduplicate reasons.
- `Edge`/`Graph`: operation, endpoints, access mode, append, certainty,
  unresolved flag, provenance, and graph-level `incomplete` flag.
- `ProjectionResult`/`OutputAccess`: semantic equivalence over a connected
  directed path from a file read through transparent `streamTransfer` and
  ordered `decode`/`encode` edges to a file write, retaining input identity,
  transform order, output access semantics (`truncate`/`append`/`readWrite`),
  append, and completeness while erasing output filename, transparent plumbing,
  and exact operator/program spelling.
- Redirect mapping: `<` read, `>` write, `>|` clobber write, `>>` append, `<>` read+
  write, `&>`/`&>>` combined output write, `>&file` combined write preserving
  operator provenance, descriptor duplication/closure modeled as `modify` with
  current-binding snapshots, heredocs/here-strings as typed transfers, and
  `/dev/tcp`/`/dev/udp` as network endpoints. `<>` preserves opposite
  directions: file read (`file→stream`) plus write (`stream→file`), and network
  receive/send transfers (`network→stream` and `stream→network`) with operator
  provenance retained.

### Theorems/witnesses (`AbaloneProofs/CanonicalFlow.lean`)

- `redirect_projection_sound`: every redirect operator's operation/access
  semantics; `<>` yields both read and write, and closure is not a file write.
- `redirect_bidirectional_witness`: file `<>` yields oppositely directed read
  and write edges and network `<> /dev/tcp` yields oppositely directed
  stream-transfer edges with the original `<>` operator preserved.
- `pipe_both_preserves_stderr`: `|` connects stdout→stdin only; `|&` adds
  stderr→stdin. `overridden_pipe_not_fully_known` models possible overridden
  routes.
- `dup_uses_current_binding`, `dup_chained_binding` and `dup_snapshot_immutable`: descriptor
  duplication snapshots the current binding and later rebinding does not alter
  the earlier edge.
- `generic_write_covers_redirect` and `matchesExact_sound` /
  `exact_match_preserves_origin`: generic write matches any redirect write;
  correlated exact matches require operation/operator/program/delegated program
  on the same edge and cannot satisfy crossed independent sets.
- `projection_requires_connected_path`, `projectPath_some_spec`,
  `projection_ignores_output_name`, `projection_ignores_transparent_plumbing`,
  `projection_preserves_transform_order`, and
  `equivalence_preserves_provenance_witnesses`: connected-path boundary,
  output-name/plumbing erasure, transform-order distinction, and retained
  distinct provenance witnesses.
- `unresolved_marks_unknown`/`projectPath_complete_iff`: unresolved or
  non-known endpoints/edges and graph overflow yield incomplete/no fully known
  projections.
- `decode_without_sink_no_execute` and `graphHasExecute_sound`: decode/plumbing
  graphs have no execute operation; an abstract execute sink is separately
  constructible and distinguishable.
- `substitution_endpoints_witness`, `compound_boundary_witness`, and
  `canonical_flow_consistency_witness`: substitution/compound boundary facts
  and a combined executable consistency witness. `#print axioms` is emitted for
  these and all key theorems; no `sorry`, `admit`, or custom axioms are used.

The model is specification-level and does not mechanically prove Rust parsing,
descriptor lowering, graph bounds, Cedar adapter evaluation, or runtime data
flow. Compound branches are not chained; trap/function bodies are not treated
as immediate group output; and no arbitrary stdin→stdout transfer is assumed.
See the Rust correspondence and limitations below.

## Model (`AbaloneProofs/RemainingFeatures.lean`, issues #8/#9/#11/#12/#13)

- Builtin stream model: `BuiltinKind`, `DataSource`, `SemanticEdge`, and
  `builtinEdges` map echo/printf/cat/tee/base64/exec/eval/shell facts to canonical
  operations. `stream_and_decode_do_not_execute` proves stream/plumbing/decode/
  encode facts never infer execution while explicit exec/eval/shell sinks do;
  `base64_projection_equivalence_witness` proves the direct and substitution
  read→decode→write projections agree on input/transforms/completeness while
  retaining distinct program provenance; `same_script_write_then_execute_witness`
  covers a literal write followed by script execution.
- Network request model: `NetRequest`, `NetDirection`, `PayloadCategory`,
  `requestSignature`, `primaryDirection`, `literalUrlLength`,
  `withinLengthCap`, `concreteSignature?`, and `orderedHosts` model normalized
  request facts. `network_request_invariants_witness` covers GET receive/POST
  send, unknown dynamic length absence, boundary caps, no fabricated signature
  for unresolved hosts, and ordered duplicate occurrences;
  `wrapper_signature_equivalence` proves payload/outer spelling-independent
  signatures.
- History state model: `PathState`, `Provenance`, overwrite/append/transfer
  transitions, `historyRelations`, and `HistoryRelation` model prior-state
  overwrite/append/rename retention, untrusted flags, uncertain state, and
  execution/read cross-boundary facts. `history_execution_facts_witness`,
  `overwrite_removes_prior_downloaded_provenance`,
  `append_preserves_prior_downloaded_provenance`,
  `prior_transition_marks_untrusted_prior`, and
  `history_state_transition_invariants` prove provenance replacement/retention
  and untrusted preservation.
- Repetition model: `countOccurrences`, `runFromEnd`/`runEnding`,
  `countIfSupplied`/`runIfSupplied`, and command-unit lists model totals,
  consecutive runs, intervening resets, unknown resets, and omitted/empty
  history boundaries. `runEnding_append_nonmatching`,
  `runEnding_append_matching_first`, `no_history_fields_absent`,
  `repetition_facts_witness`, `unknown_intervening_resets_run`, and
  `explicit_empty_history_still_counts_current` cover recurrence and boundaries.
  `remaining_features_consistency_witness` combines all models.
- Axiom audit: `#print axioms` is emitted for every key theorem/witness. The
  build uses no `sorry`, `admit`, or custom axioms; standard Lean axioms
  (`propext`, `Quot.sound`) appear only where `simp`/`decide` require them.
- Limitations: these are abstract specification models. Rust lowering and Cedar
  adapters are by-definition mappings, not mechanically refined code. The
  network model does not model HTTP wire behavior/DNS/runtime payload content;
  history is symbolic lexical state without cwd/`..`/filesystem/output; and
  builtin options are statically approximated.

## Model (`AbaloneProofs/Hardening.lean`, issues #38–#42)

- Parser malformed partial commands (#38): `CommandShape`, `ScriptToken`,
  `ScriptForm`, `hasLeadingSemicolon`, `hasEmptySemicolonSlot`,
  `hasDanglingBackgroundSemicolon`, `hasUnclosedExtendedTest`,
  `validateTokens`, and `validateScriptForm` model rejection of leading `;`,
  adjacent `; ;`, `cmd & ; cmd`, and unclosed `[[` with or without a trailing
  newline, while accepting trailing single `;`, newline separators, and closed
  extended tests. `malformed_partial_commands_witness`,
  `valid_partial_controls_accepted`, and the four named rejection lemmas are
  checked with `decide`/`simp`.
- Indirect execution evidence (#39): `IndirectRoute`, `IndirectEvidence`,
  `routeEvidence`, `directEvidence`, `WriteMissCategory`, and
  `writeMissEvidenceOK` model conservative unresolved write/read plus unknown
  evidence for dynamic shell text, printf-pipe shell input, source stdin, and
  script paths; shell stdin file redirects (including mixed heredoc/file
  redirects) and awk output command pipes map to the same conservative
  script/awk evidence; unresolved write plus unknown for
  `awk system`; unresolved read plus unknown for `awk getline`; and no
  unresolved evidence for benign direct `ls`. `all_write_miss_categories_have_write_evidence`,
  `indirect_write_miss_categories_witness`, `dynamic_route_evidence_witness`,
  `indirect_read_evidence_witness`, `every_indirect_route_has_policy_evidence`,
  and `benign_ls_no_unresolved_evidence` cover the route matrix.
- Export/declaration environment keys (#40): `EnvDeclaration`,
  `DeclarationKind`, `isValidEnvIdentifier`, `isDynamicEnvName`,
  `declaredKey?`, `exportedEnvKeys`, `lowerDeclaration`, and `lowerExport`
  model valid identifier extraction and invalid/dynamic omission.
  `exported_keys_reach_intent_and_effect`, `declared_key_none_of_invalid`,
  `declared_key_none_of_dynamic`, `declared_key_of_valid_non_dynamic`,
  `export_env_keys_witness`, and
  `export_invalid_and_dynamic_omitted_witness` show keys reach both model
  outputs.
- Alias/unalias dangerous state (#41): `AliasOp`, `AliasEvidence`,
  `aliasEvidence`, `strictAllows`, and `strictAllowsScript` model alias/unalias
  unknown+mutation evidence and strict deny-unknown decisions.
  `alias_unalias_strictly_denied` and `alias_dangerous_state_witness` cover
  alias, unalias, and benign `ls`.
- Proxy/cloud environment policies (#42): `proxyCloudKeys`,
  `keysIntersectProxyCloud`, `EnvironmentObservation`, `envPolicy`, and
  `combinedPolicy` model an env-key deny policy and an env-and-network combined
  policy. `envPolicy_denies_iff`, `combinedPolicy_denies_iff`,
  `non_network_proxy_env_denied_by_env_policy`,
  `network_only_allowed_by_both`, `env_and_network_denied_by_both`, and
  `proxy_cloud_policy_witness` cover the key set and policy conjunction.
- `hardening_consistency_witness` combines executable checks across #38–#42;
  `#print axioms` is emitted for every key theorem/witness with no `sorry`,
  `admit`, or custom axioms.
- Mapping limits: #38 is a token-level validator, not the Rust lexer/parser;
  #39 abstracts evidence labels and route collapse rather than evaluating shell
  content or inner file paths; #40 abstracts declaration LHS identifiers and
  does not model duplicate merging or option parsing; #41 abstracts policy
  denial rather than Cedar evaluation or alias expansion; #42 abstracts exact
  uppercase key intersection and policy decisions rather than Cedar adapters.
  Rust correspondence is by-definition; executable coverage lives in
  `tests/hardening_issues.rs`.

## Model (`AbaloneProofs/SshRemote.lean`)

This abstract model covers SSH inline remote commands such as
`ssh user@prod cat /etc/passwd` and `ssh user@prod 'cat /etc/passwd'`.
Lowering merges the remote command's affected paths, standardized intents, and
network domains into the SSH command intent while keeping SSH transport hosts
separate from remote-command network domains.

- `RemoteStatus`: `parsed`, `parseFailed`, `nestingLimit`, or
  `unresolvedDynamic`; `RemoteStatus.marksUnknown` is false only for `parsed`.
- `RemoteCommand`: inline remote command text, `quoted : Bool`, `status`,
  lowered `intents : List IntentKind` (reusing the standardized `IntentKind`
  from `Invariants.lean`), contributed `paths : List String`, and
  `networkDomains : List String`.
- `SshTransport`: SSH transport intent with `destinationHost`,
  `destinationUser` (abstracting the `user@` prefix), `program` (default `ssh`),
  optional `hostNameOverride`, and pre-existing local SSH behavior (`port`,
  `forwarding`, `logFiles`) plus `transportDomains`.  `SshTransport.remoteHosts`
  returns only the destination host and optional `HostName` override.
- `SshEvidence`: `program`, `remoteHosts`, `remotePaths`, `remoteIntents`,
  `mergedDomains` (transport domains plus remote-command network domains), and
  `unknown`.  `SshTransport.evidence` lowers a transport intent; remote paths
  and intents merge in, `mergedDomains` is the union, and `unknown` is true
  exactly when the remote command status marks unknown.
- `SshPolicy`: parameterized by `blockedHosts`, `protectedPaths`, and
  `blockUnknown` (default true, fail closed).
  - `SshPolicy.hostCondition`: some `remoteHosts` entry is blocked.
  - `SshPolicy.hostPathForbidden`: the exact predicate — `program == "ssh"` AND
    a listed transport host AND a protected remote path.
  - `SshPolicy.forbids`: `hostPathForbidden` or, when `blockUnknown` is true,
    `unknown = true`.
- `LoweredSsh` and `SshTransport.lower`: lowered SSH evidence/intents plus
  unchanged local SSH `port`, `forwarding`, and `logFiles`.
- `IrProgram`: optional SSH transport intent with `evidence?`,
  `hostPathForbidden`, and `forbids` helpers.

### Theorems (`AbaloneProofs/SshRemote.lean`)

- `RemoteStatus.marksUnknown_eq_true_iff`: unknown statuses are exactly the
  non-`parsed` ones.
- `SshPolicy.hostCondition_eq_true_iff` and
  `SshPolicy.hostPathForbidden_eq_true_iff`: exact Boolean characterizations.
- `SshPolicy.hostPathForbidden_sound`: forbidden implies `program == "ssh"`, a
  listed transport host in `remoteHosts`, and a protected path in
  `remotePaths`.
- `SshPolicy.forbids_eq_true_iff`, `SshPolicy.forbids_sound`, and
  `SshPolicy.unknown_fail_closed`: overall decision and fail-closed behavior.
- `SshPolicy.hostCondition_ignores_mergedDomains`,
  `SshPolicy.hostPathForbidden_ignores_mergedDomains`,
  `SshPolicy.remote_domain_does_not_satisfy_host_condition`, and
  `SshPolicy.merged_domain_not_remote_host_not_forbidden`: host-attribution
  separation — remote-command network domains in `mergedDomains` cannot satisfy
  the transport-host condition when absent from `remoteHosts`.
- `evidence_program`, `evidence_remoteHosts` (with an inline remote command),
  `evidence_no_remote_remoteHosts` (empty without one),
  `transport_domains_subset_merged`, `merged_domains_append`,
  `remote_paths_merged`, `remote_intents_merged`, and
  `remote_network_domains_merged`: lowering preserves transport evidence and
  merges remote effects.
- `evidence_unknown_iff`, `parse_failure_unknown`, `nesting_limit_unknown`,
  `unresolved_dynamic_unknown`, `merge_unknown_preserves_transport_evidence`,
  `parse_failure_preserves_transport_evidence`, and
  `nesting_limit_preserves_transport_evidence`: parse failure, nesting limit,
  and unresolved dynamic commands set `unknown = true` while preserving
  transport evidence.
- `SshTransport.lower_preserves_local_ssh_behavior` and
  `SshTransport.lower_intents_eq_remoteIntents`: lowering preserves local SSH
  behavior and exposes merged remote intents.
- `IrProgram.hostPathForbidden_sound`, `IrProgram.forbids_sound`, and
  `IrProgram.without_transport_not_forbidden`: program-level soundness and
  non-SSH behavior.
- Executable `decide` witnesses:
  - `ssh_unquoted_remote_witness` / `ssh_quoted_remote_witness`:
    `ssh user@prod cat /etc/passwd` and its quoted form are forbidden for
    `blockedHosts = ["prod", "staging"]` and `protectedPaths = ["/etc/passwd"]`.
  - `ssh_listed_host_unrelated_path_witness`: listed host with `/etc/hosts` is
    not forbidden.
  - `ssh_unlisted_host_witness`: unlisted host `dev` reading `/etc/passwd` is
    not forbidden.
  - `ssh_no_remote_command_witness`: `ssh user@prod` with no remote command has
    empty `remoteHosts` and is not forbidden.
  - `ssh_remote_domain_attribution_witness`:
    `ssh dev "curl prod && cat /etc/passwd"` has `"prod"` in `mergedDomains`
    and `remoteHosts = ["dev"]`, so blocking host `prod` does not forbid it.
  - `ssh_hostname_override_witness`: a `HostName` override adds a second
    transport host.
  - `ssh_parse_failure_witness`, `ssh_nesting_limit_witness`, and
    `ssh_unresolved_dynamic_witness`: fail-closed `unknown = true` cases.
  - `ssh_local_behavior_witness`: local port/forwarding/log-file behavior and
    transport domains are preserved.
  - `ssh_consistency_witness`: combined accept/reject/boundary/fail-closed
    witness.

## Model (`AbaloneProofs/DecisionReasons.lean`, issue #10)

- `ReasonCode`: generated reason codes `executeForbid`,
  `executeNoMatchingPermit`, `executeEvaluationDiagnostic`,
  `riskThresholdExceeded`, `syntaxForbid`, `syntaxNoMatchingPermit`, and
  `syntaxEvaluationDiagnostic`, with deterministic Rust-style `.code` strings,
  five `ReasonCategory` classifications, and a canonical `.rank` ordering.
  The current Rust `cedar_deny` rule covers both explicit forbid and missing
  permit; the structured model separates the missing-permit code/category while
  preserving the Rust rule mapping.
- `DecisionFacts`: structured facts for a failing check: optional `program` and
  `delegatedProgram`, standardized `intents`, command `tags`, string `effects`,
  `targets`, optional canonical-edge facts (`canonicalEdges`, including
  operator/program/delegated/flags/args/raw target/access/append/unresolved/
  certainty/remote) and provenance facts (`provenance`), supporting
  `unknownEvidence`, optional risk score/threshold facts, and an optional
  evaluation diagnostic.  `forCommand` derives command facts from
  `CommandIntent`; the Rust adapter populates canonical fields for execute
  reasons from `IntentProgram.canonical` while occurrence/command indices are
  excluded from fact equality for repeated-command deduplication.
- `AuthorAnnotations`: Cedar author explanation annotations (`@reason`,
  `@explanation`, `@advice`) with ordered `.texts`; `AuthorAnnotations` are
  stored separately from generated fields and deterministically determined
  policy IDs.
- `PolicyRule`, `CedarDecision`, and `cedarDecision`: abstract Cedar rules with
  deterministic `policyId`, effect, match predicate, and author annotations.
  Deny overrides allow, and evaluation diagnostics fail closed even alongside a
  matching permit.
- `DecisionReason`: generated `code`, structured `facts`, a `summary` derived
  only from code and facts, deterministically determined `matchedPolicyIds`, and
  separate `annotations`.  `attachAnnotations` preserves the annotation-free
  `core` (code, facts, summary, matched policy IDs).
- `DecisionResult`, `DecisionOutcome` (`Except AnalysisError DecisionResult`),
  and `mkDecisionResult`: shared result shape where `allowed` is true exactly
  when normalized reasons are empty; parser/API/schema errors remain
  `AnalysisError` values outside the reason model.
- `normalizeReasons`: stable insertion sort by generated-code rank followed by
  order-preserving deduplication; `evaluateCommand`, `evaluateSyntax`,
  `evaluateRisk`, and `evaluateScript` produce per-command and overall results.
  `evaluateScript` aggregates syntax reasons, per-command reasons in script
  order, and risk reasons, then deterministically sorts and deduplicates.

### Theorems (`AbaloneProofs/DecisionReasons.lean`)

- `decision_result_denial_has_reason` and
  `decision_result_allowed_has_no_reasons`: every denial decision satisfying the
  result invariant has at least one reason, and allowed decisions have none;
  `mkDecisionResult_invariant` establishes the invariant for constructed
  results and `evaluateScript_overall_invariant`/`evaluateCommand_invariant`/
  `evaluateSyntax_invariant`/`evaluateRisk_invariant` establish it per surface.
- `execute_reason_corresponds`, `syntax_reason_corresponds`, and
  `risk_reason_corresponds`: every generated reason code corresponds to the
  actual failing check (Cedar forbid, missing permit, evaluation diagnostic,
  risk threshold, or syntax policy denial).
- `executeReasons_eq_nil_iff_permit`, `syntaxReasons_eq_nil_iff_allowed`,
  `riskReasons_eq_nil_iff_allowed`, and `evaluateScript_overall_allowed_iff`:
  reason absence matches the check outcome and overall permission equals
  syntax, every per-command, and risk permission.
- `annotations_preserve_generated_reason_core`,
  `attachAnnotations_preserves_code`/`facts`/`summary`/`matchedPolicyIds`, and
  `matched_policy_ids_annotation_independent`: author annotations never erase or
  replace generated codes, facts, summaries, or policy IDs; matched policy IDs
  are determined from rule IDs/matching independently of annotations.
- `unknown_evidence_permit_has_no_reason` and
  `policy_forbid_unknown_has_forbid_reason`: unknown evidence is a supporting
  fact; it produces no reason under a permit and is denied only by a separately
  matched policy forbid, producing a Cedar forbid reason with matched policy ID.
- `normalizeReasons_nodup`, `normalizeReasons_ordered`,
  `normalizeReasons_mem`, and `normalizeReasons_eq_nil_iff`: deterministic
  ordering, deduplication, and membership preservation for collected reasons.
- `decisionOutcome_error_is_error`, `error_outcome_has_no_reasons`, and
  `decisionOutcome_none_is_wellFormed_decision`: parser/API errors stay outside
  the structured reason model.
- Executable `decide` witnesses: `forbid_with_annotations_witness`,
  `forbid_without_annotations_witness`, `no_matching_permit_witness`,
  `cedar_evaluation_diagnostic_witness`, `risk_threshold_witness`,
  `syntax_policy_violation_witness`, `unknown_evidence_witness`,
  `multiple_reasons_deterministic_order_witness`,
  `duplicate_reason_dedup_witness`, `per_command_vs_overall_witness`,
  `allowed_script_witness`, `parser_api_error_outside_reasons_witness`, and
  `decision_reasons_consistency_witness`.  `all_reason_codes_complete` lists the
  full canonical code set.

## Executable property tests

`tests/property_policy.rs` adds deterministic, seeded property tests that check
the Rust adapters against the invariants proved here.  They use an in-tree
SplitMix64 generator (no external property-testing dependency) and print the
seed, case index, and generated input on failure; they run as part of
`cargo test --workspace` (or `cargo test --test property_policy`).

| Rust property test | Lean rules/theorems exercised |
| --- | --- |
| `property_check_and_evaluate_agree_on_generated_decisions` | `DecisionReasons.evaluateScript_overall_invariant`, `evaluateScript_overall_allowed_iff`, `evaluateScript_overall_denied_has_reason`, `normalizeReasons_mem`/`nodup`/`ordered`, `evaluateCommand_invariant`, `evaluateSyntax_invariant` |
| `property_reason_normalization_matches_lean_laws` | `DecisionReason.mkReason_code`/`facts`/`summary`, `normalizeReasons_*`, `attachAnnotations_preserves_*` |
| `property_forbid_and_annotations_preserve_generated_reason_core` | `Invariants.deny_overrides_allow`, `matched_policy_ids_annotation_independent`, `forbid_with_annotations_witness`, `forbid_without_annotations_witness` |
| `property_multiple_rules_and_annotations_are_deterministic` | `DecisionReasons.policyIdsOf`, `annotationList`, `cedarDecision_*`, `annotations_preserve_generated_reason_core` |
| `property_syntax_policy_reasons_match_shell_features` | `DecisionReasons.syntaxAllowed`, `syntaxReasons_eq_nil_iff_allowed`, `syntax_reason_corresponds`, `evaluateSyntax_invariant`, `Invariants.invalid_syntax_denied` |
| `property_execute_context_fields_match_lowered_command_facts` | `DecisionReasons.execute_reason_corresponds`, `evaluateCommand_invariant`, `Invariants.check_allowed_implies`, `commandAllowed_implies_*` |
| `property_risk_threshold_boundary_and_fact_invariants` | `DecisionReasons.riskAllowed`, `riskReasons_eq_nil_iff_allowed`, `risk_reason_corresponds`, `Invariants.risk_above_threshold_denied`, `risk_at_threshold_permitted` |
| `property_diagnostics_and_errors_remain_outside_reason_model` | `DecisionReasons.cedarDecision_evaluationError_iff`, `syntax_diagnostic_reason`, `decisionOutcome_error_is_error`, `error_outcome_has_no_reasons`, `cedar_evaluation_diagnostic_witness` |
| `property_ssh_remote_command_policy_matches_confirmed_facts` | `SshRemote.SshPolicy.forbids_sound`, `hostPathForbidden_sound`, `evidence_unknown_iff`, `unknown_fail_closed`, `hostCondition_ignores_mergedDomains`, `merged_domain_not_remote_host_not_forbidden` |
| `property_validator_convenience_methods_agree_with_facade` | `DecisionReasons.evaluateCommand_invariant`, `evaluateSyntax_invariant`, `evaluateScript_overall_invariant` (adapter consistency) |
| `property_schema_and_entity_builder_surfaces_stay_cedar_spec_errors_or_decisions` | `DecisionReasons.decisionOutcome_error_is_error`, `error_outcome_has_no_reasons` (pre-decision errors stay errors) |
| `property_dns_target_facts_preserve_dns_specific_classification` | `Invariants.dns_resolve_target_kind_sound`, `dns_resolve_only_domain_or_ip_targets`, `dns_resolve_targets_valid_ignores_raw_network_targets` |
| `property_canonical_graph_invariants_match_lean_canonical_flow` | `CanonicalFlow.redirect_projection_sound`, `redirect_bidirectional_witness`, `pipe_both_preserves_stderr`, `generic_write_covers_redirect`, `matchesExact_sound`, `projection_requires_connected_path`, `unresolved_marks_unknown` (via graph/view/fact determinism and correlated Cedar policy-context agreement) |
| `property_canonical_budget_overflow_is_policy_visible_unknown` | Rust adapter fail-closed overflow contract for `CanonicalFlow` bounds (graph/pipeline budget overflow, `canonical_incomplete`, and `Effect::Unknown`; budgets are intentionally outside the abstract Lean model) |

These are sampled empirical checks, not a refinement proof: passing them shows
the tested Rust paths agree with the stated invariants for the generated cases,
while the Lean proofs remain the exhaustive statements over their abstract
models.  Generator coverage and adapter differences (such as summary redaction
and structured syntax facts) remain as noted below.

## Assumptions and limitations

- Cedar policies are abstracted to static command/intent/tag/pipe allow-deny
  rules and a risk threshold; arbitrary Cedar policy expressions, entities,
  schemas, effects, paths, ports, network runtime context, and the full
  catalog command table are outside these models.  Command tags are modeled as
  a `List CommandTag` per intent; one tag in `Policy.denyTags` is sufficient to
  deny, matching deny-overrides-allow.
- Syntax validity is an abstract Boolean gate covering parser acceptance and
  Cedar syntax-policy denial; the safety-check model does not formalize shell
  parsing.  `ShellSyntax.lean` models only the flavor/feature support matrix,
  not grammar productions or the full syntax AST.
- The risk score is an abstract `0..=99` value; command-specific scoring
  heuristics are not formalized.
- Standardized intents are modeled as `List IntentKind`; the model assumes
  cataloged commands are lowered to well-formed nonempty intent lists and
  that candidate catalog entries carry concrete flavor metadata.  Flavor
  selection deterministically uses the candidate list and preference order;
  it does not model dynamic environment probing.
- The model separates raw command-level `networkTargets` (corresponding to
  merged command network targets/effects, which may include targets from
  redirects or other intents) from DNS-specific `dnsTargets` (corresponding
  to a `DnsResolve` intent's domains and IP addresses).  The Rust lowering
  that populates these fields is outside the formal model.
- The SSH remote-command model is abstract: it does not formalize SSH config
  alias resolution, shell quoting/parsing of the remote command, or nested
  `ssh` inventory beyond the abstract `RemoteStatus` values.  `remoteHosts` is
  assumed to contain the resolved SSH transport hosts (destination host and
  optional `HostName` override) and never remote-command network domains;
  `mergedDomains` is assumed to be the union of transport and remote-command
  network domains.  Mapping to Rust lowering is by definition mapping, not
  mechanically extracted or verified end-to-end.
- The decision-reason model abstracts Cedar rules as deterministic
  match predicates over `DecisionFacts`; it does not formalize Cedar expression
  evaluation, schema/entity loading, policy compilation, or the Rust adapters
  that populate structured facts, canonical edges, or provenance.  The
  existing `Invariants.lean` static `Policy`/`commandAllowed`/`checkScript`
  model remains the source of command allow rules; `DecisionReasons.lean`
  models the reason-generation contract and its matching/annotation boundary.
  Structured facts are extensible (`canonicalEdges`, `provenance` are optional
  and default absent in syntax/risk/graph-free fact construction; the Rust
  adapter populates them for execute reasons), and summaries are derived from
  code plus facts rather than author text.  The Rust adapter additionally
  populates structured syntax
  facts (`DecisionFacts.syntax`, covering dialect/statement count/feature
  flags) for syntax-policy reasons, sanitizes/redacts executable or program
  labels, and omits raw Cedar diagnostic text from generated summaries while
  retaining raw diagnostic and target values in `DecisionFacts`.  Those
  syntax-fact and summary-redaction extensions are Rust adapter requirements
  not enforced by this abstract model, whose `buildSummary` appends a
  diagnostic verbatim; credential redaction of fact/summary rendering remains
  outside the formal model.

- `CanonicalFlow.lean` is an abstract operator/dataflow model; Rust lowering
  and policy context mapping are by definition, not mechanically extracted or
  refinement-verified. It does not model shell grammar/quoting, runtime values,
  filesystem/cwd resolution, byte-for-byte equivalence, compound branch control
  flow, trap/function immediacy, descriptor binding generations, or
  command-specific transformations/execution sinks (#8/#9). Rust graph and
  per-view fact/provenance/record and aggregate 64 MiB view materialization
  budgets (including independently retained reason copies) with content-interned
  compact correlated records, semantic hash-indexed dedup-before-budget
  provenance, cached stream adjacency behind encapsulated topology accessors,
  and exposed-path capture ownership (including all synthetic trap carriers,
  filtered pipeline/canonical-operation carriers (full capture exposure,
  indexed-ancestor awareness, pending enclosing owners, non-executing
  descriptions, legacy carrier preference and shared-aware membership indexes),
  deferred handler-loop occurrences, implicit `<implicit>` delete/write
  operations, static-word/pending/owner-scoped dynamic descriptor `Unknown`,
  captured-stream alias/compound/pipe-both overwrite checks (including group
  final-binding composition recorded before bodies, inherited nonstandard
  descriptors, file-route bindings, duplication chains and closed standard
  descriptors across eligible scopes, closed-binding connector omission,
  separate group input/here/file/read-write/combined route exposure with
  distinct combined destinations, rebound descriptor slots, trap-before-`|&`
  redirects, pre-body `|&` overwrites, pipeline-installed stage descriptors and certainty state,
  indexed-compound shared pipe visibility, provenance-scoped group redirects,
  pipe/capture-restricted exposure-edge indexing separate from descriptor
  scans, endpoint-level stderr capture exposure, normalized numbered redirect
  prefixes, operator-independent canonical operation/target records, retained
  projection-byte/search-history bounds, direction-aware deterministic
  connector emission, process-substitution redirect connectivity, and
  file-open-gated Lean network classification with
  combined `>&` descriptor eligibility/resolution and typed
  here-string/TCP/UDP witnesses while preserving provenance spelling), cached
  occurrence/provenance/match identity hashing, projection edge-visit bounds,
  builtin-risk synthetic carriers, combined-output stream links and `|&`
  superseded active opens) under compound boundaries, canonical
  target-cap truncation, compound overflow before allocation, pipeline
  connector overflow `Unknown` emission, trap stage-boundary reuse without
  carrier-index ancestry import or listing-provenance loss, active redirect-open
  tracking (preserving modifications/snapshots/command-origin endpoints, move
  source closes and existing ordinary self-duplication), boundary/child/
  owner-only membership, pipeline-stage substitution/group exposure and `|&`
  stderr consumption, SSH scope merging, projection search exhaustion
  reporting, and Cedar record projection are adapter requirements checked by
  deterministic tests in `tests/canonical_flow.rs` and the
  `property_canonical_graph_invariants_match_lean_canonical_flow` /
  `property_canonical_budget_overflow_is_policy_visible_unknown` properties.
- Mapping paths for decision reasons are the retained Rust surfaces:
  `src/lib.rs` (`CheckResult`, `CommandEvaluation`, `ScriptEvaluation`,
  `evaluate_with_hints`, risk-threshold `ValidationViolation`),
  `crates/abalone-policy/src/error.rs` (`ValidationViolation`), and
  `crates/abalone-policy/src/cedar_engine.rs` (`cedar_deny`,
  `cedar_evaluation`, `cedar_syntax_deny`, `cedar_syntax_evaluation`,
  policy feedback and annotations).  These correspondences are specification
  mappings, not mechanically established implementation equivalence.
- Mapping paths in the retained source are:
  `src/lib.rs`,
  `crates/abalone-intent/src/intent/` (standardized intents, verbs, network
  semantics, hints, `IntentProgram`, and `canonical.rs` canonical graph),
  `crates/abalone-intent/src/network/` (network target and port analysis),
  `crates/abalone-intent/src/catalog/{mod.rs,specs/,sources/}` (catalog
  candidate entries, sources, and flavor lookup),
  `crates/abalone-policy/src/cedar_engine.rs` (Cedar action checks),
  `crates/abalone-scorer/src/lib.rs` (risk scoring),
  `crates/abalone-syntax/src/parser.rs` and
  `crates/abalone-syntax/src/ir.rs` (Layer 1 shell flavor/syntax).
  These correspondences are by definition mapping, not mechanically extracted
  or verified end-to-end against the Rust code.

- Property tests in `tests/property_policy.rs` sample scripts, policies, and
  lowered facts; they do not exhaustively enumerate shell grammar or Cedar
  semantics, and passing them is not a substitute for the Lean proofs or for
  code review of adapter changes.

## Building

From `lean/` using the repository's pinned Lean 4.14.0 toolchain:

```sh
/home/erik/.elan/toolchains/leanprover--lean4---v4.14.0/bin/lake build
```

The `lean-toolchain` file pins `leanprover/lean:v4.14.0`.  If available, the
Lean check can also be run with:

```sh
forge-check lean -- lean/AbaloneProofs/Invariants.lean
```

The shell syntax model is checked with:

```sh
forge-check lean -- lean/AbaloneProofs/ShellSyntax.lean
```

The SSH remote-command model is checked with:

```sh
forge-check lean -- lean/AbaloneProofs/SshRemote.lean
```

All affected proof modules can be checked together with:

```sh
forge-check lean -- lean/AbaloneProofs/Invariants.lean \
  lean/AbaloneProofs/ShellSyntax.lean lean/AbaloneProofs/SshRemote.lean \
  lean/AbaloneProofs/DecisionReasons.lean lean/AbaloneProofs/CanonicalFlow.lean \
  lean/AbaloneProofs/RemainingFeatures.lean lean/AbaloneProofs/Hardening.lean
```
