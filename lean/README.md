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
- `AbaloneProofs/Complexity.lean`: bounded syntax count-charge component of
  DangerousComposition, presence preservation, and countwise monotonicity.
- `AbaloneProofs/RiskAxes.lean`: five bounded axes, exact saturating union,
  monotonicity, rounding/order/threshold rules, applied-point accounting, and
  the added static evidence axis/weight table.
- `AbaloneProofs.lean`: library root importing all nine modules.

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

## Models (`AbaloneProofs/RiskAxes.lean`, `AbaloneProofs/Complexity.lean`)

### Five-axis public API and exact headline

The Rust mapping is `RiskAxis`, `RiskAxes`, `RiskScore`, `RiskFactor`, and
`RiskEvidence` in `crates/abalone-scorer/src/`, re-exported by the facade.
`RiskAxis::ALL` and `RiskAxes::iter()` use this stable, radar-ready order:
`Damage`, `Disclosure`, `Uncertainty`, `TargetSensitivity`,
`DangerousComposition`. Their `as_str()` names are `damage`, `disclosure`,
`uncertainty`, `target_sensitivity`, and `dangerous_composition`.
Lean's `Axis`, `allAxes`, `Axis.asString`, and `Scores.get` model that order
and lookup; each `AxisScore` is `Fin 100`. Rust `RiskAxes::new([u8; 5])`
clamps inputs to 99; the Lean model begins with already-bounded inputs.

For axes `a₁` through `a₅`, both the model and `RiskAxes::overall_score()`
specify exactly:

```text
99 - ((99-a₁)*(99-a₂)*(99-a₃)*(99-a₄)*(99-a₅)) / 99^4
```

The division is integer floor division, performed **once** after the full
product. Thus the result is the ceiling of the real-valued saturating union,
with no intermediate rounding. Rust uses `u64`; `99^5 = 9,509,900,499` fits.
The axes and headline are ordinal heuristic scores, **not probabilities**.
There is no additive overall baseline or max-axis fallback.
`RiskScore::score()` remains the headline; `axes()` and `axis_score(axis)`
expose the separate dimensions. Existing level/factor access remains.

Rust first caps each command's five subtotals, then takes the maximum
command subtotal **independently per axis** (first command wins a tie).
All observations remain visible, but only the winning command's factors
receive applied points for that axis. Program syntax/complexity then adds
to DangerousComposition; the highest recognized target surcharge adds once
to TargetSensitivity. Each addition receives only the remaining capacity.
`RiskFactor` retains category, observed `points`, and reason and adds `axis`,
`applied_points`, and `evidence`. Applied points sum to each final axis;
zero explicitly means an observation did not alter the winning/capped axis.
Evidence identifies a command, effect, redirect, syntax, or canonical graph;
command/effect/redirect indices refer to the retained `IntentProgram`.
The accounting theorem models the cap arithmetic, not a refinement proof of
Rust's winner selection or evidence-index construction.

Base profile routing uses Disclosure for reads and network send/receive/DNS/
listen, Uncertainty for arbitrary/external execution, and Damage for other
primary intent kinds (an intrinsic-impact baseline, not proof of actual harm).
Dangerous flags follow their base axis; delete/privilege/write-redirect
contributions use Damage, variable/arbitrary-execution contributions use
Uncertainty, command substitution uses DangerousComposition, and network/
port binding use Disclosure. Known syntax is not itself uncertainty.

### Static evidence table and recognition boundary

`NewEvidence.axis` and `.points` specify the added weight table:

| Evidence | Axis | Points |
| --- | --- | --- |
| First unknown effect per command | Uncertainty | 15 |
| Incomplete canonical graph, once globally | Uncertainty | 20 |
| Unusual device | TargetSensitivity | 15 |
| Descriptor/network/stdin/stdout/stderr pseudo-device | TargetSensitivity | 20 |
| Credential-path classification | TargetSensitivity | 35 |
| Repository metadata | TargetSensitivity | 20 |
| System configuration/boot path | TargetSensitivity | 25 |
| Absolute filesystem root | TargetSensitivity | 35 |

Only the highest target classification from actual file effects and redirects
is charged. `/dev/null` is exempt. Credential classifications cover a `.ssh`,
`.aws`, `.kube`, or `.gnupg` component, `.env`/`.env.*` basenames, and absolute
`/etc/shadow` or `/etc/gshadow`; `.git` components identify repository metadata.
Absolute `/etc` and `/boot` identify system locations. Components ignore
repeated slashes and `.`; parent traversal conservatively retains sensitivity.
No filesystem/symlink lookup or arbitrary output-argument scan is performed;
explanations do not expose raw paths/secrets. These are bounded static
classifications, **not arbitrary secret detection or graph exfiltration
detection**. Device and sensitive-path recognition and maximum selection are
Rust adapter behavior, not mechanically proved by this evidence-weight model.

### DangerousComposition syntax count-charge component

`Complexity.lean` specifies only the count-charge component in
`crates/abalone-scorer/src/complexity.rs`. Its `Counts` correspond to
`ShellComplexity` on `IntentProgram`, populated once at top-level lowering by
the syntax-only collector in `crates/abalone-intent/src/intent/complexity.rs`.
The modeled `commands` count is the effective maximum of syntax commands and
lowered intents, preserving the conservative semantic-carrier count.

Each charge is `min (count * weight) cap`. Natural subtraction saturates at
zero. The exact modeled contributions are:

| Counter | Charged count | Weight | Contribution cap |
| --- | --- | --- | --- |
| `commands` | `commands - 1` | 3 | 30 |
| `pipes` | `pipes - 1` | 3 | 12 |
| `redirects` | all redirects | 3 | 15 |
| `advancedRedirects` | advanced redirects, additionally | 5 | 15 |
| `expansions` | all counted expansions | 2 | 12 |
| `substitutions` | all counted substitutions | 5 | 20 |
| `controlFlow` | all counted control-flow constructs | 4 | 20 |
| `maxNesting` | `maxNesting - 1` | 4 | 16 |

`component presence counts` caps the supplied DangerousComposition presence
contributions plus `commandCharge` and `syntaxCharge` at 99. The existing
first-pipe presence charge belongs to that same axis; the table charges only
additional pipes. This is **not** the overall score and takes no Damage,
Disclosure, Uncertainty, or target/device baseline.

### Theorem and witness mapping

- `RiskAxes.overall_bounds`, `axis_capped`, and `axis_le_overall` establish
  `0..=99` bounds and domination of every input axis.
- `residualProduct_antitone` and `overall_monotone` prove axiswise
  monotonicity. `singleton_exact` preserves any lone active axis exactly;
  `zero_axis_neutral` cancels a zero axis without intermediate rounding, and
  `full_axis_forces_full` proves any 99 axis forces headline 99.
- `overall_eq_of_residualProduct_eq` expresses general residual-product
  order independence; `swap_damage_disclosure` and `rotate_axes` prove
  nontrivial symbolic permutations, with a nonzero `permutation_witness`.
- `appliedContribution_accounting` and `appliedTotal_accounting` prove
  remaining-cap accounting; `appliedTotal_from_zero` identifies the final
  axis with the sum of its applied contributions. `capped_observations_apply_zero`
  permits observations to remain visible without inflating a capped axis.
- `allowed_iff_within_threshold`, `at_threshold_allowed`, and
  `above_threshold_denied` specify the inclusive risk gate. Trust/permission
  policy remains a separate Cedar decision; a passing risk gate never
  overrides policy denial.
- Executable `decide` witnesses cover `[60,40,0,0,0] → 76` (above max 60),
  five 40s → 92, a lone 2 → 2, zero → zero, `[1,1,0,0,0] → 2`,
  five 99s → 99, acceptance/rejection at one threshold, cap accounting, and
  every new evidence axis/weight pair. Fixed axis order is also witnessed.
- In `Complexity`, `charge_capped`, `commandCharge_capped`, and
  `component_capped` prove bounds. `component_preserves_presence` and
  `simple_command_preserves_presence` preserve this axis's supplied presence,
  not a cross-axis scalar baseline. `Counts.Le`, `charge_monotone`,
  `commandCharge_monotone`, `syntaxCharge_monotone`, `component_monotone`,
  and `component_countwise_monotone` establish countwise monotonicity.
  Count-charge witnesses retain the existing weights and saturation cases.
- Key results and executable witnesses have `#print axioms` declarations.
  No parser, target recognizer, base catalog routing, or Rust refinement proof
  is claimed.

The Rust correspondence is exercised by
[`tests/five_axis_scoring.rs`](../tests/five_axis_scoring.rs),
[`tests/complexity_scoring.rs`](../tests/complexity_scoring.rs), and scoring
rows in [`tests/regressions.rs`](../tests/regressions.rs); these tests are
adapter evidence, not a refinement proof. Long-term evidence-aware
deduplication, diminishing returns, and calibrated interactions are tracked
separately in [issue #44](https://github.com/enosar/abalone/issues/44),
**not implemented** by this saturating model.

### Collection boundary

The Rust collector traverses parsed shell syntax without executing analyzed
strings. The formal `Counts` use unbounded naturals; Rust stores each counter
capped at 99 before multiplication, which is beyond the saturation point of
every modeled contribution. No source-length or literal punctuation charge
is modeled. The mapping from the Rust syntax tree into these counters is not
mechanically proved.

Raw heredoc body text does not expose additional parsed expansion/substitution
nodes to this pass. Likewise, shell/interpreter payload source supplied as
arguments or other literal text is not recursively parsed by the new
complexity collector; existing semantic lowering of embedded interpreter
payloads is separate. These limits mean the model proves scoring properties
of supplied counts, not exhaustive discovery of complexity in raw heredocs
or embedded source, nor runtime shell behavior.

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
- The main safety-check model keeps risk abstract as `0..=99`.
  `RiskAxes.lean` specifies five-axis arithmetic, static evidence weights,
  and cap accounting; `Complexity.lean` specifies the DangerousComposition
  count-charge component. Parser collection, target recognition, winner
  selection/evidence linkage, base catalog routing, and Rust refinement
  remain outside the mechanically proved model.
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
  lean/AbaloneProofs/RemainingFeatures.lean lean/AbaloneProofs/Hardening.lean \
  lean/AbaloneProofs/Complexity.lean lean/AbaloneProofs/RiskAxes.lean
```
