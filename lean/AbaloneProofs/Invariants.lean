/-!
# Abalone Safety-Check Model (Lean 4)

This module deterministically specifies the retained static safety-check
pipeline of `abalone` plus the standardized Layer 2 intent and environment
flavor models:

`parse_script` -> `lower_to_intent` -> `score_intent_program` -> Cedar
validation of the syntax action and each execute action, plus the optional
maximum risk threshold.  `Abalone::check` allows a script exactly when the
combined check has no violations.

The specification is deliberately abstract: Cedar policies are represented by
an explicit allow/deny command list, an allowed intent-kind set, a pipe
permission, and a risk threshold.  This is the static decision model, not the
removed command generation or execution stack.
-/

namespace AbaloneProofs

/-- Risk score in the inclusive range `0..=99`, matching `RiskScore::score()`. -/
abbrev RiskScore := Fin 100

namespace RiskScore

/-- Construct a risk score from a natural number proved to be at most `99`. -/
def ofNat (score : Nat) (h : score ≤ 99) : RiskScore :=
  ⟨score, Nat.lt_succ_of_le h⟩

end RiskScore

/-! ## Standardized Layer 2 intents and network semantics -/

/-- Standardized Layer 2 intent verbs. -/
inductive IntentVerb where
  | read
  | write
  | modify
  | delete
  | send
  | receive
  | resolve
  | listen
  | execute
  | signal
  | elevate
  | inspect
  | output
  | check
  | assign
  deriving Repr, DecidableEq

/-- Network operations carried by standardized intents. -/
inductive NetworkOperation where
  | send
  | receive
  | resolve
  | listen
  deriving Repr, DecidableEq

/--
Raw network target classification.  `url` and `host` are valid raw target
kinds, while DNS resolution accepts only domain and IP-address targets.
-/
inductive NetworkTargetKind where
  | domain
  | ipAddress
  | url
  | host
  deriving Repr, DecidableEq

/-- A network target with its raw classification and textual value. -/
structure NetworkTarget where
  kind : NetworkTargetKind
  value : String
  deriving Repr, DecidableEq

/-- Semantic command intent kinds lowered from syntax IR, matching `IntentKind`. -/
inductive IntentKind where
  | readFiles
  | writeFiles
  | modifyFiles
  | deleteFiles
  | networkSend
  | networkReceive
  | dnsResolve
  | networkListen
  | processControl
  | privilegeEscalation
  | arbitraryExec
  | systemInspect
  | textOutput
  | controlFlowCheck
  | variableAssignment
  | externalCommand
  deriving Repr, DecidableEq

/-- Deterministic standardized verb for every intent kind. -/
def intentVerb : IntentKind -> IntentVerb
  | .readFiles => .read
  | .writeFiles => .write
  | .modifyFiles => .modify
  | .deleteFiles => .delete
  | .networkSend => .send
  | .networkReceive => .receive
  | .dnsResolve => .resolve
  | .networkListen => .listen
  | .processControl => .signal
  | .privilegeEscalation => .elevate
  | .arbitraryExec => .execute
  | .systemInspect => .inspect
  | .textOutput => .output
  | .controlFlowCheck => .check
  | .variableAssignment => .assign
  | .externalCommand => .execute

/-- Network operations carried by each intent kind. -/
def networkOperations : IntentKind -> List NetworkOperation
  | .networkSend => [.send]
  | .networkReceive => [.receive]
  | .dnsResolve => [.resolve]
  | .networkListen => [.listen]
  | _ => []

/-- Whether a raw target kind is acceptable for a DNS resolve intent. -/
def NetworkTargetKind.isDnsResolveTarget : NetworkTargetKind -> Bool
  | .domain => true
  | .ipAddress => true
  | .url => false
  | .host => false

/-- Whether a network target is acceptable for a DNS resolve intent. -/
def NetworkTarget.isDnsResolveTarget (target : NetworkTarget) : Bool :=
  target.kind.isDnsResolveTarget

/-- Standardized command tags mirroring the Rust command-tag names. -/
inductive CommandTag where
  | FileOperations
  | Filesystem
  | TextProcessing
  | ArchivesCompression
  | Encoding
  | Cryptography
  | Hashing
  | Parsers
  | Development
  | ProgrammingLanguages
  | ProgrammingLanguageShells
  | BuildTools
  | PackageManagement
  | VersionControl
  | Utilities
  | ShellBuiltins
  | Network
  | Dns
  | RemoteAccess
  | Transfers
  | Http
  | Security
  | Secrets
  | Containers
  | Orchestration
  | CloudIac
  | Deployment
  | Virtualization
  | ProcessManagement
  | SystemAdministration
  | Monitoring
  deriving Repr, DecidableEq

/-- Snake-case tag names matching the Rust command-tag string mapping. -/
def CommandTag.asString : CommandTag -> String
  | .FileOperations => "file_operations"
  | .Filesystem => "filesystem"
  | .TextProcessing => "text_processing"
  | .ArchivesCompression => "archives_compression"
  | .Encoding => "encoding"
  | .Cryptography => "cryptography"
  | .Hashing => "hashing"
  | .Parsers => "parsers"
  | .Development => "development"
  | .ProgrammingLanguages => "programming_languages"
  | .ProgrammingLanguageShells => "programming_language_shells"
  | .BuildTools => "build_tools"
  | .PackageManagement => "package_management"
  | .VersionControl => "version_control"
  | .Utilities => "utilities"
  | .ShellBuiltins => "shell_builtins"
  | .Network => "network"
  | .Dns => "dns"
  | .RemoteAccess => "remote_access"
  | .Transfers => "transfers"
  | .Http => "http"
  | .Security => "security"
  | .Secrets => "secrets"
  | .Containers => "containers"
  | .Orchestration => "orchestration"
  | .CloudIac => "cloud_iac"
  | .Deployment => "deployment"
  | .Virtualization => "virtualization"
  | .ProcessManagement => "process_management"
  | .SystemAdministration => "system_administration"
  | .Monitoring => "monitoring"

/-- All 31 standardized command tags in declaration order. -/
def allCommandTags : List CommandTag :=
  [.FileOperations, .Filesystem, .TextProcessing, .ArchivesCompression,
    .Encoding, .Cryptography, .Hashing, .Parsers, .Development,
    .ProgrammingLanguages, .ProgrammingLanguageShells, .BuildTools,
    .PackageManagement, .VersionControl, .Utilities, .ShellBuiltins,
    .Network, .Dns, .RemoteAccess, .Transfers, .Http, .Security, .Secrets,
    .Containers, .Orchestration, .CloudIac, .Deployment, .Virtualization,
    .ProcessManagement, .SystemAdministration, .Monitoring]

/-- Every command tag maps to its specified snake-case string. -/
theorem command_tag_string_mapping_sound :
    allCommandTags.map CommandTag.asString =
      ["file_operations", "filesystem", "text_processing",
        "archives_compression", "encoding", "cryptography", "hashing",
        "parsers", "development", "programming_languages",
        "programming_language_shells", "build_tools",
        "package_management", "version_control", "utilities",
        "shell_builtins", "network", "dns", "remote_access", "transfers",
        "http", "security", "secrets", "containers", "orchestration",
        "cloud_iac", "deployment", "virtualization", "process_management",
        "system_administration", "monitoring"] := by
  decide

/--
A lowered command intent: its program name, standardized intents with the
primary intent first, command tags, raw command-level network targets
(including non-DNS targets such as Bash `/dev/tcp` redirect targets merged into
effects), and the targets exposed specifically by DNS resolve intents.
-/
structure CommandIntent where
  program : String
  intents : List IntentKind
  tags : List CommandTag := []
  networkTargets : List NetworkTarget := []
  dnsTargets : List NetworkTarget := []
  /-- Rejected/unparsed raw network operands retained separately from
  classified `networkTargets` (so DNS target-kind invariants stay intact)
  and exposed to policies as `context.network_raw_operands`. -/
  rawOperands : List String := []
  deriving Repr, DecidableEq

namespace CommandIntent

/-- A well-formed cataloged command intent has a nonempty intent list. -/
def IsWellFormed (c : CommandIntent) : Prop :=
  c.intents ≠ []

/-- Boolean decision procedure for `CommandIntent.IsWellFormed`. -/
def wellFormedCheck (c : CommandIntent) : Bool :=
  !c.intents.isEmpty

/-- The primary intent is the first element of the standardized intent list. -/
def primaryIntent? (c : CommandIntent) : Option IntentKind :=
  c.intents.head?

/-- The primary verb is the standardized verb of the primary intent. -/
def primaryIntentVerb? (c : CommandIntent) : Option IntentVerb :=
  (c.primaryIntent?).map intentVerb

/-- DNS resolve intents may expose only domain or IP-address DNS targets.  Raw
command-level `networkTargets` may also carry targets from other intents (such
as Bash `/dev/tcp` redirects) on the same command. -/
def dnsResolveTargetsValid (c : CommandIntent) : Bool :=
  if c.intents.contains .dnsResolve then
    c.dnsTargets.all NetworkTarget.isDnsResolveTarget
  else
    true

end CommandIntent

/-- Nonempty intents give a defined primary intent and standardized verb. -/
theorem well_formed_has_standard_intent (c : CommandIntent)
    (h : c.IsWellFormed) :
    c.intents ≠ [] ∧
      ∃ k v, c.intents.head? = some k ∧
        c.primaryIntentVerb? = some v ∧ intentVerb k = v := by
  cases hIntents : c.intents with
  | nil => exact absurd hIntents h
  | cons k ks =>
      refine ⟨?_, k, intentVerb k, ?_, ?_, rfl⟩
      · simp [hIntents]
      · simp [hIntents]
      · simp [CommandIntent.primaryIntentVerb?, CommandIntent.primaryIntent?,
          hIntents]

/-- The Boolean well-formedness check agrees with the predicate. -/
theorem well_formed_check_eq_true_iff (c : CommandIntent) :
    c.wellFormedCheck = true ↔ c.IsWellFormed := by
  rcases c with ⟨program, intents, networkTargets, dnsTargets, rawOperands⟩
  cases intents with
  | nil => simp [CommandIntent.wellFormedCheck, CommandIntent.IsWellFormed]
  | cons k ks =>
      simp [CommandIntent.wellFormedCheck, CommandIntent.IsWellFormed]

/-! ### File and network intent mapping soundness -/

theorem read_files_has_read_verb : intentVerb .readFiles = .read := rfl

theorem write_files_has_write_verb : intentVerb .writeFiles = .write := rfl

theorem modify_files_has_modify_verb : intentVerb .modifyFiles = .modify := rfl

theorem delete_files_has_delete_verb : intentVerb .deleteFiles = .delete := rfl

/-- All file mutation/read intents map to their standardized verbs. -/
theorem file_verb_mapping_sound :
    intentVerb .readFiles = .read ∧
      intentVerb .writeFiles = .write ∧
      intentVerb .modifyFiles = .modify ∧
      intentVerb .deleteFiles = .delete :=
  ⟨rfl, rfl, rfl, rfl⟩

theorem network_send_has_send_operation :
    NetworkOperation.send ∈ networkOperations .networkSend := by
  simp [networkOperations]

theorem network_receive_has_receive_operation :
    NetworkOperation.receive ∈ networkOperations .networkReceive := by
  simp [networkOperations]

theorem dns_resolve_has_resolve_operation :
    NetworkOperation.resolve ∈ networkOperations .dnsResolve := by
  simp [networkOperations]

theorem network_listen_has_listen_operation :
    NetworkOperation.listen ∈ networkOperations .networkListen := by
  simp [networkOperations]

/-- Network intents carry their corresponding network operations. -/
theorem network_operation_mapping_sound :
    NetworkOperation.send ∈ networkOperations .networkSend ∧
      NetworkOperation.receive ∈ networkOperations .networkReceive ∧
      NetworkOperation.resolve ∈ networkOperations .dnsResolve ∧
      NetworkOperation.listen ∈ networkOperations .networkListen := by
  simp [networkOperations]

/-- A target kind passing the DNS filter is a domain or IP address. -/
theorem dns_resolve_target_kind_sound (kind : NetworkTargetKind)
    (h : kind.isDnsResolveTarget = true) :
    kind = .domain ∨ kind = .ipAddress := by
  cases kind <;> simp [NetworkTargetKind.isDnsResolveTarget] at h ⊢

/--
A DNS resolve intent passes target validation only when every DNS-specific
target is classified as a domain or IP address.  Raw command-level
`networkTargets` from other intents are not constrained by this predicate.
-/
theorem dns_resolve_only_domain_or_ip_targets
    (c : CommandIntent)
    (hValid : c.dnsResolveTargetsValid = true)
    (hResolve : IntentKind.dnsResolve ∈ c.intents)
    (target : NetworkTarget) (hMem : target ∈ c.dnsTargets) :
    target.kind = .domain ∨ target.kind = .ipAddress := by
  have hContains : c.intents.contains .dnsResolve = true := by
    simpa using List.elem_iff.mpr hResolve
  unfold CommandIntent.dnsResolveTargetsValid at hValid
  rw [if_pos hContains] at hValid
  have hAll : c.dnsTargets.all NetworkTarget.isDnsResolveTarget = true := hValid
  have hTarget : target.isDnsResolveTarget = true :=
    (List.all_eq_true.mp hAll) target hMem
  exact dns_resolve_target_kind_sound target.kind hTarget

/-! ## Environment flavor hints and catalog selection -/

/-- Explicit shell/environment flavor hint for Layer 2 catalog resolution. -/
inductive EnvironmentFlavor where
  | auto
  | gnu
  | bsd
  | busyBox
  deriving Repr, DecidableEq

/-- Requested flavor hints attached to an intent program. -/
structure IntentHints where
  flavor : EnvironmentFlavor := .auto
  deriving Repr, DecidableEq

/-- Default auto flavor order when no concrete hint matches a candidate. -/
def autoFlavorOrder : List EnvironmentFlavor :=
  [.gnu, .bsd, .busyBox]

/-- A catalog entry candidate for a command name under one flavor. -/
structure CatalogEntry where
  name : String
  flavor : EnvironmentFlavor
  intents : List IntentKind
  deriving Repr, DecidableEq

/-- First catalog entry satisfying a predicate, preserving candidate order. -/
def firstMatching (entries : List CatalogEntry)
    (p : CatalogEntry -> Bool) : Option CatalogEntry :=
  match entries with
  | [] => none
  | entry :: rest =>
      if p entry then some entry else firstMatching rest p

/-- Search among entries for an entry of the requested flavor. -/
def selectForFlavor (entries : List CatalogEntry)
    (flavor : EnvironmentFlavor) : Option CatalogEntry :=
  firstMatching entries (fun entry => entry.flavor == flavor)

/-- Try flavors in preference order and select the first available entry. -/
def selectInOrder (entries : List CatalogEntry) :
    List EnvironmentFlavor -> Option CatalogEntry
  | [] => none
  | flavor :: rest =>
      match selectForFlavor entries flavor with
      | some entry => some entry
      | none => selectInOrder entries rest

/--
Preferred flavor order: a concrete hint tries its own flavor first and falls
back to the auto order `gnu -> bsd -> busyBox`; `auto` uses that order directly.
-/
def preferredFlavorOrder (hint : IntentHints) : List EnvironmentFlavor :=
  match hint.flavor with
  | .auto => autoFlavorOrder
  | flavor =>
      flavor :: autoFlavorOrder.filter (fun candidate => candidate != flavor)

/-- Select a catalog entry for a command name using flavor preference. -/
def selectCatalogEntry (name : String) (hint : IntentHints)
    (entries : List CatalogEntry) : Option CatalogEntry :=
  selectInOrder (entries.filter (fun entry => entry.name == name))
    (preferredFlavorOrder hint)

/-- A lowered intent program carries its commands and requested flavor hints. -/
structure IntentProgram where
  commands : List CommandIntent
  hints : IntentHints := {}
  deriving Repr, DecidableEq

/-- The flavor hint stored on the default `IntentHints` is `auto`. -/
theorem default_hints_flavor_auto :
    ({} : IntentHints).flavor = .auto := rfl

/-- `firstMatching` finds a matching entry whenever one exists in the list. -/
theorem firstMatching_exists_of_mem {entries : List CatalogEntry}
    {p : CatalogEntry -> Bool} {entry : CatalogEntry}
    (hMem : entry ∈ entries) (hP : p entry = true) :
    ∃ selected, firstMatching entries p = some selected ∧
      selected ∈ entries ∧ p selected = true := by
  induction entries with
  | nil => cases hMem
  | cons head tail ih =>
      by_cases hHead : p head = true
      · refine ⟨head, ?_, ?_, hHead⟩
        · simp [firstMatching, hHead]
        · simp
      · have hHeadFalse : p head = false := by
          cases h : p head <;> simp_all
        have hMemTail : entry ∈ tail := by
          cases hMem with
          | head => exact absurd hP hHead
          | tail _ h => exact h
        obtain ⟨selected, hSel, hMemSel, hPredSel⟩ := ih hMemTail
        refine ⟨selected, ?_, ?_, hPredSel⟩
        · simp [firstMatching, hHeadFalse, hSel]
        · exact List.mem_cons_of_mem head hMemSel

/-- A non-auto hint prefers its own flavor whenever a matching candidate exists. -/
theorem matching_hint_flavor_selected
    (name : String) (hint : IntentHints) (entries : List CatalogEntry)
    (entry : CatalogEntry)
    (hMem : entry ∈ entries)
    (hName : entry.name = name)
    (hFlavor : entry.flavor = hint.flavor)
    (hConcrete : hint.flavor ≠ .auto) :
    ∃ selected, selectCatalogEntry name hint entries = some selected ∧
      selected.name = name ∧ selected.flavor = hint.flavor := by
  have hPred : (entry.flavor == hint.flavor) = true := by
    simp [hFlavor]
  have hCand : entry ∈ entries.filter
      (fun candidate => candidate.name == name) := by
    rw [List.mem_filter]
    refine ⟨hMem, ?_⟩
    simp [hName]
  obtain ⟨selected, hSel, hMemSel, hPredSel⟩ :=
    firstMatching_exists_of_mem
      (p := fun candidate => candidate.flavor == hint.flavor) hCand hPred
  have hSelName : selected.name = name := by
    have hFilter := (List.mem_filter.mp hMemSel).2
    simpa using hFilter
  have hSelFlavor : selected.flavor = hint.flavor := by
    simpa using hPredSel
  have hSelForFlavor :
      selectForFlavor (entries.filter (fun candidate => candidate.name == name))
        hint.flavor = some selected := hSel
  have hOrder : ∃ rest,
      preferredFlavorOrder hint = hint.flavor :: rest := by
    rcases hint with ⟨flavor⟩
    cases flavor with
    | auto => exact absurd rfl hConcrete
    | gnu => exact ⟨_, rfl⟩
    | bsd => exact ⟨_, rfl⟩
    | busyBox => exact ⟨_, rfl⟩
  obtain ⟨rest, hOrderEq⟩ := hOrder
  refine ⟨selected, ?_, hSelName, hSelFlavor⟩
  unfold selectCatalogEntry
  rw [hOrderEq]
  simp [selectInOrder, hSelForFlavor]

/-! ## Static safety-check model -/

/-- A simplified command sequence representing one pipeline in a script. -/
structure IrPipeline where
  commands : List CommandIntent
  deriving Repr, DecidableEq

/--
Static safety policy abstraction.

- `allowCommands` / `denyCommands` model Cedar permit/forbid decisions on
  `Action::"execute"` for a command's program resource.
- `denyTags` models Cedar forbid decisions on any command tag carried by the
  intent.
- `allowIntents` models the allowed `context.intent` set.
- `allowPipe` models permission for multi-command pipelines (`has_pipe`).
- `maxRiskScore` models `ValidationSpec::max_risk_score`.
- An empty policy denies every command: evaluation is default-deny.
-/
structure Policy where
  allowCommands : List String
  denyCommands : List String
  denyTags : List CommandTag := []
  allowIntents : List IntentKind
  allowPipe : Bool
  maxRiskScore : Option RiskScore
  deriving Repr

/-- Fail-closed empty policy. -/
def Policy.empty : Policy :=
  { allowCommands := [],
    denyCommands := [],
    denyTags := [],
    allowIntents := [],
    allowPipe := false,
    maxRiskScore := none }

/-- Attach a maximum risk threshold in `0..=99` to a policy. -/
def Policy.withMaxRiskScore (p : Policy) (max : RiskScore) : Policy :=
  { p with maxRiskScore := some max }

/-- Every standardized intent of a command must be allowed by the policy. -/
def intentsAllowed (p : Policy) (c : CommandIntent) : Bool :=
  c.intents.all (fun kind => p.allowIntents.contains kind)

/-- A command is tag-denied when any of its tags is in `denyTags`. -/
def tagsDenied (p : Policy) (c : CommandIntent) : Bool :=
  c.tags.any (fun tag => p.denyTags.contains tag)

/-- The Boolean deny-tag check agrees with membership in `denyTags`. -/
theorem tagsDenied_eq_true_iff (p : Policy) (c : CommandIntent) :
    tagsDenied p c = true ↔ ∃ tag ∈ c.tags, tag ∈ p.denyTags := by
  unfold tagsDenied
  rw [List.any_eq_true]
  constructor
  · rintro ⟨tag, hTag, hContains⟩
    exact ⟨tag, hTag, List.elem_iff.mp hContains⟩
  · rintro ⟨tag, hTag, hMem⟩
    exact ⟨tag, hTag, List.elem_iff.mpr hMem⟩

/--
A command intent is permitted only when it is well-formed, its program is
explicitly allowed and not explicitly denied, none of its tags are denied,
all of its standardized intents are in the allowed intent set, and its DNS
resolve targets are valid.
-/
def commandAllowed (p : Policy) (c : CommandIntent) : Bool :=
  c.wellFormedCheck &&
    (!(p.denyCommands.contains c.program) &&
      (!(tagsDenied p c) &&
        (p.allowCommands.contains c.program &&
          (intentsAllowed p c && c.dnsResolveTargetsValid))))

/-- Every command in the pipeline must be permitted; multi-command pipelines
also require `allowPipe`. -/
def pipelineAllowed (p : Policy) (pl : IrPipeline) : Bool :=
  let pipeOk := if pl.commands.length > 1 then p.allowPipe else true
  pipeOk && pl.commands.all (commandAllowed p)

/-- The script's `0..=99` risk score must not exceed the optional threshold. -/
def riskWithinThreshold (p : Policy) (risk : RiskScore) : Bool :=
  match p.maxRiskScore with
  | none => true
  | some max => decide (risk.val ≤ max.val)

/-- A script as seen by the static checker: syntax validity, command pipeline,
and risk score. -/
structure Script where
  syntaxValid : Bool
  pipeline : IrPipeline
  risk : RiskScore
  deriving Repr

/--
Deterministic combined safety-check predicate: syntax validity gate, pipeline
and intent policy, and risk threshold.
-/
def checkScript (p : Policy) (s : Script) : Bool :=
  s.syntaxValid &&
    (pipelineAllowed p s.pipeline && riskWithinThreshold p s.risk)

/-! ## Policy and check theorems -/

/-- A well-formed command permitted by policy has a nonempty intent list. -/
theorem commandAllowed_implies_wellformed
    (p : Policy) (c : CommandIntent)
    (h : commandAllowed p c = true) :
    c.IsWellFormed := by
  simp only [commandAllowed, Bool.and_eq_true] at h
  exact (well_formed_check_eq_true_iff c).mp h.1

/-- Every standardized intent on a permitted command is in the allow set. -/
theorem commandAllowed_implies_all_intents_allowed
    (p : Policy) (c : CommandIntent)
    (h : commandAllowed p c = true) :
    ∀ kind ∈ c.intents, p.allowIntents.contains kind = true := by
  simp only [commandAllowed, Bool.and_eq_true] at h
  have hAll : intentsAllowed p c = true := h.2.2.2.2.1
  unfold intentsAllowed at hAll
  exact List.all_eq_true.mp hAll

/-- A permitted command has valid DNS resolve targets. -/
theorem commandAllowed_implies_dns_targets_valid
    (p : Policy) (c : CommandIntent)
    (h : commandAllowed p c = true) :
    c.dnsResolveTargetsValid = true := by
  simp only [commandAllowed, Bool.and_eq_true] at h
  exact h.2.2.2.2.2

/-- A permitted command has a well-formed primary intent and standardized verb. -/
theorem commandAllowed_implies_standard_primary_intent
    (p : Policy) (c : CommandIntent)
    (h : commandAllowed p c = true) :
    ∃ k v, c.intents.head? = some k ∧
      c.primaryIntentVerb? = some v ∧ intentVerb k = v :=
  (well_formed_has_standard_intent c
    (commandAllowed_implies_wellformed p c h)).2

/-- A permitted DNS resolve command exposes only domain or IP-address DNS
targets. -/
theorem commandAllowed_implies_dns_targets_are_domain_or_ip
    (p : Policy) (c : CommandIntent)
    (h : commandAllowed p c = true)
    (hResolve : IntentKind.dnsResolve ∈ c.intents)
    (target : NetworkTarget) (hMem : target ∈ c.dnsTargets) :
    target.kind = .domain ∨ target.kind = .ipAddress :=
  dns_resolve_only_domain_or_ip_targets c
    (commandAllowed_implies_dns_targets_valid p c h) hResolve target hMem

/-- DNS target validation is independent of raw command-level network targets
from other intents on the same command. -/
theorem dns_resolve_targets_valid_ignores_raw_network_targets
    (c : CommandIntent) (raw : List NetworkTarget) :
    ({ c with networkTargets := raw } : CommandIntent).dnsResolveTargetsValid =
      c.dnsResolveTargetsValid := rfl

/-- An empty policy denies every command (fail-closed default-deny). -/
theorem empty_policy_denies_all (c : CommandIntent) :
    commandAllowed Policy.empty c = false := by
  simp [commandAllowed, Policy.empty]

/-- Explicit deny always overrides allow. -/
theorem deny_overrides_allow (p : Policy) (c : CommandIntent)
    (hDeny : p.denyCommands.contains c.program = true) :
    commandAllowed p c = false := by
  unfold commandAllowed
  rw [hDeny]
  simp

/-- A denied tag overrides any allow decision for the command. -/
theorem deny_tag_overrides_allow (p : Policy) (c : CommandIntent)
    (tag : CommandTag) (hTag : tag ∈ c.tags)
    (hDeny : tag ∈ p.denyTags) :
    commandAllowed p c = false := by
  have hTags : tagsDenied p c = true := by
    unfold tagsDenied
    rw [List.any_eq_true]
    exact ⟨tag, hTag, List.elem_iff.mpr hDeny⟩
  unfold commandAllowed
  rw [hTags]
  simp

/-- A permitted command has no command tag present in `denyTags`. -/
theorem commandAllowed_implies_no_denied_tags
    (p : Policy) (c : CommandIntent)
    (h : commandAllowed p c = true) :
    ∀ tag ∈ c.tags, tag ∉ p.denyTags := by
  intro tag hTag hDeny
  have hDenied := deny_tag_overrides_allow p c tag hTag hDeny
  rw [h] at hDenied
  simp at hDenied

/-- A script rejected by the syntax validity gate is denied regardless of
policy or risk score. -/
theorem invalid_syntax_denied (p : Policy) (s : Script)
    (hInvalid : s.syntaxValid = false) :
    checkScript p s = false := by
  unfold checkScript
  rw [hInvalid]
  simp

/-- Any permitted pipeline permits each of its commands. -/
theorem pipeline_allowed_implies_every_command_allowed
    (p : Policy) (pl : IrPipeline)
    (hAllowed : pipelineAllowed p pl = true) :
    ∀ c ∈ pl.commands, commandAllowed p c = true := by
  intro c hMem
  simp only [pipelineAllowed, Bool.and_eq_true, List.all_eq_true] at hAllowed
  exact hAllowed.2 c hMem

/-- A validated pipeline has every command permitted by policy. -/
theorem validated_pipeline_commands_allowed
    (p : Policy) (pl : IrPipeline)
    (hAllowed : pipelineAllowed p pl = true)
    (c : CommandIntent) (hMem : c ∈ pl.commands) :
    commandAllowed p c = true :=
  pipeline_allowed_implies_every_command_allowed p pl hAllowed c hMem

/-- Multi-command pipelines are rejected unless pipe permission is enabled. -/
theorem multi_command_pipeline_requires_allow_pipe
    (p : Policy) (pl : IrPipeline)
    (hLen : pl.commands.length > 1)
    (hAllowed : pipelineAllowed p pl = true) :
    p.allowPipe = true := by
  simp only [pipelineAllowed, Bool.and_eq_true] at hAllowed
  have hGate := hAllowed.1
  rw [if_pos hLen] at hGate
  exact hGate

/-- An allowed check implies syntax validity, every command permitted, and a
risk score within threshold. -/
theorem check_allowed_implies (p : Policy) (s : Script)
    (hAllowed : checkScript p s = true) :
    s.syntaxValid = true ∧
      (∀ c ∈ s.pipeline.commands, commandAllowed p c = true) ∧
      riskWithinThreshold p s.risk = true := by
  simp only [checkScript, Bool.and_eq_true] at hAllowed
  have hSyntax := hAllowed.1
  have hPipeline := hAllowed.2.1
  have hRisk := hAllowed.2.2
  exact
    ⟨hSyntax,
      pipeline_allowed_implies_every_command_allowed p s.pipeline hPipeline,
      hRisk⟩

/-- A risk score above the configured threshold is denied. -/
theorem risk_above_threshold_denied (p : Policy) (s : Script) (max : RiskScore)
    (hThreshold : p.maxRiskScore = some max)
    (hAbove : max.val < s.risk.val) :
    checkScript p s = false := by
  unfold checkScript riskWithinThreshold
  rw [hThreshold]
  have hNot : ¬ s.risk.val ≤ max.val := Nat.not_le.mpr hAbove
  have hRisk : decide (s.risk.val ≤ max.val) = false :=
    decide_eq_false hNot
  simp [hRisk]

/-- A risk score exactly at the configured threshold is permitted when syntax
and pipeline checks pass. -/
theorem risk_at_threshold_permitted
    (p : Policy) (s : Script) (max : RiskScore)
    (hThreshold : p.maxRiskScore = some max)
    (hAt : s.risk.val = max.val)
    (hSyntax : s.syntaxValid = true)
    (hPipeline : pipelineAllowed p s.pipeline = true) :
    checkScript p s = true := by
  unfold checkScript riskWithinThreshold
  rw [hThreshold]
  have hRisk : decide (s.risk.val ≤ max.val) = true :=
    decide_eq_true (Nat.le_of_eq hAt)
  simp [hSyntax, hPipeline, hRisk]

/-! ## Consistency and flavor witnesses -/

/--
Concrete policy used by the executable witness: allows `echo`, `cat`, `dig`,
`curl`, and `rm` by name, but explicitly denies `rm` and `curl`; allows
`text_output`, `read_files`, and `dns_resolve` intents, permits pipelines, and
sets the risk threshold to `50`.
-/
def witnessPolicy : Policy :=
  { allowCommands := ["echo", "cat", "dig", "curl", "rm"],
    denyCommands := ["rm", "curl"],
    denyTags := [],
    allowIntents := [.textOutput, .readFiles, .dnsResolve],
    allowPipe := true,
    maxRiskScore := some (RiskScore.ofNat 50 (by decide)) }

/-- Reachable allowed script: a permitted two-command read/output pipeline at
the threshold. -/
def witnessAllowedScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands :=
          [ { program := "echo", intents := [.textOutput] },
            { program := "cat", intents := [.readFiles, .textOutput] } ] },
    risk := RiskScore.ofNat 50 (by decide) }

/-- Reachable allowed script: an allowed DNS resolve with domain and IP targets. -/
def witnessAllowedResolveScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands :=
          [ { program := "dig",
              intents := [.dnsResolve],
              networkTargets :=
                [ { kind := .domain, value := "example.com" },
                  { kind := .ipAddress, value := "93.184.216.34" } ],
              dnsTargets :=
                [ { kind := .domain, value := "example.com" },
                  { kind := .ipAddress, value := "93.184.216.34" } ] } ] },
    risk := RiskScore.ofNat 10 (by decide) }

/-- Rejected script: `rm` is in the allow list but explicitly denied. -/
def witnessDeniedScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands := [ { program := "rm", intents := [.deleteFiles] } ] },
    risk := RiskScore.ofNat 10 (by decide) }

/-- Rejected script: network send/receive is denied and not in the intent allow set. -/
def witnessDeniedNetworkScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands :=
          [ { program := "curl",
              intents := [.networkSend, .networkReceive],
              networkTargets :=
                [ { kind := .url, value := "https://example.com" } ] } ] },
    risk := RiskScore.ofNat 10 (by decide) }

/-- Rejected script: a DNS resolve intent exposing a URL DNS target is invalid. -/
def witnessDeniedDnsUrlScript : Script :=
  { syntaxValid := true,
    pipeline :=
      { commands :=
          [ { program := "dig",
              intents := [.dnsResolve],
              networkTargets :=
                [ { kind := .url, value := "https://example.com" } ],
              dnsTargets :=
                [ { kind := .url, value := "https://example.com" } ] } ] },
    risk := RiskScore.ofNat 10 (by decide) }

/-- Mixed DnsResolve + NetworkSend command: the DNS-specific target is the
domain `example.org`, while the raw Bash `/dev/tcp` redirect target from the
network-send intent is merged into command-level `networkTargets`. -/
def witnessMixedDnsRedirectCommand : CommandIntent :=
  { program := "dig",
    intents := [.dnsResolve, .networkSend],
    networkTargets :=
      [ { kind := .domain, value := "example.org" },
        { kind := .host, value := "/dev/tcp/localhost/8080" } ],
    dnsTargets := [ { kind := .domain, value := "example.org" } ] }

/-- Policy allowing both `dnsResolve` and `networkSend` for the mixed witness. -/
def witnessMixedDnsRedirectPolicy : Policy :=
  { witnessPolicy with
      allowIntents := [.textOutput, .readFiles, .dnsResolve, .networkSend] }

/-- Script containing the mixed DnsResolve + NetworkSend command. -/
def witnessMixedDnsRedirectScript : Script :=
  { syntaxValid := true,
    pipeline := { commands := [witnessMixedDnsRedirectCommand] },
    risk := RiskScore.ofNat 20 (by decide) }

/-- Non-vacuous mixed witness: a DnsResolve + NetworkSend command may carry a
raw redirect target in `networkTargets` while its DNS-specific targets remain
valid, and a policy allowing both intents permits it. -/
theorem mixed_dns_redirect_witness :
    witnessMixedDnsRedirectCommand.intents = [.dnsResolve, .networkSend] ∧
      witnessMixedDnsRedirectCommand.dnsTargets =
        [ { kind := .domain, value := "example.org" } ] ∧
      witnessMixedDnsRedirectCommand.networkTargets =
        [ { kind := .domain, value := "example.org" },
          { kind := .host, value := "/dev/tcp/localhost/8080" } ] ∧
      witnessMixedDnsRedirectCommand.dnsResolveTargetsValid = true ∧
      checkScript witnessMixedDnsRedirectPolicy
        witnessMixedDnsRedirectScript = true := by
  decide

/-- Policy with a `Cryptography` deny tag that still allows `openssl` and
`base64` by name and allows their intents. -/
def witnessTagDenyPolicy : Policy :=
  { allowCommands := ["openssl", "base64"],
    denyCommands := [],
    denyTags := [.Cryptography],
    allowIntents := [.arbitraryExec, .textOutput],
    allowPipe := false,
    maxRiskScore := none }

/-- Same policy with no denied tags, to show the tag is the deciding factor. -/
def witnessNoTagDenyPolicy : Policy :=
  { witnessTagDenyPolicy with denyTags := [] }

/-- An `openssl`-like command tagged `Cryptography`. -/
def witnessOpensslIntent : CommandIntent :=
  { program := "openssl",
    intents := [.arbitraryExec],
    tags := [.Cryptography] }

/-- An `openssl`-like command carrying both `Encoding` and `Cryptography`. -/
def witnessMixedTagIntent : CommandIntent :=
  { program := "openssl",
    intents := [.arbitraryExec],
    tags := [.Encoding, .Cryptography] }

/-- A `base64`-like command tagged `Encoding`. -/
def witnessBase64Intent : CommandIntent :=
  { program := "base64",
    intents := [.textOutput],
    tags := [.Encoding] }

/-- Non-vacuous tag witness: a `Cryptography`-tagged command is denied when
the tag is in `denyTags`, allowed when `denyTags` is empty, a command with any
denied tag is denied, and an `Encoding`-tagged command is allowed under the
same tag-deny policy. -/
theorem command_tag_witness :
    commandAllowed witnessTagDenyPolicy witnessOpensslIntent = false ∧
      commandAllowed witnessNoTagDenyPolicy witnessOpensslIntent = true ∧
      commandAllowed witnessTagDenyPolicy witnessMixedTagIntent = false ∧
      commandAllowed witnessTagDenyPolicy witnessBase64Intent = true := by
  decide

/-- Non-vacuous consistency witness: read-only and DNS scripts are allowed,
while delete, network, and invalid-DNS scripts are rejected by the same policy. -/
theorem consistency_witness :
    checkScript witnessPolicy witnessAllowedScript = true ∧
      checkScript witnessPolicy witnessAllowedResolveScript = true ∧
      checkScript witnessPolicy witnessDeniedScript = false ∧
      checkScript witnessPolicy witnessDeniedNetworkScript = false ∧
      checkScript witnessPolicy witnessDeniedDnsUrlScript = false := by
  decide

/-- Witness catalog: the same command name `ls` is available for GNU and BSD. -/
def witnessCatalogEntries : List CatalogEntry :=
  [ { name := "ls", flavor := .gnu, intents := [.readFiles] },
    { name := "ls", flavor := .bsd, intents := [.readFiles] } ]

def witnessAutoHint : IntentHints := { flavor := .auto }
def witnessGnuHint : IntentHints := { flavor := .gnu }
def witnessBsdHint : IntentHints := { flavor := .bsd }
def witnessBusyBoxHint : IntentHints := { flavor := .busyBox }

/-- Flavor selection witness: GNU and BSD hints select their own entries, while
`auto` and missing BusyBox hints fall back to GNU first. -/
theorem flavor_selection_witness :
    (selectCatalogEntry "ls" witnessGnuHint witnessCatalogEntries).map
        (fun entry => entry.flavor) = some .gnu ∧
      (selectCatalogEntry "ls" witnessBsdHint witnessCatalogEntries).map
        (fun entry => entry.flavor) = some .bsd ∧
      (selectCatalogEntry "ls" witnessAutoHint witnessCatalogEntries).map
        (fun entry => entry.flavor) = some .gnu ∧
      (selectCatalogEntry "ls" witnessBusyBoxHint witnessCatalogEntries).map
        (fun entry => entry.flavor) = some .gnu := by
  decide

/-- Concrete default program hint witness: the default `IntentProgram` hint is auto. -/
theorem intent_program_default_hints_auto (commands : List CommandIntent) :
    ({ commands := commands, hints := {} } : IntentProgram).hints.flavor = .auto := rfl
#print axioms well_formed_has_standard_intent
#print axioms well_formed_check_eq_true_iff
#print axioms read_files_has_read_verb
#print axioms write_files_has_write_verb
#print axioms modify_files_has_modify_verb
#print axioms delete_files_has_delete_verb
#print axioms file_verb_mapping_sound
#print axioms network_send_has_send_operation
#print axioms network_receive_has_receive_operation
#print axioms dns_resolve_has_resolve_operation
#print axioms network_listen_has_listen_operation
#print axioms network_operation_mapping_sound
#print axioms dns_resolve_target_kind_sound
#print axioms dns_resolve_only_domain_or_ip_targets
#print axioms default_hints_flavor_auto
#print axioms firstMatching_exists_of_mem
#print axioms matching_hint_flavor_selected
#print axioms commandAllowed_implies_wellformed
#print axioms commandAllowed_implies_all_intents_allowed
#print axioms commandAllowed_implies_dns_targets_valid
#print axioms commandAllowed_implies_standard_primary_intent
#print axioms commandAllowed_implies_dns_targets_are_domain_or_ip
#print axioms dns_resolve_targets_valid_ignores_raw_network_targets
#print axioms empty_policy_denies_all
#print axioms deny_overrides_allow
#print axioms invalid_syntax_denied
#print axioms pipeline_allowed_implies_every_command_allowed
#print axioms validated_pipeline_commands_allowed
#print axioms multi_command_pipeline_requires_allow_pipe
#print axioms check_allowed_implies
#print axioms risk_above_threshold_denied
#print axioms risk_at_threshold_permitted
#print axioms command_tag_string_mapping_sound
#print axioms tagsDenied_eq_true_iff
#print axioms deny_tag_overrides_allow
#print axioms commandAllowed_implies_no_denied_tags
#print axioms command_tag_witness
#print axioms consistency_witness
#print axioms mixed_dns_redirect_witness
#print axioms flavor_selection_witness
#print axioms intent_program_default_hints_auto

end AbaloneProofs
