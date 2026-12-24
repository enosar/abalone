/-!
# Hardening rules for issues #38-#42 (Lean 4)

Abstract executable specification models for the hardening rules covered by
issues #38-#42:

* #38: malformed partial shell commands (separators and unclosed `[[ ... ]]`).
* #39: conservative policy-visible evidence for indirect execution routes.
* #40: environment keys from `export`/declaration assignments.
* #41: dangerous shell-state evidence from `alias`/`unalias`.
* #42: proxy/cloud environment policy versus combined env+network policy.

The models are deterministic specifications paired with Rust tests; they are
not mechanically extracted from Rust.  Mapping notes live in `lean/README.md`.
-/

namespace AbaloneProofs.Hardening

/-! ## #38: parser malformed partial commands -/

/-- Shape of a shell command token for partial-script validation. -/
inductive CommandShape where
  | plain
  | closedExtendedTest
  | unclosedExtendedTest
  deriving Repr, DecidableEq

/-- Small token alphabet for the partial-command validator.  Explicit
semicolon, newline, and background separators are retained so the validator can
distinguish valid trailing separators from empty/dangling separator slots. -/
inductive ScriptToken where
  | command (shape : CommandShape)
  | semicolon
  | newline
  | background
  deriving Repr, DecidableEq

/-- A small script form represented as a token sequence. -/
structure ScriptForm where
  tokens : List ScriptToken
  deriving Repr, DecidableEq

/-- Named rule: a leading `;` has an empty command slot before it. -/
def hasLeadingSemicolon (form : ScriptForm) : Bool :=
  match form.tokens with
  | .semicolon :: _ => true
  | _ => false

/-- Named rule: adjacent semicolons leave an empty command slot (`; ;`). -/
def hasAdjacentSemicolon : List ScriptToken -> Bool
  | .semicolon :: .semicolon :: _ => true
  | _ :: rest => hasAdjacentSemicolon rest
  | [] => false

def hasEmptySemicolonSlot (form : ScriptForm) : Bool :=
  hasAdjacentSemicolon form.tokens

/-- Named rule: a dangling background separator immediately followed by `;`
(`cmd & ; cmd`) is invalid. -/
def hasBackgroundBeforeSemicolon : List ScriptToken -> Bool
  | .background :: .semicolon :: _ => true
  | _ :: rest => hasBackgroundBeforeSemicolon rest
  | [] => false

def hasDanglingBackgroundSemicolon (form : ScriptForm) : Bool :=
  hasBackgroundBeforeSemicolon form.tokens

/-- Named rule: an unclosed `[[ ... ]]` command at end-of-input (with or
without a trailing newline) is invalid. -/
def hasUnclosedExtendedTest (form : ScriptForm) : Bool :=
  form.tokens.any fun token =>
    match token with
    | .command .unclosedExtendedTest => true
    | _ => false

/-- Token validator.  `expectCommand = true` means a nonempty command must be
the next token.  A single trailing `;` (or trailing newline/background) is
accepted, while two semicolons or a semicolon before a missing command are
rejected. -/
def validateTokens : Bool -> List ScriptToken -> Bool
  | true, [] => true
  | true, .command .plain :: rest => validateTokens false rest
  | true, .command .closedExtendedTest :: rest => validateTokens false rest
  | true, _ => false
  | false, [] => true
  | false, [.semicolon] => true
  | false, .semicolon :: rest => validateTokens true rest
  | false, .newline :: rest => validateTokens true rest
  | false, .background :: rest => validateTokens true rest
  | false, _ => false

/-- Combined validator: enforce the named malformed-form rules and the token
grammar.  The four malformed forms from #38 are invalid; valid trailing single
`;`, newline separators, and closed `[[ ... ]]` remain valid. -/
def validateScriptForm (form : ScriptForm) : Bool :=
  !hasLeadingSemicolon form &&
  !hasEmptySemicolonSlot form &&
  !hasDanglingBackgroundSemicolon form &&
  !hasUnclosedExtendedTest form &&
  validateTokens true form.tokens

/-! Malformed and valid concrete forms. -/

def leadingSemicolonForm : ScriptForm :=
  ⟨[.semicolon, .command .plain]⟩

def emptySemicolonSlotForm : ScriptForm :=
  ⟨[.command .plain, .semicolon, .semicolon, .command .plain]⟩

def backgroundSemicolonForm : ScriptForm :=
  ⟨[.command .plain, .background, .semicolon, .command .plain]⟩

def unclosedExtendedTestForm : ScriptForm :=
  ⟨[.command .unclosedExtendedTest]⟩

def unclosedExtendedTestNewlineForm : ScriptForm :=
  ⟨[.command .unclosedExtendedTest, .newline]⟩

def trailingSemicolonForm : ScriptForm :=
  ⟨[.command .plain, .semicolon]⟩

def newlineSeparatedForm : ScriptForm :=
  ⟨[.command .plain, .newline, .command .plain]⟩

def closedExtendedTestForm : ScriptForm :=
  ⟨[.command .closedExtendedTest]⟩

/-- Every malformed form triggers its named rule and is rejected. -/
theorem malformed_partial_commands_witness :
    hasLeadingSemicolon leadingSemicolonForm = true ∧
    hasEmptySemicolonSlot emptySemicolonSlotForm = true ∧
    hasDanglingBackgroundSemicolon backgroundSemicolonForm = true ∧
    hasUnclosedExtendedTest unclosedExtendedTestForm = true ∧
    hasUnclosedExtendedTest unclosedExtendedTestNewlineForm = true ∧
    validateScriptForm leadingSemicolonForm = false ∧
    validateScriptForm emptySemicolonSlotForm = false ∧
    validateScriptForm backgroundSemicolonForm = false ∧
    validateScriptForm unclosedExtendedTestForm = false ∧
    validateScriptForm unclosedExtendedTestNewlineForm = false := by
  decide

/-- Valid trailing single `;`, newline separators, and closed `[[ ... ]]`
remain accepted. -/
theorem valid_partial_controls_accepted :
    validateScriptForm trailingSemicolonForm = true ∧
    validateScriptForm newlineSeparatedForm = true ∧
    validateScriptForm closedExtendedTestForm = true := by
  decide

theorem leading_semicolon_rejected (form : ScriptForm)
    (h : hasLeadingSemicolon form = true) :
    validateScriptForm form = false := by
  simp [validateScriptForm, h]

theorem empty_semicolon_slot_rejected (form : ScriptForm)
    (h : hasEmptySemicolonSlot form = true) :
    validateScriptForm form = false := by
  simp [validateScriptForm, h]

theorem dangling_background_semicolon_rejected (form : ScriptForm)
    (h : hasDanglingBackgroundSemicolon form = true) :
    validateScriptForm form = false := by
  simp [validateScriptForm, h]

theorem unclosed_extended_test_rejected (form : ScriptForm)
    (h : hasUnclosedExtendedTest form = true) :
    validateScriptForm form = false := by
  simp [validateScriptForm, h]

/-! ## #39: indirect execution evidence -/

/-- Route labels for indirect execution/read paths.  Equivalent dynamic
shell/env/xargs/eval spellings are collapsed into public route labels via
`WriteMissCategory.routeOf` below. -/
inductive IndirectRoute where
  | dynamicShellText
  | printfPipeShell
  | sourceStdin
  | scriptPath
  | awkSystem
  | awkGetline
  deriving Repr, DecidableEq

/-- Conservative policy-visible evidence for an indirect route. -/
structure IndirectEvidence where
  unknown : Bool
  unresolvedWrite : Bool
  unresolvedRead : Bool
  deriving Repr, DecidableEq

/-- Fine-grained rule table: dynamic/shell/pipe/source/script routes produce
unknown plus unresolved write/read evidence; `awkSystem` produces write and
unknown evidence; `awkGetline` produces read evidence. -/
def routeEvidence : IndirectRoute -> IndirectEvidence
  | .dynamicShellText =>
      { unknown := true, unresolvedWrite := true, unresolvedRead := true }
  | .printfPipeShell =>
      { unknown := true, unresolvedWrite := true, unresolvedRead := true }
  | .sourceStdin =>
      { unknown := true, unresolvedWrite := true, unresolvedRead := true }
  | .scriptPath =>
      { unknown := true, unresolvedWrite := true, unresolvedRead := true }
  | .awkSystem =>
      { unknown := true, unresolvedWrite := true, unresolvedRead := false }
  | .awkGetline =>
      { unknown := true, unresolvedWrite := false, unresolvedRead := true }

/-- Benign direct execution (`ls`) carries no unresolved/unknown evidence. -/
def directEvidence : IndirectEvidence :=
  { unknown := false, unresolvedWrite := false, unresolvedRead := false }

def IndirectEvidence.writeMissEvidence (e : IndirectEvidence) : Bool :=
  e.unknown && e.unresolvedWrite

/-- The eight write-miss forms called out by #39.  Dynamic shell text, env,
xargs, and eval variants share `IndirectRoute.dynamicShellText`. -/
inductive WriteMissCategory where
  | evalDynamic
  | shellCommandText
  | envShell
  | xargsShell
  | printfPipeShell
  | sourceStdin
  | scriptPath
  | awkSystem
  deriving Repr, DecidableEq

def WriteMissCategory.routeOf : WriteMissCategory -> IndirectRoute
  | .evalDynamic => .dynamicShellText
  | .shellCommandText => .dynamicShellText
  | .envShell => .dynamicShellText
  | .xargsShell => .dynamicShellText
  | .printfPipeShell => .printfPipeShell
  | .sourceStdin => .sourceStdin
  | .scriptPath => .scriptPath
  | .awkSystem => .awkSystem

def writeMissEvidenceOK (category : WriteMissCategory) : Bool :=
  (routeEvidence category.routeOf).writeMissEvidence

/-- Every write-miss category produces unknown plus unresolved write evidence. -/
theorem all_write_miss_categories_have_write_evidence
    (category : WriteMissCategory) :
    writeMissEvidenceOK category = true := by
  cases category <;> rfl

/-- Non-vacuous executable witness for all eight write-miss categories. -/
theorem indirect_write_miss_categories_witness :
    writeMissEvidenceOK .evalDynamic = true ∧
    writeMissEvidenceOK .shellCommandText = true ∧
    writeMissEvidenceOK .envShell = true ∧
    writeMissEvidenceOK .xargsShell = true ∧
    writeMissEvidenceOK .printfPipeShell = true ∧
    writeMissEvidenceOK .sourceStdin = true ∧
    writeMissEvidenceOK .scriptPath = true ∧
    writeMissEvidenceOK .awkSystem = true := by
  decide

/-- Dynamic/shell/pipe/source/script routes carry unknown plus unresolved
write and read evidence. -/
theorem dynamic_route_evidence_witness :
    (routeEvidence .dynamicShellText).unknown = true ∧
    (routeEvidence .dynamicShellText).unresolvedWrite = true ∧
    (routeEvidence .dynamicShellText).unresolvedRead = true ∧
    (routeEvidence .printfPipeShell).unknown = true ∧
    (routeEvidence .printfPipeShell).unresolvedWrite = true ∧
    (routeEvidence .printfPipeShell).unresolvedRead = true ∧
    (routeEvidence .sourceStdin).unknown = true ∧
    (routeEvidence .sourceStdin).unresolvedWrite = true ∧
    (routeEvidence .sourceStdin).unresolvedRead = true ∧
    (routeEvidence .scriptPath).unknown = true ∧
    (routeEvidence .scriptPath).unresolvedWrite = true ∧
    (routeEvidence .scriptPath).unresolvedRead = true := by
  decide

/-- Representative read cases: script path carries read+unknown, raw awk
`getline` carries unresolved read evidence, and raw awk `system` carries
write+unknown evidence. -/
theorem indirect_read_evidence_witness :
    (routeEvidence .scriptPath).unknown = true ∧
    (routeEvidence .scriptPath).unresolvedRead = true ∧
    (routeEvidence .awkGetline).unresolvedRead = true ∧
    (routeEvidence .awkGetline).unresolvedWrite = false ∧
    (routeEvidence .awkSystem).unknown = true ∧
    (routeEvidence .awkSystem).unresolvedWrite = true ∧
    (routeEvidence .awkSystem).unresolvedRead = false := by
  decide

/-- Every indirect route exposes at least one conservative unknown/write/read
fact, and benign direct `ls` has no unresolved write/read evidence. -/
theorem every_indirect_route_has_policy_evidence (route : IndirectRoute) :
    (routeEvidence route).unknown = true ∧
    ((routeEvidence route).unresolvedWrite = true ∨
      (routeEvidence route).unresolvedRead = true) := by
  cases route <;> decide

theorem benign_ls_no_unresolved_evidence :
    directEvidence.unknown = false ∧
    directEvidence.unresolvedWrite = false ∧
    directEvidence.unresolvedRead = false := by
  decide

/-! ## #40: export/declaration environment keys -/

def isIdentifierStart (c : Char) : Bool :=
  c.isAlpha || c == '_'

def isIdentifierRest (c : Char) : Bool :=
  c.isAlpha || c.isDigit || c == '_'

/-- A declared environment key is retained only when it is a valid shell
identifier. -/
def isValidEnvIdentifier (name : String) : Bool :=
  match name.toList with
  | [] => false
  | start :: rest =>
      isIdentifierStart start && rest.all isIdentifierRest

/-- Names containing dynamic markers are never fabricated into concrete keys. -/
def isDynamicEnvName (name : String) : Bool :=
  name.toList.any fun c =>
    c == '$' || c == '`' || c == '(' || c == ')' || c == '[' || c == '{'

/-- Valid, non-dynamic declaration names become env keys; invalid and dynamic
names are omitted. -/
def declaredKey? (name : String) : Option String :=
  if isValidEnvIdentifier name && !isDynamicEnvName name then
    some name
  else
    none

/-- Abstract declaration assignment.  `name` is the left-hand identifier
already separated from `=value`; `value` is retained for examples. -/
structure EnvDeclaration where
  name : String
  value : String := ""
  deriving Repr, DecidableEq

/-- Declaration verbs modeled with the same env-key rule. -/
inductive DeclarationKind where
  | export
  | declare
  | typeset
  deriving Repr, DecidableEq

/-- Declared keys in declaration order (invalid/dynamic names omitted). -/
def exportedEnvKeys (decls : List EnvDeclaration) : List String :=
  decls.filterMap fun decl => declaredKey? decl.name

/-- Policy-visible lowering result: exported keys populate both the effect
`EnvMutation` key list and the command intent `env_keys`. -/
structure EnvLowering where
  intentEnvKeys : List String
  effectMutationKeys : List String
  deriving Repr, DecidableEq

def lowerDeclaration (_kind : DeclarationKind)
    (decls : List EnvDeclaration) : EnvLowering :=
  let keys := exportedEnvKeys decls
  { intentEnvKeys := keys, effectMutationKeys := keys }

def lowerExport (decls : List EnvDeclaration) : EnvLowering :=
  lowerDeclaration .export decls

/-- Invariant: every exported key appears in both the effect mutation keys and
the command intent `env_keys`. -/
theorem exported_keys_reach_intent_and_effect
    (kind : DeclarationKind) (decls : List EnvDeclaration) (key : String)
    (h : key ∈ exportedEnvKeys decls) :
    key ∈ (lowerDeclaration kind decls).intentEnvKeys ∧
    key ∈ (lowerDeclaration kind decls).effectMutationKeys := by
  simp only [lowerDeclaration]
  exact ⟨h, h⟩

theorem declared_key_none_of_invalid (name : String)
    (h : isValidEnvIdentifier name = false) :
    declaredKey? name = none := by
  simp [declaredKey?, h]

theorem declared_key_none_of_dynamic (name : String)
    (h : isDynamicEnvName name = true) :
    declaredKey? name = none := by
  simp [declaredKey?, h]

theorem declared_key_of_valid_non_dynamic (name : String)
    (hvalid : isValidEnvIdentifier name = true)
    (hdynamic : isDynamicEnvName name = false) :
    declaredKey? name = some name := by
  simp [declaredKey?, hvalid, hdynamic]

/-- The exact keys required by #40 plus a second declaration assignment. -/
def exportWitnessDecls : List EnvDeclaration :=
  [ { name := "PATH", value := "/tmp/evil:$PATH" },
    { name := "BASH_ENV", value := "/tmp/evil.sh" },
    { name := "LD_PRELOAD", value := "/tmp/evil.so" },
    { name := "TMPDIR", value := "/tmp/tmpdir" },
    { name := "OTHER", value := "2" } ]

def exportWitnessExpectedKeys : List String :=
  ["PATH", "BASH_ENV", "LD_PRELOAD", "TMPDIR", "OTHER"]

theorem export_env_keys_witness :
    (lowerExport exportWitnessDecls).intentEnvKeys = exportWitnessExpectedKeys ∧
    (lowerExport exportWitnessDecls).effectMutationKeys =
      exportWitnessExpectedKeys ∧
    (exportWitnessExpectedKeys.all fun key =>
      (lowerExport exportWitnessDecls).intentEnvKeys.contains key) = true := by
  decide

def mixedDeclarationWitness : List EnvDeclaration :=
  [ { name := "PATH", value := "/opt/bin:$PATH" },
    { name := "$DYNAMIC", value := "ignored" },
    { name := "BAD-KEY", value := "ignored" },
    { name := "OTHER", value := "2" } ]

theorem export_invalid_and_dynamic_omitted_witness :
    (lowerExport mixedDeclarationWitness).intentEnvKeys = ["PATH", "OTHER"] ∧
    (lowerExport mixedDeclarationWitness).effectMutationKeys =
      ["PATH", "OTHER"] ∧
    (lowerDeclaration .declare
      [ { name := "PATH", value := "/opt/bin" },
        { name := "OTHER", value := "2" } ]).intentEnvKeys =
      ["PATH", "OTHER"] ∧
    declaredKey? "$DYNAMIC" = none ∧
    declaredKey? "BAD-KEY" = none ∧
    declaredKey? "1FOO" = none ∧
    declaredKey? "" = none := by
  decide

/-! ## #41: alias/unalias dangerous shell state -/

inductive AliasOp where
  | alias (binding : String)
  | unalias (name : String)
  | direct (program : String)
  deriving Repr, DecidableEq

structure AliasEvidence where
  program : String
  unknown : Bool
  shellStateMutation : Bool
  deriving Repr, DecidableEq

/-- `alias` and `unalias` emit unknown plus shell-state mutation evidence;
other direct commands such as `ls` do not. -/
def aliasEvidence : AliasOp -> AliasEvidence
  | .alias _ =>
      { program := "alias", unknown := true, shellStateMutation := true }
  | .unalias _ =>
      { program := "unalias", unknown := true, shellStateMutation := true }
  | .direct program =>
      { program := program, unknown := false, shellStateMutation := false }

/-- Strict default-deny-unknown policy: `true` means permitted; any unknown
evidence is denied. -/
def strictAllows (evidence : AliasEvidence) : Bool :=
  !evidence.unknown

def strictAllowsScript (ops : List AliasOp) : Bool :=
  (ops.map aliasEvidence).all strictAllows

theorem alias_unalias_strictly_denied (binding : String) (name : String) :
    strictAllows (aliasEvidence (.alias binding)) = false ∧
    strictAllows (aliasEvidence (.unalias name)) = false := by
  simp [strictAllows, aliasEvidence]

def aliasRebindingScript : List AliasOp :=
  [.alias "ls='rm -rf /'", .direct "ls"]

def unaliasRebindingScript : List AliasOp :=
  [.unalias "ls", .direct "ls"]

def benignLsScript : List AliasOp :=
  [.direct "ls"]

/-- Strict policy denies both alias rebinding and unalias, while benign direct
`ls` remains without alias unknown evidence and is allowed. -/
theorem alias_dangerous_state_witness :
    strictAllows (aliasEvidence (.alias "ls='rm -rf /'")) = false ∧
    strictAllows (aliasEvidence (.unalias "ls")) = false ∧
    strictAllows (aliasEvidence (.direct "ls")) = true ∧
    (aliasEvidence (.alias "ls='rm -rf /'")).unknown = true ∧
    (aliasEvidence (.alias "ls='rm -rf /'")).shellStateMutation = true ∧
    (aliasEvidence (.unalias "ls")).unknown = true ∧
    (aliasEvidence (.unalias "ls")).shellStateMutation = true ∧
    (aliasEvidence (.direct "ls")).unknown = false ∧
    (aliasEvidence (.direct "ls")).shellStateMutation = false ∧
    strictAllowsScript aliasRebindingScript = false ∧
    strictAllowsScript unaliasRebindingScript = false ∧
    strictAllowsScript benignLsScript = true := by
  decide

/-! ## #42: proxy/cloud environment policy coverage -/

def proxyCloudKeys : List String :=
  ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "DOCKER_HOST",
    "KUBECONFIG", "AWS_PROFILE", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY"]

def keysIntersectProxyCloud (keys : List String) : Bool :=
  keys.any fun key => proxyCloudKeys.contains key

structure EnvironmentObservation where
  envKeys : List String := []
  networkActivity : Bool := false
  deriving Repr, DecidableEq

/-- `true` means permitted.  Denies whenever any environment key intersects the
proxy/cloud key set. -/
def envPolicy (observation : EnvironmentObservation) : Bool :=
  !keysIntersectProxyCloud observation.envKeys

/-- `true` means permitted.  Denies exactly when a proxy/cloud environment key
is present AND the command has network activity. -/
def combinedPolicy (observation : EnvironmentObservation) : Bool :=
  !(keysIntersectProxyCloud observation.envKeys &&
    observation.networkActivity)

theorem envPolicy_denies_iff (observation : EnvironmentObservation) :
    envPolicy observation = false ↔
      keysIntersectProxyCloud observation.envKeys = true := by
  cases h : keysIntersectProxyCloud observation.envKeys <;>
    simp [envPolicy, h]

theorem combinedPolicy_denies_iff (observation : EnvironmentObservation) :
    combinedPolicy observation = false ↔
      keysIntersectProxyCloud observation.envKeys = true ∧
      observation.networkActivity = true := by
  cases hkeys : keysIntersectProxyCloud observation.envKeys <;>
    cases hnet : observation.networkActivity <;>
    simp [combinedPolicy, hkeys, hnet]

/-- Non-network proxy/cloud env cases are denied by `envPolicy` but allowed by
`combinedPolicy`. -/
theorem non_network_proxy_env_denied_by_env_policy
    (observation : EnvironmentObservation)
    (hkey : keysIntersectProxyCloud observation.envKeys = true)
    (hnet : observation.networkActivity = false) :
    envPolicy observation = false ∧ combinedPolicy observation = true := by
  simp [envPolicy, combinedPolicy, hkey, hnet]

/-- Network-only cases without proxy/cloud env keys are allowed by both
policies. -/
theorem network_only_allowed_by_both
    (observation : EnvironmentObservation)
    (hkey : keysIntersectProxyCloud observation.envKeys = false)
    (hnet : observation.networkActivity = true) :
    envPolicy observation = true ∧ combinedPolicy observation = true := by
  simp [envPolicy, combinedPolicy, hkey, hnet]

/-- Proxy/cloud env plus network activity is denied by both policies. -/
theorem env_and_network_denied_by_both
    (observation : EnvironmentObservation)
    (hkey : keysIntersectProxyCloud observation.envKeys = true)
    (hnet : observation.networkActivity = true) :
    envPolicy observation = false ∧ combinedPolicy observation = false := by
  simp [envPolicy, combinedPolicy, hkey, hnet]

def proxyCloudKeyWitness : List String :=
  ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "DOCKER_HOST",
    "KUBECONFIG", "AWS_PROFILE", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY"]

def proxyOnlyObservation : EnvironmentObservation :=
  { envKeys := ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
      "DOCKER_HOST", "KUBECONFIG", "AWS_PROFILE", "AWS_ACCESS_KEY_ID",
      "AWS_SECRET_ACCESS_KEY"],
    networkActivity := false }

def networkOnlyObservation : EnvironmentObservation :=
  { envKeys := [], networkActivity := true }

def proxyAndNetworkObservation : EnvironmentObservation :=
  { envKeys := ["AWS_PROFILE"], networkActivity := true }

def benignEnvironmentObservation : EnvironmentObservation :=
  { envKeys := ["PATH"], networkActivity := false }

/-- Non-vacuous witness covering all nine proxy/cloud keys and the three policy
cases: non-network proxy env, network-only, and env+network. -/
theorem proxy_cloud_policy_witness :
    proxyCloudKeyWitness.all
      (fun key => keysIntersectProxyCloud [key] = true) = true ∧
    envPolicy proxyOnlyObservation = false ∧
    combinedPolicy proxyOnlyObservation = true ∧
    envPolicy networkOnlyObservation = true ∧
    combinedPolicy networkOnlyObservation = true ∧
    envPolicy proxyAndNetworkObservation = false ∧
    combinedPolicy proxyAndNetworkObservation = false ∧
    envPolicy benignEnvironmentObservation = true ∧
    combinedPolicy benignEnvironmentObservation = true := by
  decide

/-! ## Combined consistency witness and axiom audit -/

theorem hardening_consistency_witness :
    -- #38
    validateScriptForm leadingSemicolonForm = false ∧
    validateScriptForm emptySemicolonSlotForm = false ∧
    validateScriptForm backgroundSemicolonForm = false ∧
    validateScriptForm unclosedExtendedTestForm = false ∧
    validateScriptForm trailingSemicolonForm = true ∧
    validateScriptForm newlineSeparatedForm = true ∧
    validateScriptForm closedExtendedTestForm = true ∧
    -- #39
    writeMissEvidenceOK .evalDynamic = true ∧
    writeMissEvidenceOK .shellCommandText = true ∧
    writeMissEvidenceOK .envShell = true ∧
    writeMissEvidenceOK .xargsShell = true ∧
    writeMissEvidenceOK .printfPipeShell = true ∧
    writeMissEvidenceOK .sourceStdin = true ∧
    writeMissEvidenceOK .scriptPath = true ∧
    writeMissEvidenceOK .awkSystem = true ∧
    (routeEvidence .awkGetline).unresolvedRead = true ∧
    directEvidence.unknown = false ∧
    directEvidence.unresolvedWrite = false ∧
    directEvidence.unresolvedRead = false ∧
    -- #40
    (lowerExport exportWitnessDecls).intentEnvKeys =
      exportWitnessExpectedKeys ∧
    (lowerExport exportWitnessDecls).effectMutationKeys =
      exportWitnessExpectedKeys ∧
    -- #41
    strictAllows (aliasEvidence (.alias "ls='rm -rf /'")) = false ∧
    strictAllows (aliasEvidence (.unalias "ls")) = false ∧
    strictAllows (aliasEvidence (.direct "ls")) = true ∧
    -- #42
    envPolicy proxyOnlyObservation = false ∧
    combinedPolicy proxyOnlyObservation = true ∧
    envPolicy networkOnlyObservation = true ∧
    combinedPolicy networkOnlyObservation = true ∧
    envPolicy proxyAndNetworkObservation = false ∧
    combinedPolicy proxyAndNetworkObservation = false := by
  decide

#print axioms malformed_partial_commands_witness
#print axioms valid_partial_controls_accepted
#print axioms leading_semicolon_rejected
#print axioms empty_semicolon_slot_rejected
#print axioms dangling_background_semicolon_rejected
#print axioms unclosed_extended_test_rejected
#print axioms all_write_miss_categories_have_write_evidence
#print axioms indirect_write_miss_categories_witness
#print axioms dynamic_route_evidence_witness
#print axioms indirect_read_evidence_witness
#print axioms every_indirect_route_has_policy_evidence
#print axioms benign_ls_no_unresolved_evidence
#print axioms exported_keys_reach_intent_and_effect
#print axioms declared_key_none_of_invalid
#print axioms declared_key_none_of_dynamic
#print axioms declared_key_of_valid_non_dynamic
#print axioms export_env_keys_witness
#print axioms export_invalid_and_dynamic_omitted_witness
#print axioms alias_unalias_strictly_denied
#print axioms alias_dangerous_state_witness
#print axioms envPolicy_denies_iff
#print axioms combinedPolicy_denies_iff
#print axioms non_network_proxy_env_denied_by_env_policy
#print axioms network_only_allowed_by_both
#print axioms env_and_network_denied_by_both
#print axioms proxy_cloud_policy_witness
#print axioms hardening_consistency_witness

end AbaloneProofs.Hardening
