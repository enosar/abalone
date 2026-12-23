import AbaloneProofs.Invariants

/-!
# SSH Inline Remote-Command Policy Model (Lean 4)

This module abstractly models the policy-visible evidence produced when an
SSH transport intent carries an inline remote command, e.g.

* `ssh user@prod cat /etc/passwd`
* `ssh user@prod 'cat /etc/passwd'`

Lowering merges the remote command's effects/intents/paths into the SSH intent
while exposing the SSH transport hosts separately from network domains that
come only from the remote command.  A policy can forbid SSH to a blocked host
whose remote command touches a protected path, and remote-command network
domains do not become transport hosts.

The specification is intentionally abstract and is not mechanically extracted
from Rust.  Name mappings are documented in `lean/README.md`.
-/

namespace AbaloneProofs

/-! ## Remote command status and transport intent -/

/-- Outcome of parsing/lowering the inline SSH remote command.  Any status other
than `parsed` is fail-closed (`marksUnknown = true`). -/
inductive RemoteStatus where
  | parsed
  | parseFailed
  | nestingLimit
  | unresolvedDynamic
  deriving Repr, DecidableEq

namespace RemoteStatus

/-- Whether this status must add an unknown/fail-closed effect. -/
def marksUnknown : RemoteStatus -> Bool
  | .parsed => false
  | .parseFailed => true
  | .nestingLimit => true
  | .unresolvedDynamic => true

theorem marksUnknown_eq_true_iff (status : RemoteStatus) :
    status.marksUnknown = true ↔ status ≠ .parsed := by
  cases status <;> simp [marksUnknown]

end RemoteStatus

/--
Inline remote command attached to an SSH transport intent.  `quoted` records
whether the remote command was passed as a quoted argument; lowering produces
the same policy-visible evidence regardless of quoting once the command text is
parsed.  `paths`, `intents`, and `networkDomains` are the remote command's own
contribution; they are empty when parsing fails or the command is unresolved.
-/
structure RemoteCommand where
  text : String
  quoted : Bool := false
  status : RemoteStatus := .parsed
  intents : List IntentKind := []
  paths : List String := []
  networkDomains : List String := []
  deriving Repr, DecidableEq

/--
Policy-visible evidence for an SSH intent.  `remoteHosts` contains only SSH
transport hosts; `mergedDomains` contains the union of transport network
domains and remote-command network domains.  The two fields are deliberately
separate so a remote command's network traffic cannot masquerade as an SSH
destination host.
-/
structure SshEvidence where
  program : String
  remoteHosts : List String
  remotePaths : List String
  remoteIntents : List IntentKind
  mergedDomains : List String
  unknown : Bool
  deriving Repr, DecidableEq

/--
SSH transport intent.  The destination fields describe the SSH transport host
(`destinationHost` plus an optional `user@` prefix in `destinationUser`); a
`HostName` override adds a second transport host.  `port`, `forwarding`,
`logFiles`, and `transportDomains` model pre-existing local SSH behavior that
lowering must leave intact.  The inline remote command is optional.
-/
structure SshTransport where
  destinationHost : String
  destinationUser : Option String := none
  program : String := "ssh"
  hostNameOverride : Option String := none
  port : Option Nat := none
  forwarding : Bool := false
  logFiles : List String := []
  transportDomains : List String := []
  remoteCommand : Option RemoteCommand := none
  deriving Repr, DecidableEq

namespace SshTransport

/-- SSH transport hosts: the destination host and, when configured, the
`HostName` override.  User prefixes and remote-command network domains are not
transport hosts. -/
def remoteHosts (t : SshTransport) : List String :=
  match t.hostNameOverride with
  | none => [t.destinationHost]
  | some hostName => [t.destinationHost, hostName]

/--
Policy-visible evidence produced by lowering an SSH transport intent with its
optional inline remote command.  Transport evidence (`program` and
`transportDomains` inside `mergedDomains`) is always preserved; `remoteHosts`
contains the transport hosts only when an inline remote command is present and
is empty otherwise.  Remote command paths/intents/network domains are merged
in, while `unknown` is true exactly when the remote command status is not
`parsed`.
-/
def evidence (t : SshTransport) : SshEvidence :=
  match t.remoteCommand with
  | none =>
      { program := t.program,
        remoteHosts := [],
        remotePaths := [],
        remoteIntents := [],
        mergedDomains := t.transportDomains,
        unknown := false }
  | some rc =>
      { program := t.program,
        remoteHosts := t.remoteHosts,
        remotePaths := rc.paths,
        remoteIntents := rc.intents,
        mergedDomains := t.transportDomains ++ rc.networkDomains,
        unknown := rc.status.marksUnknown }

theorem remoteHosts_contains_destination (t : SshTransport) :
    t.destinationHost ∈ t.remoteHosts := by
  unfold remoteHosts
  cases t.hostNameOverride <;> simp

theorem remoteHosts_contains_hostNameOverride (t : SshTransport) (hostName : String)
    (hOverride : t.hostNameOverride = some hostName) :
    hostName ∈ t.remoteHosts := by
  unfold remoteHosts
  simp [hOverride]

theorem remoteHosts_eq_destination_of_none (t : SshTransport)
    (hNone : t.hostNameOverride = none) :
    t.remoteHosts = [t.destinationHost] := by
  simp [remoteHosts, hNone]

end SshTransport

/-! ## Policy predicate and soundness -/

/--
SSH host/path policy: `blockedHosts` and `protectedPaths` are the policy's
listed SSH transport hosts and protected filesystem paths.  `blockUnknown`
controls whether unknown remote-command results are additionally forbidden
(fail closed; default true).
-/
structure SshPolicy where
  blockedHosts : List String
  protectedPaths : List String
  blockUnknown : Bool := true
  deriving Repr, DecidableEq

namespace SshPolicy

/-- Some transport host of the evidence is in the policy's blocked host list. -/
def hostCondition (p : SshPolicy) (e : SshEvidence) : Bool :=
  e.remoteHosts.any (fun host => p.blockedHosts.contains host)

theorem hostCondition_eq_true_iff (p : SshPolicy) (e : SshEvidence) :
    p.hostCondition e = true ↔
      ∃ host ∈ e.remoteHosts, host ∈ p.blockedHosts := by
  unfold hostCondition
  constructor
  · intro h
    obtain ⟨host, hMem, hContains⟩ := List.any_eq_true.mp h
    exact ⟨host, hMem, List.elem_iff.mp hContains⟩
  · rintro ⟨host, hMem, hBlocked⟩
    exact List.any_eq_true.mpr ⟨host, hMem, List.elem_iff.mpr hBlocked⟩

/--
Exact host-and-path policy predicate: an SSH intent is forbidden when its
program is `ssh`, at least one transport host is in `blockedHosts`, and at
least one path contributed by the lowered remote command is in
`protectedPaths`.
-/
def hostPathForbidden (p : SshPolicy) (e : SshEvidence) : Bool :=
  (e.program == "ssh") && p.hostCondition e &&
    e.remotePaths.any (fun path => p.protectedPaths.contains path)

theorem hostPathForbidden_eq_true_iff (p : SshPolicy) (e : SshEvidence) :
    p.hostPathForbidden e = true ↔
      e.program = "ssh" ∧
        (∃ host ∈ e.remoteHosts, host ∈ p.blockedHosts) ∧
        (∃ path ∈ e.remotePaths, path ∈ p.protectedPaths) := by
  unfold hostPathForbidden
  rw [Bool.and_eq_true, Bool.and_eq_true]
  constructor
  · rintro ⟨⟨hProg, hHosts⟩, hPaths⟩
    refine ⟨?_, ?_, ?_⟩
    · simpa using hProg
    · exact (hostCondition_eq_true_iff p e).mp hHosts
    · obtain ⟨path, hMem, hContains⟩ := List.any_eq_true.mp hPaths
      exact ⟨path, hMem, List.elem_iff.mp hContains⟩
  · rintro ⟨hProg, hHosts, path, hMem, hProtected⟩
    refine ⟨⟨?_, (hostCondition_eq_true_iff p e).mpr hHosts⟩, ?_⟩
    · simp [hProg]
    · exact List.any_eq_true.mpr
        ⟨path, hMem, List.elem_iff.mpr hProtected⟩

/-- Soundness of the exact host-and-path policy predicate: if it forbids an
intent, the program is `ssh` and the evidence carries a listed transport host
and a protected remote path. -/
theorem hostPathForbidden_sound (p : SshPolicy) (e : SshEvidence)
    (hForbidden : p.hostPathForbidden e = true) :
    e.program = "ssh" ∧
      (∃ host ∈ e.remoteHosts, host ∈ p.blockedHosts) ∧
      (∃ path ∈ e.remotePaths, path ∈ p.protectedPaths) :=
  (hostPathForbidden_eq_true_iff p e).mp hForbidden

/--
Overall policy decision: the exact host-and-path predicate, plus fail-closed
forbidding of unknown remote-command evidence when `blockUnknown` is enabled.
-/
def forbids (p : SshPolicy) (e : SshEvidence) : Bool :=
  p.hostPathForbidden e || (p.blockUnknown && e.unknown)

theorem forbids_eq_true_iff (p : SshPolicy) (e : SshEvidence) :
    p.forbids e = true ↔
      p.hostPathForbidden e = true ∨
        (p.blockUnknown = true ∧ e.unknown = true) := by
  unfold forbids
  rw [Bool.or_eq_true, Bool.and_eq_true]

theorem forbids_sound (p : SshPolicy) (e : SshEvidence)
    (hForbidden : p.forbids e = true) :
    p.hostPathForbidden e = true ∨
      (p.blockUnknown = true ∧ e.unknown = true) :=
  (forbids_eq_true_iff p e).mp hForbidden

/-- Unknown evidence is rejected whenever fail-closed blocking is enabled. -/
theorem unknown_fail_closed (p : SshPolicy) (e : SshEvidence)
    (hBlock : p.blockUnknown = true) (hUnknown : e.unknown = true) :
    p.forbids e = true := by
  unfold forbids
  simp [hBlock, hUnknown]

/-- Host attribution separation: the host condition depends only on
`remoteHosts`, not on `mergedDomains`. -/
theorem hostCondition_ignores_mergedDomains (p : SshPolicy) (e : SshEvidence)
    (domains : List String) :
    p.hostCondition { e with mergedDomains := domains } = p.hostCondition e := rfl

theorem hostPathForbidden_ignores_mergedDomains (p : SshPolicy) (e : SshEvidence)
    (domains : List String) :
    p.hostPathForbidden { e with mergedDomains := domains } =
      p.hostPathForbidden e := rfl

/--
A domain that is only in `mergedDomains` and not in `remoteHosts` cannot
satisfy the host condition, even when that domain is the sole blocked host.
-/
theorem remote_domain_does_not_satisfy_host_condition
    (p : SshPolicy) (e : SshEvidence) (domain : String)
    (hBlocked : p.blockedHosts = [domain])
    (hNotHost : domain ∉ e.remoteHosts) :
    p.hostCondition e = false := by
  cases hCondition : p.hostCondition e with
  | false => rfl
  | true =>
      obtain ⟨host, hMem, hHostBlocked⟩ :=
        (hostCondition_eq_true_iff p e).mp hCondition
      rw [hBlocked] at hHostBlocked
      have hEq : host = domain := by simpa using hHostBlocked
      exact absurd (hEq ▸ hMem) hNotHost

/--
If a blocked domain occurs in `mergedDomains` but not in `remoteHosts`, the
host-and-path predicate is false regardless of `remotePaths`.
-/
theorem merged_domain_not_remote_host_not_forbidden
    (p : SshPolicy) (e : SshEvidence) (domain : String)
    (hMerged : domain ∈ e.mergedDomains)
    (hNotHost : domain ∉ e.remoteHosts)
    (hBlocked : p.blockedHosts = [domain]) :
    domain ∈ e.mergedDomains ∧ p.hostPathForbidden e = false := by
  have hHost := remote_domain_does_not_satisfy_host_condition p e domain hBlocked hNotHost
  refine ⟨hMerged, ?_⟩
  unfold hostPathForbidden
  simp [hHost]

end SshPolicy

/-! ## Lowering soundness, fail-closed merging, and preservation -/

/-- Lowering preserves the transport program. -/
theorem evidence_program (t : SshTransport) :
    t.evidence.program = t.program := by
  unfold SshTransport.evidence
  cases t.remoteCommand <;> rfl

/-- With an inline remote command, lowering preserves the SSH transport hosts. -/
theorem evidence_remoteHosts (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc) :
    t.evidence.remoteHosts = t.remoteHosts := by
  unfold SshTransport.evidence
  rw [hSome]

/-- Without an inline remote command, `remoteHosts` stays empty. -/
theorem evidence_no_remote_remoteHosts (t : SshTransport)
    (hNone : t.remoteCommand = none) :
    t.evidence.remoteHosts = [] := by
  unfold SshTransport.evidence
  rw [hNone]

/-- Transport network domains remain policy-visible in `mergedDomains`. -/
theorem transport_domains_subset_merged (t : SshTransport) (domain : String)
    (hMem : domain ∈ t.transportDomains) :
    domain ∈ t.evidence.mergedDomains := by
  unfold SshTransport.evidence
  cases t.remoteCommand with
  | none => exact hMem
  | some rc => simp [hMem]

/-- Evidence exactly merges transport and remote network domains. -/
theorem merged_domains_append (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc) :
    t.evidence.mergedDomains = t.transportDomains ++ rc.networkDomains := by
  unfold SshTransport.evidence
  rw [hSome]

/-- Remote-command paths are merged into the SSH evidence. -/
theorem remote_paths_merged (t : SshTransport) (rc : RemoteCommand) (path : String)
    (hSome : t.remoteCommand = some rc) (hMem : path ∈ rc.paths) :
    path ∈ t.evidence.remotePaths := by
  unfold SshTransport.evidence
  rw [hSome]
  exact hMem

/-- Remote-command intents are merged into the SSH evidence. -/
theorem remote_intents_merged (t : SshTransport) (rc : RemoteCommand)
    (kind : IntentKind) (hSome : t.remoteCommand = some rc)
    (hMem : kind ∈ rc.intents) :
    kind ∈ t.evidence.remoteIntents := by
  unfold SshTransport.evidence
  rw [hSome]
  exact hMem

/-- Remote-command network domains are policy-visible through `mergedDomains`. -/
theorem remote_network_domains_merged (t : SshTransport) (rc : RemoteCommand)
    (domain : String) (hSome : t.remoteCommand = some rc)
    (hMem : domain ∈ rc.networkDomains) :
    domain ∈ t.evidence.mergedDomains := by
  rw [merged_domains_append t rc hSome]
  simp [hMem]

/-- `unknown` is set exactly by a remote command whose status is not `parsed`. -/
theorem evidence_unknown_iff (t : SshTransport) :
    t.evidence.unknown = true ↔
      ∃ rc, t.remoteCommand = some rc ∧ rc.status.marksUnknown = true := by
  cases hSome : t.remoteCommand with
  | none => simp [SshTransport.evidence, hSome]
  | some rc => simp [SshTransport.evidence, hSome]

theorem evidence_unknown_of_marksUnknown (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc)
    (hMark : rc.status.marksUnknown = true) :
    t.evidence.unknown = true := by
  unfold SshTransport.evidence
  rw [hSome]
  exact hMark

/-- Merging a failing remote command preserves transport evidence and records
`unknown = true` (fail closed). -/
theorem merge_unknown_preserves_transport_evidence
    (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc)
    (hMark : rc.status.marksUnknown = true) :
    t.evidence.program = t.program ∧
      t.evidence.remoteHosts = t.remoteHosts ∧
      t.evidence.unknown = true :=
  ⟨evidence_program t, evidence_remoteHosts t rc hSome,
    evidence_unknown_of_marksUnknown t rc hSome hMark⟩

theorem parse_failure_unknown (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc) (hStatus : rc.status = .parseFailed) :
    t.evidence.unknown = true := by
  apply evidence_unknown_of_marksUnknown t rc hSome
  simp [hStatus, RemoteStatus.marksUnknown]

theorem nesting_limit_unknown (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc) (hStatus : rc.status = .nestingLimit) :
    t.evidence.unknown = true := by
  apply evidence_unknown_of_marksUnknown t rc hSome
  simp [hStatus, RemoteStatus.marksUnknown]

theorem unresolved_dynamic_unknown (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc)
    (hStatus : rc.status = .unresolvedDynamic) :
    t.evidence.unknown = true := by
  apply evidence_unknown_of_marksUnknown t rc hSome
  simp [hStatus, RemoteStatus.marksUnknown]

theorem parse_failure_preserves_transport_evidence
    (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc) (hStatus : rc.status = .parseFailed) :
    t.evidence.program = t.program ∧
      t.evidence.remoteHosts = t.remoteHosts ∧
      t.evidence.unknown = true := by
  apply merge_unknown_preserves_transport_evidence t rc hSome
  simp [hStatus, RemoteStatus.marksUnknown]

theorem nesting_limit_preserves_transport_evidence
    (t : SshTransport) (rc : RemoteCommand)
    (hSome : t.remoteCommand = some rc) (hStatus : rc.status = .nestingLimit) :
    t.evidence.program = t.program ∧
      t.evidence.remoteHosts = t.remoteHosts ∧
      t.evidence.unknown = true := by
  apply merge_unknown_preserves_transport_evidence t rc hSome
  simp [hStatus, RemoteStatus.marksUnknown]

/--
Lowered SSH intent retaining the merged evidence plus pre-existing local SSH
behavior (network target/port, forwarding, and log files).
-/
structure LoweredSsh where
  evidence : SshEvidence
  intents : List IntentKind
  port : Option Nat
  forwarding : Bool
  logFiles : List String
  deriving Repr, DecidableEq

namespace SshTransport

/-- Lower an SSH transport intent into a lowered SSH command intent.  Remote
command intents merge into the intent list; local transport fields are carried
unchanged. -/
def lower (t : SshTransport) : LoweredSsh :=
  { evidence := t.evidence,
    intents := t.evidence.remoteIntents,
    port := t.port,
    forwarding := t.forwarding,
    logFiles := t.logFiles }

theorem lower_evidence_eq (t : SshTransport) :
    t.lower.evidence = t.evidence := rfl

theorem lower_intents_eq_remoteIntents (t : SshTransport) :
    t.lower.intents = t.evidence.remoteIntents := rfl

/-- Existing local SSH behavior (port, forwarding, and log files) is preserved
by lowering. -/
theorem lower_preserves_local_ssh_behavior (t : SshTransport) :
    t.lower.port = t.port ∧
      t.lower.forwarding = t.forwarding ∧
      t.lower.logFiles = t.logFiles :=
  ⟨rfl, rfl, rfl⟩

end SshTransport

/--
IR program with an optional SSH transport intent.  A non-SSH program has no
transport intent and is never forbidden by the SSH remote-command policy.
-/
structure IrProgram where
  program : String := "ssh"
  transport : Option SshTransport := none
  deriving Repr, DecidableEq

namespace IrProgram

/-- Evidence when the program carries a transport intent. -/
def evidence? (ir : IrProgram) : Option SshEvidence :=
  match ir.transport with
  | none => none
  | some t => some t.evidence

/-- Apply the host-and-path predicate to the program's transport intent. -/
def hostPathForbidden (p : SshPolicy) (ir : IrProgram) : Bool :=
  match ir.transport with
  | none => false
  | some t => p.hostPathForbidden t.evidence

/-- Apply the full policy (host/path plus fail-closed unknown) to the transport
intent. -/
def forbids (p : SshPolicy) (ir : IrProgram) : Bool :=
  match ir.transport with
  | none => false
  | some t => p.forbids t.evidence

theorem hostPathForbidden_sound (p : SshPolicy) (ir : IrProgram)
    (hForbidden : ir.hostPathForbidden p = true) :
    ∃ t, ir.transport = some t ∧
      t.evidence.program = "ssh" ∧
      (∃ host ∈ t.evidence.remoteHosts, host ∈ p.blockedHosts) ∧
      (∃ path ∈ t.evidence.remotePaths, path ∈ p.protectedPaths) := by
  cases hTransport : ir.transport with
  | none =>
      simp [IrProgram.hostPathForbidden, hTransport] at hForbidden
  | some t =>
      have hEvidence : p.hostPathForbidden t.evidence = true := by
        simpa [IrProgram.hostPathForbidden, hTransport] using hForbidden
      obtain ⟨hProgram, hHosts, hPaths⟩ :=
        SshPolicy.hostPathForbidden_sound p t.evidence hEvidence
      exact ⟨t, rfl, hProgram, hHosts, hPaths⟩

theorem forbids_sound (p : SshPolicy) (ir : IrProgram)
    (hForbidden : ir.forbids p = true) :
    ∃ t, ir.transport = some t ∧
      (p.hostPathForbidden t.evidence = true ∨
        (p.blockUnknown = true ∧ t.evidence.unknown = true)) := by
  cases hTransport : ir.transport with
  | none =>
      simp [IrProgram.forbids, hTransport] at hForbidden
  | some t =>
      have hEvidence : p.forbids t.evidence = true := by
        simpa [IrProgram.forbids, hTransport] using hForbidden
      exact ⟨t, rfl, SshPolicy.forbids_sound p t.evidence hEvidence⟩

theorem without_transport_not_forbidden (p : SshPolicy) (ir : IrProgram)
    (hNoTransport : ir.transport = none) :
    ir.hostPathForbidden p = false ∧ ir.forbids p = false := by
  simp [IrProgram.hostPathForbidden, IrProgram.forbids, hNoTransport]

end IrProgram

/-! ## Executable witnesses -/

/-- Policy blocking `prod` and `staging` for `/etc/passwd`. -/
def sshWitnessPolicy : SshPolicy :=
  { blockedHosts := ["prod", "staging"], protectedPaths := ["/etc/passwd"] }

/-- Policy blocking only `prod` for `/etc/passwd`. -/
def witnessProdOnlyPolicy : SshPolicy :=
  { blockedHosts := ["prod"], protectedPaths := ["/etc/passwd"] }

/-- A parsed `cat /etc/passwd` remote command. -/
def witnessPasswdRemoteCommand : RemoteCommand :=
  { text := "cat /etc/passwd",
    quoted := false,
    status := .parsed,
    intents := [.readFiles],
    paths := ["/etc/passwd"] }

/-- `ssh user@prod cat /etc/passwd` (unquoted remote command). -/
def witnessUnquotedTransport : SshTransport :=
  { destinationHost := "prod",
    destinationUser := some "user",
    remoteCommand := some witnessPasswdRemoteCommand }

/-- `ssh user@prod 'cat /etc/passwd'` (quoted remote command). -/
def witnessQuotedTransport : SshTransport :=
  { destinationHost := "prod",
    destinationUser := some "user",
    remoteCommand := some { witnessPasswdRemoteCommand with quoted := true } }

/-- `ssh prod cat /etc/passwd` with a listed host but unrelated path `/etc/hosts`. -/
def witnessUnrelatedPathTransport : SshTransport :=
  { destinationHost := "prod",
    remoteCommand := some
      { text := "cat /etc/hosts",
        status := .parsed,
        intents := [.readFiles],
        paths := ["/etc/hosts"] } }

/-- Unlisted host `dev` reading `/etc/passwd`. -/
def witnessUnlistedHostTransport : SshTransport :=
  { destinationHost := "dev",
    remoteCommand := some witnessPasswdRemoteCommand }

/-- `ssh user@prod` with no remote command. -/
def witnessNoRemoteTransport : SshTransport :=
  { destinationHost := "prod",
    destinationUser := some "user",
    remoteCommand := none }

/-- `ssh dev "curl prod && cat /etc/passwd"`: the remote command has network
domain `prod` and path `/etc/passwd`, but the SSH transport host is `dev`. -/
def witnessRemoteDomainTransport : SshTransport :=
  { destinationHost := "dev",
    remoteCommand := some
      { text := "curl prod && cat /etc/passwd",
        quoted := true,
        status := .parsed,
        intents := [.networkSend, .readFiles],
        paths := ["/etc/passwd"],
        networkDomains := ["prod"] } }

/-- Alias plus `HostName` override exposes both transport hosts. -/
def witnessHostNameOverrideTransport : SshTransport :=
  { destinationHost := "prod",
    hostNameOverride := some "prod.example.internal",
    remoteCommand := some witnessPasswdRemoteCommand }

/-- Remote command parse failure. -/
def witnessParseFailureTransport : SshTransport :=
  { destinationHost := "prod",
    remoteCommand := some
      { text := "cat /etc/passwd |",
        status := .parseFailed } }

/-- Excessive SSH nesting limit. -/
def witnessNestingLimitTransport : SshTransport :=
  { destinationHost := "prod",
    remoteCommand := some
      { text := "ssh prod ssh prod ssh prod cat /etc/passwd",
        status := .nestingLimit } }

/-- Dynamic/unresolved remote command text. -/
def witnessUnresolvedTransport : SshTransport :=
  { destinationHost := "prod",
    remoteCommand := some
      { text := "cat $TARGET",
        status := .unresolvedDynamic } }

/-- Transport with pre-existing local SSH behavior to preserve. -/
def witnessLocalTransport : SshTransport :=
  { destinationHost := "prod",
    port := some 2222,
    forwarding := true,
    logFiles := ["/tmp/ssh.log"],
    transportDomains := ["prod.internal"],
    remoteCommand := some witnessPasswdRemoteCommand }

def witnessUnquotedEvidence : SshEvidence := witnessUnquotedTransport.evidence
def witnessQuotedEvidence : SshEvidence := witnessQuotedTransport.evidence
def witnessUnrelatedPathEvidence : SshEvidence :=
  witnessUnrelatedPathTransport.evidence
def witnessUnlistedHostEvidence : SshEvidence := witnessUnlistedHostTransport.evidence
def witnessNoRemoteEvidence : SshEvidence := witnessNoRemoteTransport.evidence
def witnessRemoteDomainEvidence : SshEvidence :=
  witnessRemoteDomainTransport.evidence
def witnessHostNameOverrideEvidence : SshEvidence :=
  witnessHostNameOverrideTransport.evidence
def witnessParseFailureEvidence : SshEvidence :=
  witnessParseFailureTransport.evidence
def witnessNestingLimitEvidence : SshEvidence :=
  witnessNestingLimitTransport.evidence
def witnessUnresolvedEvidence : SshEvidence := witnessUnresolvedTransport.evidence

/-- Witness: `ssh user@prod cat /etc/passwd` is forbidden by the policy that
blocks `prod`/`staging` and `/etc/passwd`. -/
theorem ssh_unquoted_remote_witness :
    witnessUnquotedEvidence.program = "ssh" ∧
      witnessUnquotedEvidence.remoteHosts = ["prod"] ∧
      witnessUnquotedEvidence.remotePaths = ["/etc/passwd"] ∧
      witnessUnquotedEvidence.remoteIntents = [.readFiles] ∧
      witnessUnquotedEvidence.unknown = false ∧
      sshWitnessPolicy.forbids witnessUnquotedEvidence = true := by
  decide

/-- Witness: the quoted form of the same remote command has identical
policy-visible evidence and is forbidden by the same policy. -/
theorem ssh_quoted_remote_witness :
    witnessQuotedEvidence = witnessUnquotedEvidence ∧
      sshWitnessPolicy.forbids witnessQuotedEvidence = true := by
  decide

/-- Witness: listed host `prod` reading unrelated path `/etc/hosts` is not
forbidden. -/
theorem ssh_listed_host_unrelated_path_witness :
    witnessUnrelatedPathEvidence.remoteHosts = ["prod"] ∧
      witnessUnrelatedPathEvidence.remotePaths = ["/etc/hosts"] ∧
      sshWitnessPolicy.forbids witnessUnrelatedPathEvidence = false := by
  decide

/-- Witness: unlisted host `dev` reading `/etc/passwd` is not forbidden. -/
theorem ssh_unlisted_host_witness :
    witnessUnlistedHostEvidence.remoteHosts = ["dev"] ∧
      witnessUnlistedHostEvidence.remotePaths = ["/etc/passwd"] ∧
      sshWitnessPolicy.forbids witnessUnlistedHostEvidence = false := by
  decide

/-- Witness: `ssh user@prod` with no remote command is not forbidden. -/
theorem ssh_no_remote_command_witness :
    witnessNoRemoteEvidence.remoteHosts = [] ∧
      witnessNoRemoteEvidence.remotePaths = [] ∧
      witnessNoRemoteEvidence.unknown = false ∧
      sshWitnessPolicy.forbids witnessNoRemoteEvidence = false := by
  decide

/--
Witness: `ssh dev "curl prod && cat /etc/passwd"` exposes `prod` in
`mergedDomains` and `/etc/passwd` in `remotePaths`, but `remoteHosts = ["dev"]`;
blocking host `prod` does not forbid it.
-/
theorem ssh_remote_domain_attribution_witness :
    witnessRemoteDomainEvidence.remoteHosts = ["dev"] ∧
      "prod" ∈ witnessRemoteDomainEvidence.mergedDomains ∧
      "prod" ∉ witnessRemoteDomainEvidence.remoteHosts ∧
      witnessRemoteDomainEvidence.remotePaths = ["/etc/passwd"] ∧
      witnessRemoteDomainEvidence.remoteIntents = [.networkSend, .readFiles] ∧
      witnessProdOnlyPolicy.hostPathForbidden witnessRemoteDomainEvidence = false ∧
      witnessProdOnlyPolicy.forbids witnessRemoteDomainEvidence = false := by
  decide

/-- Witness: a `HostName` override adds a second SSH transport host. -/
theorem ssh_hostname_override_witness :
    witnessHostNameOverrideEvidence.remoteHosts =
        ["prod", "prod.example.internal"] ∧
      ({ blockedHosts := ["prod.example.internal"],
         protectedPaths := ["/etc/passwd"] } : SshPolicy).forbids
        witnessHostNameOverrideEvidence = true := by
  decide

/-- Witness: parse failure sets `unknown = true`, preserves transport
evidence, and is forbidden fail-closed by the default policy. -/
theorem ssh_parse_failure_witness :
    witnessParseFailureEvidence.unknown = true ∧
      witnessParseFailureEvidence.program = "ssh" ∧
      witnessParseFailureEvidence.remoteHosts = ["prod"] ∧
      sshWitnessPolicy.forbids witnessParseFailureEvidence = true := by
  decide

/-- Witness: excessive nesting sets `unknown = true` and is forbidden
fail-closed. -/
theorem ssh_nesting_limit_witness :
    witnessNestingLimitEvidence.unknown = true ∧
      witnessNestingLimitEvidence.remoteHosts = ["prod"] ∧
      sshWitnessPolicy.forbids witnessNestingLimitEvidence = true := by
  decide

/-- Witness: dynamic/unresolved remote command sets `unknown = true` and is
forbidden fail-closed. -/
theorem ssh_unresolved_dynamic_witness :
    witnessUnresolvedEvidence.unknown = true ∧
      witnessUnresolvedEvidence.remoteHosts = ["prod"] ∧
      sshWitnessPolicy.forbids witnessUnresolvedEvidence = true := by
  decide

/-- Witness: lowering preserves pre-existing local SSH port, forwarding,
log-file behavior, and transport domains. -/
theorem ssh_local_behavior_witness :
    witnessLocalTransport.lower.port = some 2222 ∧
      witnessLocalTransport.lower.forwarding = true ∧
      witnessLocalTransport.lower.logFiles = ["/tmp/ssh.log"] ∧
      "prod.internal" ∈ witnessLocalTransport.evidence.mergedDomains ∧
      sshWitnessPolicy.forbids witnessLocalTransport.evidence = true := by
  decide

/-- Combined executable consistency witness covering reachable accept,
rejection, host-attribution separation, boundary, and fail-closed cases. -/
theorem ssh_consistency_witness :
    sshWitnessPolicy.forbids witnessUnquotedEvidence = true ∧
      sshWitnessPolicy.forbids witnessQuotedEvidence = true ∧
      sshWitnessPolicy.forbids witnessUnrelatedPathEvidence = false ∧
      sshWitnessPolicy.forbids witnessUnlistedHostEvidence = false ∧
      sshWitnessPolicy.forbids witnessNoRemoteEvidence = false ∧
      witnessProdOnlyPolicy.forbids witnessRemoteDomainEvidence = false ∧
      witnessParseFailureEvidence.unknown = true ∧
      sshWitnessPolicy.forbids witnessParseFailureEvidence = true ∧
      witnessNestingLimitEvidence.unknown = true ∧
      witnessUnresolvedEvidence.unknown = true := by
  decide

#print axioms SshPolicy.hostCondition_eq_true_iff
#print axioms SshPolicy.hostPathForbidden_eq_true_iff
#print axioms SshPolicy.hostPathForbidden_sound
#print axioms SshPolicy.forbids_eq_true_iff
#print axioms SshPolicy.forbids_sound
#print axioms SshPolicy.unknown_fail_closed
#print axioms SshPolicy.hostCondition_ignores_mergedDomains
#print axioms SshPolicy.hostPathForbidden_ignores_mergedDomains
#print axioms SshPolicy.remote_domain_does_not_satisfy_host_condition
#print axioms SshPolicy.merged_domain_not_remote_host_not_forbidden
#print axioms evidence_program
#print axioms evidence_remoteHosts
#print axioms evidence_no_remote_remoteHosts
#print axioms transport_domains_subset_merged
#print axioms merged_domains_append
#print axioms remote_paths_merged
#print axioms remote_intents_merged
#print axioms remote_network_domains_merged
#print axioms evidence_unknown_iff
#print axioms merge_unknown_preserves_transport_evidence
#print axioms parse_failure_unknown
#print axioms nesting_limit_unknown
#print axioms unresolved_dynamic_unknown
#print axioms parse_failure_preserves_transport_evidence
#print axioms nesting_limit_preserves_transport_evidence
#print axioms SshTransport.lower_preserves_local_ssh_behavior
#print axioms IrProgram.hostPathForbidden_sound
#print axioms IrProgram.forbids_sound
#print axioms IrProgram.without_transport_not_forbidden
#print axioms ssh_consistency_witness
#print axioms ssh_unquoted_remote_witness
#print axioms ssh_quoted_remote_witness
#print axioms ssh_listed_host_unrelated_path_witness
#print axioms ssh_unlisted_host_witness
#print axioms ssh_no_remote_command_witness
#print axioms ssh_remote_domain_attribution_witness
#print axioms ssh_hostname_override_witness
#print axioms ssh_parse_failure_witness
#print axioms ssh_nesting_limit_witness
#print axioms ssh_unresolved_dynamic_witness
#print axioms ssh_local_behavior_witness

end AbaloneProofs
