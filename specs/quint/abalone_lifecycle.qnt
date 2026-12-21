// Abalone Execution Lifecycle Formal Model (Quint)
// Models the state machine and core invariants:
//   - Authorization: No unauthorized operation may execute.
//   - Execution fidelity: The executed plan must correspond to the authorized IR/plan digest.
//   - Fail-closed: Unknown or unparsed inputs never receive authorization.
//   - Verification: No operation is classified as Success without mandatory postconditions.
//   - Evidence integrity: Summaries cannot alter sealed execution evidence.
//   - Remote honesty: Remote execution never claims unestablished guarantees.

module abalone_lifecycle {
  type Stage =
    | "Idle"
    | "Parsed"
    | "Planned"
    | "Authorized"
    | "Executed"
    | "Success"
    | "Failed"
    | "Rejected"
    | "Indeterminate"

  type GuaranteeLevel = int // 0=Unverified, 1=BestEffort, 2=RemotelyEnforced, 3=LocallyVerified

  var stage: Stage
  var planDigest: str
  var authorizedDigest: str
  var policyAllowed: bool
  var hasUnresolved: bool
  var mandatoryPostcondsPassed: bool
  var evidenceSealed: bool
  var evidenceDigest: str
  var isRemote: bool
  var hasTrustedRemoteRuntime: bool
  var claimedContainment: GuaranteeLevel
  var requiredContainment: GuaranteeLevel

  action init = all {
    stage' = "Idle",
    planDigest' = "",
    authorizedDigest' = "",
    policyAllowed' = false,
    hasUnresolved' = false,
    mandatoryPostcondsPassed' = false,
    evidenceSealed' = false,
    evidenceDigest' = "",
    isRemote' = false,
    hasTrustedRemoteRuntime' = false,
    claimedContainment' = 0,
    requiredContainment' = 0,
  }

  action parseAndPlan(digest: str, unresolved: bool, remote: bool, trustedRemote: bool, reqContain: GuaranteeLevel) = all {
    stage == "Idle",
    if (unresolved) all {
      // Fail-closed: unresolved expressions are rejected immediately
      stage' = "Rejected",
      planDigest' = "",
    } else all {
      stage' = "Planned",
      planDigest' = digest,
    },
    hasUnresolved' = unresolved,
    isRemote' = remote,
    hasTrustedRemoteRuntime' = trustedRemote,
    requiredContainment' = reqContain,
    claimedContainment' = if (remote) (if (trustedRemote) 2 else 0) else 3,
    authorizedDigest' = "",
    policyAllowed' = false,
    mandatoryPostcondsPassed' = false,
    evidenceSealed' = false,
    evidenceDigest' = "",
  }

  action authorize(cedarPermit: bool) = all {
    stage == "Planned",
    if (cedarPermit and (claimedContainment >= requiredContainment)) all {
      stage' = "Authorized",
      authorizedDigest' = planDigest,
      policyAllowed' = true,
    } else all {
      stage' = "Rejected",
      authorizedDigest' = "",
      policyAllowed' = false,
    },
    planDigest' = planDigest,
    hasUnresolved' = hasUnresolved,
    mandatoryPostcondsPassed' = false,
    evidenceSealed' = false,
    evidenceDigest' = "",
    isRemote' = isRemote,
    hasTrustedRemoteRuntime' = hasTrustedRemoteRuntime,
    claimedContainment' = claimedContainment,
    requiredContainment' = requiredContainment,
  }

  action mutatePlanAfterAuth(newDigest: str) = all {
    stage == "Authorized",
    newDigest != planDigest,
    planDigest' = newDigest,
    // Remaining state unchanged; execution must detect mismatch and reject
    stage' = stage,
    authorizedDigest' = authorizedDigest,
    policyAllowed' = policyAllowed,
    hasUnresolved' = hasUnresolved,
    mandatoryPostcondsPassed' = mandatoryPostcondsPassed,
    evidenceSealed' = evidenceSealed,
    evidenceDigest' = evidenceDigest,
    isRemote' = isRemote,
    hasTrustedRemoteRuntime' = hasTrustedRemoteRuntime,
    claimedContainment' = claimedContainment,
    requiredContainment' = requiredContainment,
  }

  action executeAndVerify(postcondsOk: bool, timedOut: bool, evDigest: str) = all {
    stage == "Authorized",
    if (not(policyAllowed) or planDigest != authorizedDigest) all {
      stage' = "Rejected",
      evidenceSealed' = false,
      evidenceDigest' = "",
      mandatoryPostcondsPassed' = false,
    } else if (timedOut) all {
      stage' = "Indeterminate",
      mandatoryPostcondsPassed' = false,
      evidenceSealed' = true,
      evidenceDigest' = evDigest,
    } else if (postcondsOk) all {
      stage' = "Success",
      mandatoryPostcondsPassed' = true,
      evidenceSealed' = true,
      evidenceDigest' = evDigest,
    } else all {
      stage' = "Failed",
      mandatoryPostcondsPassed' = false,
      evidenceSealed' = true,
      evidenceDigest' = evDigest,
    },
    planDigest' = planDigest,
    authorizedDigest' = authorizedDigest,
    policyAllowed' = policyAllowed,
    hasUnresolved' = hasUnresolved,
    isRemote' = isRemote,
    hasTrustedRemoteRuntime' = hasTrustedRemoteRuntime,
    claimedContainment' = claimedContainment,
    requiredContainment' = requiredContainment,
  }

  // Invariant 1: No unauthorized or digest-mismatched plan can reach Success/Executed.
  val inv_authorization_and_fidelity =
    (stage == "Success" or stage == "Failed" or stage == "Indeterminate")
      implies (policyAllowed and planDigest == authorizedDigest)

  // Invariant 2: Fail-closed on unresolved expressions.
  val inv_fail_closed_unresolved =
    hasUnresolved implies (stage != "Authorized" and stage != "Success")

  // Invariant 3: No Success without mandatory postconditions passing.
  val inv_verification_soundness =
    (stage == "Success") implies (mandatoryPostcondsPassed and evidenceSealed)

  // Invariant 4: Remote honesty — never claim containment without trusted runtime.
  val inv_remote_honesty =
    (isRemote and not(hasTrustedRemoteRuntime)) implies (claimedContainment == 0)
}
