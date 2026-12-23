use std::fmt;

use crate::reason::DecisionReason;

/// Error produced while compiling a Cedar [`crate::ValidationSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    message: String,
}

impl PolicyError {
    /// Create a Cedar specification error with a diagnostic message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyError {
    // Format PolicyError as its diagnostic message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}

/// A single policy violation discovered while validating IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationViolation {
    pub rule: String,
    pub detail: String,
    /// Human-friendly IDs of the Cedar policies that matched (`@id`, or the
    /// generated Cedar policy id when `@id` is absent).
    pub policy_ids: Vec<String>,
    /// Author-supplied Cedar `@reason`/`@explanation`/`@advice` annotations on
    /// matching policies.
    pub explanations: Vec<String>,
    /// Generated structured reason for the failed check, when this violation
    /// comes from a policy or risk-threshold decision.
    pub reason: Option<Box<DecisionReason>>,
}

impl ValidationViolation {
    /// Create a new policy validation violation for a rule and detail message.
    pub fn new(rule: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            rule: rule.into(),
            detail: detail.into(),
            policy_ids: Vec::new(),
            explanations: Vec::new(),
            reason: None,
        }
    }

    /// Attach matched policy IDs and author-supplied explanations.
    #[must_use]
    pub fn with_policy_feedback(
        mut self,
        policy_ids: Vec<String>,
        explanations: Vec<String>,
    ) -> Self {
        self.policy_ids = policy_ids;
        self.explanations = explanations;
        self
    }

    /// Attach the generated structured reason for this failed check.
    #[must_use]
    pub fn with_reason(mut self, reason: DecisionReason) -> Self {
        self.reason = Some(Box::new(reason));
        self
    }
}

impl fmt::Display for ValidationViolation {
    // Format ValidationViolation as `rule: detail`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.rule, self.detail)
    }
}

impl std::error::Error for ValidationViolation {}
