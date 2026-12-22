use std::fmt;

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
}

impl ValidationViolation {
    /// Create a new policy validation violation for a rule and detail message.
    pub fn new(rule: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            rule: rule.into(),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ValidationViolation {
    // Format ValidationViolation as `rule: detail`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.rule, self.detail)
    }
}

impl std::error::Error for ValidationViolation {}
