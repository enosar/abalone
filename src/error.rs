use std::fmt;

pub use abalone_policy::ValidationViolation;
pub use abalone_syntax::ParseError;

/// Top-level error type for the abalone pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbaloneError {
    /// Failed to parse the input shell script or command into IR.
    Parse(ParseError),
    /// Invalid Cedar policy, schema, or entities specification.
    CedarSpec(String),
}

impl fmt::Display for AbaloneError {
    // Format top-level AbaloneError variants for human-readable diagnostics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AbaloneError::Parse(e) => write!(f, "shell parse error: {e}"),
            AbaloneError::CedarSpec(msg) => write!(f, "cedar specification error: {msg}"),
        }
    }
}

impl std::error::Error for AbaloneError {
    // Return the underlying ParseError when AbaloneError wraps a parse failure.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AbaloneError::Parse(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ParseError> for AbaloneError {
    // Convert a ParseError into an AbaloneError::Parse.
    fn from(e: ParseError) -> Self {
        AbaloneError::Parse(e)
    }
}

impl From<abalone_policy::PolicyError> for AbaloneError {
    // Convert a policy construction error into an AbaloneError::CedarSpec.
    fn from(e: abalone_policy::PolicyError) -> Self {
        AbaloneError::CedarSpec(e.to_string())
    }
}

/// Error produced while parsing a permissions script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionParseError {
    pub line: usize,
    pub message: String,
}

impl PermissionParseError {
    /// Create a new permission parse error at a 1-based line number.
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for PermissionParseError {
    // Format PermissionParseError with its line number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}
