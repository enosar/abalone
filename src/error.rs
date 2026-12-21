use std::fmt;

use crate::ir::SourceSpan;

/// Top-level error type for the abalone pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbaloneError {
    /// Failed to parse the input shell script or command into IR.
    Parse(ParseError),
    /// Invalid Cedar policy, schema, or entities specification.
    CedarSpec(String),
    /// Cedar policy evaluation denied execution.
    Validation(Vec<ValidationViolation>),
    /// Risk score exceeded the configured threshold.
    RiskThresholdExceeded { score: u8, max_allowed: u8 },
    /// Failed to assemble/escape the validated IR for the target dialect.
    Assembly(String),
}

impl fmt::Display for AbaloneError {
    // Format top-level AbaloneError variants for human-readable diagnostics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AbaloneError::Parse(e) => write!(f, "shell parse error: {e}"),
            AbaloneError::CedarSpec(msg) => write!(f, "cedar specification error: {msg}"),
            AbaloneError::Validation(vs) => {
                write!(f, "validation failed ({} violation(s)):", vs.len())?;
                for v in vs {
                    write!(f, " [{v}]")?;
                }
                Ok(())
            }
            AbaloneError::RiskThresholdExceeded { score, max_allowed } => {
                write!(
                    f,
                    "risk score {score} exceeds maximum allowed threshold {max_allowed}"
                )
            }
            AbaloneError::Assembly(msg) => write!(f, "assembly error: {msg}"),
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

/// Error produced while converting a shell script into IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub position: Option<usize>,
    pub span: Option<SourceSpan>,
}

impl ParseError {
    /// Create a new shell parse error with an optional byte offset.
    pub fn new(message: impl Into<String>, position: Option<usize>) -> Self {
        Self {
            message: message.into(),
            position,
            span: None,
        }
    }

    /// Create a new shell parse error with an exact [`SourceSpan`].
    pub fn with_span(message: impl Into<String>, span: SourceSpan) -> Self {
        Self {
            message: message.into(),
            position: Some(span.start),
            span: Some(span),
        }
    }
}

impl fmt::Display for ParseError {
    // Format ParseError with its optional source span or byte position.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.span, self.position) {
            (Some(s), _) => write!(
                f,
                "{} (at line {}, col {}, bytes {}..{})",
                self.message, s.line, s.column, s.start, s.end
            ),
            (None, Some(pos)) => write!(f, "{} (at byte {})", self.message, pos),
            (None, None) => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for ParseError {}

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
