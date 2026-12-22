use std::fmt;

use crate::ir::SourceSpan;

/// Error produced while parsing a shell script or canonical Syntax IR.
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
