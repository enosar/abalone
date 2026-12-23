//! Cedar policy validation for `abalone` Layer 1 Syntax IR and Layer 2 Intent IR.

pub mod cedar_engine;
pub mod error;
pub mod reason;

pub use cedar_engine::{CedarValidator, ValidationSpec};
pub use error::{PolicyError, ValidationViolation};
pub use reason::{
    normalize_reasons, AuthorAnnotations, CanonicalEdgeFact, DecisionFacts, DecisionReason,
    NetworkTarget, ProvenanceFact, ReasonCategory, ReasonCode, SyntaxFacts,
};
