//! Cedar policy validation for `abalone` Layer 1 Syntax IR and Layer 2 Intent IR.

pub mod cedar_engine;
pub mod error;

pub use cedar_engine::{CedarValidator, ValidationSpec};
pub use error::{PolicyError, ValidationViolation};
