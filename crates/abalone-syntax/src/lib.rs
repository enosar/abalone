//! Layer 1 Syntax IR and shell parser for `abalone`.
//!
//! Parses supported shell dialects into a serializable, statically analyzable
//! syntax tree. This crate has no Cedar or intent-layer dependencies.

pub mod error;
pub mod ir;
pub mod parser;

pub use error::ParseError;
pub use ir::*;
pub use parser::parse_script;
