//! Layer 2 Intent IR, command catalog, and coreutils classification for `abalone`.
//!
//! Lowers Layer 1 Syntax IR into semantic command intents and structured effects.

pub mod catalog;
pub mod coreutils;
pub mod intent;

pub use coreutils::{classify_command, CommandProfile, CoreutilFamily};
pub use intent::{
    lower_to_intent, CommandIntent, Effect, IntentKind, IntentProgram, RedirectIntent,
};
