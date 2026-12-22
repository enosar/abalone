//! Layer 2 Intent IR, command catalog, coreutils classification, and network
//! target analysis for `abalone`.
//!
//! Lowers Layer 1 Syntax IR into standardized semantic command intents,
//! structured effects, and normalized network targets.

pub mod catalog;
pub mod coreutils;
pub mod intent;
mod network;
pub mod vocab;

pub use coreutils::{classify_command, CommandProfile, CoreutilFamily};
pub use intent::{
    lower_to_intent, lower_to_intent_with_hints, CommandIntent, Effect, IntentKind, IntentProgram,
    RedirectIntent,
};
pub use network::classify_network_target;
pub use vocab::{EnvironmentFlavor, IntentHints, IntentVerb, NetworkOperation, NetworkTargetKind};
