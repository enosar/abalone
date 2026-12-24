//! Layer 2 Intent IR, command catalog, coreutils classification, and network
//! target analysis for `abalone`.
//!
//! Lowers Layer 1 Syntax IR into standardized semantic command intents,
//! structured effects, and normalized network targets.

mod budget;
pub mod catalog;
pub mod coreutils;
mod dynamic;
pub mod intent;
mod network;
pub mod vocab;

pub use coreutils::{classify_command, CommandProfile, CoreutilFamily};
pub use intent::{
    build_history_analysis, lower_to_intent, lower_to_intent_with_hints, CanonicalAccessMode,
    CanonicalCertainty, CanonicalCommandView, CanonicalEdge, CanonicalEdgeFact, CanonicalEndpoint,
    CanonicalEndpointKind, CanonicalGraph, CanonicalMatchRecord, CanonicalOccurrence,
    CanonicalOccurrenceKind, CanonicalOperation, CanonicalOperationTargetRecord,
    CanonicalOutputAccess, CanonicalProjection, CanonicalProjectionReport, CanonicalProvenance,
    CanonicalTargetMatchRecord, CanonicalViewBudget, CommandHistoryFacts, CommandIntent, Effect,
    EndpointId, HistoryAnalysis, HistoryEdgeFact, HistoryNetworkRequestMatch, IntentKind,
    IntentProgram, NetworkPayloadCategory, NetworkRequestDirection, NetworkRequestOccurrence,
    OccurrenceId, PriorCommandInput, PriorPathState, ProvenanceFact, ProvenanceId, RedirectIntent,
};
pub use network::classify_network_target;
pub use vocab::{
    CommandTag, EnvironmentFlavor, IntentHints, IntentVerb, NetworkOperation, NetworkTargetKind,
};

/// Maximum characters of a program label repeated in human-readable reports.
const DISPLAY_PROGRAM_MAX_CHARS: usize = 128;

/// Bound a program label when it is embedded repeatedly in generated actions
/// or risk factors. Structured command fields retain the full program name.
#[must_use]
pub fn display_program_label(program: &str) -> std::borrow::Cow<'_, str> {
    if program.chars().count() <= DISPLAY_PROGRAM_MAX_CHARS {
        return std::borrow::Cow::Borrowed(program);
    }
    let mut end = 0;
    for (seen, (index, ch)) in program.char_indices().enumerate() {
        if seen == DISPLAY_PROGRAM_MAX_CHARS {
            break;
        }
        end = index + ch.len_utf8();
    }
    std::borrow::Cow::Owned(format!("{}…", &program[..end]))
}

/// Sanitize URL/credential-bearing executable or program label text and bound
/// its length for human-readable generated output.
///
/// Structured command fields and `DecisionFacts.program` retain the raw
/// program name; only LLM/human-facing summaries and display labels use this
/// redacted form.
#[must_use]
pub fn sanitize_program_label(program: &str) -> String {
    let sanitized = intent::sanitize_display_text(program);
    display_program_label(&sanitized).into_owned()
}
