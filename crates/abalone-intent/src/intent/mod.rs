//! Semantic Layer 2 intent types, lowering, classification, and effects.

use crate::catalog::{self, CatalogEntry, CatalogIntent};
use crate::coreutils::CoreutilFamily;
pub use crate::network::classify_network_target;
use crate::network::{analyze_network, NetworkAnalysis};
use crate::vocab::{EnvironmentFlavor, IntentHints, IntentVerb, NetworkOperation};
use abalone_syntax::ir::{
    IrCommand, IrList, IrPipeline, IrPipelineElement, IrProgram, IrRedirect, IrStatement, IrWord,
    IrWordPart, RedirectKind, ShellDialect,
};
pub(crate) const UNRESOLVED_FILE_TARGET: &str = "unknown.invalid/unresolved-path";

mod canonical;
mod classify;
mod complexity;
mod effects;
mod git;
mod history;
mod lower;
mod options;
mod request;
mod support;
mod types;
mod wrappers;

use classify::*;
use effects::{
    apply_redirect_intents, effects_from_intents, lower_redirect, lower_redirect_with_target,
    redirect_intents_only, redirect_is_effect_free_ir, EffectInputs,
};
use git::*;
use options::*;
use support::*;
use wrappers::*;

pub use canonical::{
    CanonicalAccessMode, CanonicalCertainty, CanonicalCommandView, CanonicalEdge,
    CanonicalEdgeFact, CanonicalEndpoint, CanonicalEndpointKind, CanonicalGraph,
    CanonicalMatchRecord, CanonicalOccurrence, CanonicalOccurrenceKind, CanonicalOperation,
    CanonicalOperationTargetRecord, CanonicalOutputAccess, CanonicalProjection,
    CanonicalProjectionReport, CanonicalProvenance, CanonicalTargetMatchRecord,
    CanonicalViewBudget, EndpointId, OccurrenceId, ProvenanceFact, ProvenanceId,
};
pub use complexity::ShellComplexity;
pub use effects::Effect;
pub use history::{
    build_history_analysis, CommandHistoryFacts, HistoryAnalysis, HistoryEdgeFact,
    HistoryNetworkRequestMatch, PriorCommandInput, PriorPathState,
};
pub use lower::{lower_to_intent, lower_to_intent_with_hints};
pub use request::{
    network_request_model_inventory, NetworkPayloadCategory, NetworkRequestDirection,
    NetworkRequestOccurrence,
};
pub use types::{CommandIntent, IntentKind, IntentProgram, RedirectIntent};

/// Sanitize arbitrary human-readable label text with the same URL/credential
/// rules as action descriptions.
pub(crate) fn sanitize_display_text(raw: &str) -> String {
    let sanitized = effects::sanitize_network_target(raw);
    effects::sanitize_file_target(&sanitized)
}
