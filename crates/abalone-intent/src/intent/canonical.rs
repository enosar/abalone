//! Canonical read/write/stream dataflow graph and equivalence projection.
//!
//! This module is the shared semantic layer between shell syntax operators,
//! command intent classification, network payload provenance, and policy
//! evaluation. It is a static analysis model only: edges describe possible
//! static data movement/effects, never runtime execution or filesystem state.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

/// Stable index of an occurrence in a [`CanonicalGraph`].
pub type OccurrenceId = usize;
/// Stable index of an endpoint in a [`CanonicalGraph`].
pub type EndpointId = usize;
/// Stable index of a provenance record in a [`CanonicalGraph`].
pub type ProvenanceId = usize;

const CANONICAL_MAX_OCCURRENCES: usize = 65_536;
const CANONICAL_MAX_ENDPOINTS: usize = 262_144;
const CANONICAL_MAX_PROVENANCE: usize = 262_144;
const CANONICAL_MAX_EDGES: usize = 262_144;
const CANONICAL_MAX_RETAINED_BYTES: usize = 4 * 1024 * 1024;
const CANONICAL_MAX_PROJECTION_STATES: usize = 16_384;
const CANONICAL_MAX_PROJECTION_RETAINED_BYTES: usize = 4 * 1024 * 1024;
const CANONICAL_MAX_VIEW_FACT_BYTES: usize = 1024 * 1024;
const CANONICAL_MAX_VIEW_RECORD_BYTES: usize = 4 * 1024 * 1024;
const CANONICAL_MAX_VIEW_PROVENANCE_BYTES: usize = 1024 * 1024;
const CANONICAL_MAX_AGGREGATE_VIEW_BYTES: usize = 64 * 1024 * 1024;

/// Canonical semantic operation vocabulary used by edges and policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CanonicalOperation {
    Read,
    Write,
    Modify,
    Delete,
    StreamTransfer,
    Decode,
    Encode,
    Execute,
}

impl CanonicalOperation {
    /// Stable snake_case operation name used by Cedar context and facts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CanonicalOperation::Read => "read",
            CanonicalOperation::Write => "write",
            CanonicalOperation::Modify => "modify",
            CanonicalOperation::Delete => "delete",
            CanonicalOperation::StreamTransfer => "stream_transfer",
            CanonicalOperation::Decode => "decode",
            CanonicalOperation::Encode => "encode",
            CanonicalOperation::Execute => "execute",
        }
    }
}

impl std::fmt::Display for CanonicalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical edge access semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalAccessMode {
    Read,
    Write,
    Append,
    Clobber,
    ReadWrite,
    Duplicate,
    Close,
    Transfer,
}

impl CanonicalAccessMode {
    /// Stable snake_case access-mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CanonicalAccessMode::Read => "read",
            CanonicalAccessMode::Write => "write",
            CanonicalAccessMode::Append => "append",
            CanonicalAccessMode::Clobber => "clobber",
            CanonicalAccessMode::ReadWrite => "read_write",
            CanonicalAccessMode::Duplicate => "duplicate",
            CanonicalAccessMode::Close => "close",
            CanonicalAccessMode::Transfer => "transfer",
        }
    }
}

/// Static certainty of a canonical fact or route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalCertainty {
    Known,
    Possible,
    Unresolved,
}

impl CanonicalCertainty {
    /// Stable snake_case certainty name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CanonicalCertainty::Known => "known",
            CanonicalCertainty::Possible => "possible",
            CanonicalCertainty::Unresolved => "unresolved",
        }
    }
}

/// Canonical endpoint classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalEndpointKind {
    Stream,
    File,
    Network,
    HereDocument,
    HereString,
    CommandSubstitution,
    ProcessSubstitutionInput,
    ProcessSubstitutionOutput,
    Subshell,
    BraceGroup,
    Compound,
    Closed,
    Literal,
    Variable,
    Execution,
    Unknown,
}

impl CanonicalEndpointKind {
    /// Stable snake_case endpoint-kind name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CanonicalEndpointKind::Stream => "stream",
            CanonicalEndpointKind::File => "file",
            CanonicalEndpointKind::Network => "network",
            CanonicalEndpointKind::HereDocument => "here_document",
            CanonicalEndpointKind::HereString => "here_string",
            CanonicalEndpointKind::CommandSubstitution => "command_substitution",
            CanonicalEndpointKind::ProcessSubstitutionInput => "process_substitution_input",
            CanonicalEndpointKind::ProcessSubstitutionOutput => "process_substitution_output",
            CanonicalEndpointKind::Subshell => "subshell",
            CanonicalEndpointKind::BraceGroup => "brace_group",
            CanonicalEndpointKind::Compound => "compound",
            CanonicalEndpointKind::Closed => "closed",
            CanonicalEndpointKind::Literal => "literal",
            CanonicalEndpointKind::Variable => "variable",
            CanonicalEndpointKind::Execution => "execution",
            CanonicalEndpointKind::Unknown => "unknown",
        }
    }
}

/// A canonical stream/file/network endpoint owned by an optional occurrence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalEndpoint {
    pub kind: CanonicalEndpointKind,
    pub owner: Option<OccurrenceId>,
    /// Path, target, delimiter, descriptor number (`0`/`1`/`2`/...), or role.
    pub value: String,
    /// Dynamic, unresolved, or truncated target evidence.
    pub unresolved: bool,
}

impl CanonicalEndpoint {
    /// Human/policy-readable endpoint label without occurrence indices, safe
    /// for reason-fact semantic deduplication across repeated commands.
    #[must_use]
    pub fn label(&self) -> String {
        match self.kind {
            CanonicalEndpointKind::Stream => match self.value.as_str() {
                "0" | "" => "stdin".to_string(),
                "1" => "stdout".to_string(),
                "2" => "stderr".to_string(),
                "1&2" => "stdout+stderr".to_string(),
                other => format!("fd:{other}"),
            },
            CanonicalEndpointKind::File => format!("file:{}", self.value),
            CanonicalEndpointKind::Network => format!("network:{}", self.value),
            CanonicalEndpointKind::HereDocument => format!("here_document:{}", self.value),
            CanonicalEndpointKind::HereString => format!("here_string:{}", self.value),
            CanonicalEndpointKind::CommandSubstitution => {
                format!("command_substitution:{}", self.value)
            }
            CanonicalEndpointKind::ProcessSubstitutionInput => {
                format!("process_substitution_input:{}", self.value)
            }
            CanonicalEndpointKind::ProcessSubstitutionOutput => {
                format!("process_substitution_output:{}", self.value)
            }
            CanonicalEndpointKind::Subshell => "subshell".to_string(),
            CanonicalEndpointKind::BraceGroup => "brace_group".to_string(),
            CanonicalEndpointKind::Compound => "compound".to_string(),
            CanonicalEndpointKind::Closed => "closed".to_string(),
            CanonicalEndpointKind::Literal => format!("literal:{}", self.value),
            CanonicalEndpointKind::Variable => format!("variable:{}", self.value),
            CanonicalEndpointKind::Execution => format!("execution:{}", self.value),
            CanonicalEndpointKind::Unknown => "unknown".to_string(),
        }
    }

    /// Whether this endpoint is a standard/stream descriptor.
    #[must_use]
    pub fn is_stream(&self) -> bool {
        self.kind == CanonicalEndpointKind::Stream
    }
}

/// Occurrence classification in a canonical graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalOccurrenceKind {
    Command,
    Compound,
    Subshell,
    BraceGroup,
    Trap,
    Function,
    Substitution,
}

/// One lowered shell occurrence (command, group, or substitution scope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalOccurrence {
    pub id: OccurrenceId,
    /// Index into `IntentProgram.intents` for the policy carrier, if any.
    pub command_index: Option<usize>,
    pub parent: Option<OccurrenceId>,
    pub kind: CanonicalOccurrenceKind,
    pub remote: bool,
    pub unresolved: bool,
    pub program: String,
    pub effective_program: String,
    pub delegated_program: String,
    pub flags: Vec<String>,
    pub args: Vec<String>,
}

/// Provenance for one canonical edge; command spelling is stored once on the
/// occurrence and referenced here.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalProvenance {
    pub occurrence: OccurrenceId,
    /// Exact shell operator spelling (`>`, `>|`, `<`, `<>`, `2>&`, `|`, `|&`,
    /// `<<`, `<<<`, `$(...)`, `<(...)`, `>(...)`, or `command`).
    pub operator: String,
    /// Bounded raw target evidence (path, delimiter, descriptor, or word text).
    pub raw_target: String,
    pub remote: bool,
}

/// One directed canonical edge.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalEdge {
    pub operation: CanonicalOperation,
    pub source: EndpointId,
    pub target: EndpointId,
    pub provenance: ProvenanceId,
    pub mode: CanonicalAccessMode,
    pub append: bool,
    pub certainty: CanonicalCertainty,
    pub unresolved: bool,
    pub remote: bool,
}

/// Policy-visible canonical edge fact. Occurrence/command indices are
/// intentionally omitted so repeated identical commands retain equal reasons
/// and deterministic deduplication; operator/program/flags/args/raw-target
/// evidence remains.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalEdgeFact {
    pub source: String,
    pub relation: String,
    pub target: String,
    pub operator: String,
    pub program: String,
    pub delegated_program: String,
    pub flags: Vec<String>,
    pub args: Vec<String>,
    pub raw_target: String,
    pub access: String,
    pub append: bool,
    pub unresolved: bool,
    pub certainty: String,
    pub remote: bool,
}

impl CanonicalEdgeFact {
    /// Approximate retained bytes for aggregate view budgeting.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        let strings = [
            &self.source,
            &self.relation,
            &self.target,
            &self.operator,
            &self.program,
            &self.delegated_program,
            &self.raw_target,
            &self.access,
            &self.certainty,
        ];
        strings
            .into_iter()
            .fold(256usize, |total, value| {
                total.saturating_add(value.len()).saturating_add(32)
            })
            .saturating_add(view_string_vec_bytes(&self.flags))
            .saturating_add(view_string_vec_bytes(&self.args))
    }
}

/// Compact provenance fact exposed alongside canonical edges.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProvenanceFact {
    pub origin: String,
    pub detail: String,
}

impl ProvenanceFact {
    /// Approximate retained bytes for aggregate view budgeting.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.origin
            .len()
            .saturating_add(self.detail.len())
            .saturating_add(64)
    }
}

/// Compact correlated match record for Cedar `canonical_matches`; constructed
/// before and independently of bounded full edge-fact materialization.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalMatchRecord {
    pub operation: Arc<str>,
    pub operator: Arc<str>,
    pub program: Arc<str>,
    pub delegated_program: Arc<str>,
}

/// Compact correlated target match record for Cedar
/// `canonical_target_matches`; independent of full edge-fact materialization.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalTargetMatchRecord {
    pub operation: Arc<str>,
    pub operator: Arc<str>,
    pub target: Arc<str>,
}

/// Compact operator-independent correlated operation/target record for Cedar
/// `canonical_operation_targets`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalOperationTargetRecord {
    pub operation: Arc<str>,
    pub target: Arc<str>,
}

/// Per-command canonical view used by evaluation and structured reasons.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CanonicalCommandView {
    pub edges: Vec<CanonicalEdgeFact>,
    /// Deduplicated correlated records for exact Cedar matching; retained even
    /// when expensive full edges are bounded by the materialization budget.
    pub match_records: Vec<CanonicalMatchRecord>,
    /// Deduplicated target correlated records for exact Cedar matching.
    pub target_match_records: Vec<CanonicalTargetMatchRecord>,
    /// Deduplicated operator-independent operation/target records.
    pub operation_target_records: Vec<CanonicalOperationTargetRecord>,
    pub operations: Vec<String>,
    pub operators: Vec<String>,
    pub provenance: Vec<ProvenanceFact>,
    /// True when compact correlated record materialization exceeded its
    /// bounded budget. Evaluation must fail closed rather than silently drop
    /// exact matches.
    pub match_records_incomplete: bool,
    /// True when an aggregate view materialization budget was exhausted before
    /// this view could be retained; evaluation fails closed.
    pub view_budget_exhausted: bool,
    pub unresolved: bool,
    pub incomplete: bool,
}

/// Bounded aggregate budget for retaining or evaluating multiple per-command
/// canonical views (for example `Abalone::evaluate`'s retained command views).
#[derive(Debug, Clone)]
pub struct CanonicalViewBudget {
    remaining_bytes: usize,
    exhausted: bool,
}

impl CanonicalViewBudget {
    /// Create a fresh aggregate evaluation budget.
    #[must_use]
    pub fn evaluation() -> Self {
        Self {
            remaining_bytes: CANONICAL_MAX_AGGREGATE_VIEW_BYTES,
            exhausted: false,
        }
    }

    /// Whether the aggregate budget is exhausted.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Charge one retained command view against the aggregate budget.
    pub fn charge_view(&mut self, view: &CanonicalCommandView) -> bool {
        self.charge_bytes(view.retained_bytes())
    }

    /// Charge bytes against the aggregate budget, marking exhaustion on
    /// overflow.
    pub fn charge_bytes(&mut self, bytes: usize) -> bool {
        if self.exhausted {
            return false;
        }
        if bytes <= self.remaining_bytes {
            self.remaining_bytes -= bytes;
            true
        } else {
            self.exhausted = true;
            false
        }
    }
}

impl CanonicalCommandView {
    /// Approximate retained bytes for aggregate view budgeting.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        canonical_view_retained_bytes(self)
    }
}

/// Output access semantics retained by the semantic equivalence projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalOutputAccess {
    Truncate,
    Append,
    ReadWrite,
}

/// Semantic read -> transform -> write projection over a connected directed
/// canonical path. Output filenames, transparent plumbing, and exact operator/
/// program spelling are intentionally omitted; input identity, ordered
/// transformations, output access semantics, and completeness are preserved.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalProjection {
    pub input: String,
    pub transformations: Vec<CanonicalOperation>,
    pub output_access: CanonicalOutputAccess,
    pub append: bool,
    pub complete: bool,
}

/// Result of semantic equivalence projection over a [`CanonicalGraph`].
///
/// `incomplete` is true when the graph itself was marked incomplete (bounded
/// evidence overflow or analysis gap) or when projection search exhausted its
/// state budget before exploring all reachable routes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CanonicalProjectionReport {
    pub projections: Vec<CanonicalProjection>,
    pub incomplete: bool,
}

impl std::ops::Deref for CanonicalProjectionReport {
    type Target = Vec<CanonicalProjection>;

    fn deref(&self) -> &Self::Target {
        &self.projections
    }
}

impl PartialEq<Vec<CanonicalProjection>> for CanonicalProjectionReport {
    fn eq(&self, other: &Vec<CanonicalProjection>) -> bool {
        &self.projections == other
    }
}

impl PartialEq<CanonicalProjectionReport> for Vec<CanonicalProjection> {
    fn eq(&self, other: &CanonicalProjectionReport) -> bool {
        self == &other.projections
    }
}

type ProjectionQueueState = (EndpointId, Vec<CanonicalOperation>, bool);

#[derive(Debug, Default)]
pub(crate) struct ExplicitDirections {
    pub(crate) input: HashSet<EndpointId>,
    pub(crate) output: HashSet<EndpointId>,
}

impl ExplicitDirections {
    pub(crate) fn set(&mut self, endpoint: EndpointId, input: bool) {
        self.input.remove(&endpoint);
        self.output.remove(&endpoint);
        if input {
            self.input.insert(endpoint);
        } else {
            self.output.insert(endpoint);
        }
    }
}

pub(crate) fn explicit_directions_for(
    edges: &[CanonicalEdge],
    provenance: &[CanonicalProvenance],
) -> ExplicitDirections {
    let mut directions: HashMap<EndpointId, bool> = HashMap::new();
    for edge in edges {
        if let Some(provenance) = provenance.get(edge.provenance) {
            let operator = provenance.operator.as_str();
            if operator.ends_with('<') || operator.ends_with("<&") {
                directions.insert(edge.target, true);
            } else if operator.ends_with('>') || operator.ends_with(">&") {
                directions.insert(edge.target, false);
            } else if operator.ends_with(">-") || operator.ends_with("<&-") {
                directions.remove(&edge.target);
            }
        }
    }
    let mut directions_out = ExplicitDirections::default();
    for (endpoint, input) in directions {
        if input {
            directions_out.input.insert(endpoint);
        } else {
            directions_out.output.insert(endpoint);
        }
    }
    directions_out
}

#[derive(Debug, Default)]
struct StreamAdjacency {
    outgoing: HashMap<EndpointId, Vec<EndpointId>>,
    incoming: HashMap<EndpointId, Vec<EndpointId>>,
}

impl StreamAdjacency {
    fn from_graph(graph: &CanonicalGraph) -> Self {
        let mut adjacency = Self::default();
        for edge in &graph.edges {
            let is_compound = graph
                .provenance
                .get(edge.provenance)
                .is_some_and(|provenance| provenance.operator == "compound");
            if is_compound {
                adjacency
                    .outgoing
                    .entry(edge.source)
                    .or_default()
                    .push(edge.target);
                adjacency
                    .incoming
                    .entry(edge.target)
                    .or_default()
                    .push(edge.source);
            }
        }
        adjacency
    }
}

#[derive(Debug, Default)]
struct OccurrenceIndex {
    by_command: HashMap<usize, Vec<OccurrenceId>>,
    children: HashMap<OccurrenceId, Vec<OccurrenceId>>,
}

impl OccurrenceIndex {
    fn from_graph(graph: &CanonicalGraph) -> Self {
        let mut index = Self::default();
        for occurrence in &graph.occurrences {
            if let Some(command_index) = occurrence.command_index {
                index
                    .by_command
                    .entry(command_index)
                    .or_default()
                    .push(occurrence.id);
            }
            if let Some(parent) = occurrence.parent {
                index
                    .children
                    .entry(parent)
                    .or_default()
                    .push(occurrence.id);
            }
        }
        index
    }
}

#[derive(Debug, Default)]
struct EndpointIndex {
    by_owner: HashMap<OccurrenceId, Vec<EndpointId>>,
}

impl EndpointIndex {
    fn from_graph(graph: &CanonicalGraph) -> Self {
        let mut index = Self::default();
        for (endpoint_id, endpoint) in graph.endpoints.iter().enumerate() {
            if let Some(owner) = endpoint.owner {
                index.by_owner.entry(owner).or_default().push(endpoint_id);
            }
        }
        index
    }
}

fn stream_static_label(value: &str) -> Option<&'static str> {
    match value {
        "0" | "" => Some("stdin"),
        "1" => Some("stdout"),
        "2" => Some("stderr"),
        "1&2" => Some("stdout+stderr"),
        _ => None,
    }
}

fn endpoint_label_eq(left: &CanonicalEndpoint, right: &CanonicalEndpoint) -> bool {
    if left.kind != right.kind {
        return false;
    }
    match left.kind {
        CanonicalEndpointKind::Stream => {
            match (
                stream_static_label(&left.value),
                stream_static_label(&right.value),
            ) {
                (Some(left), Some(right)) => left == right,
                (None, None) => left.value == right.value,
                _ => false,
            }
        }
        CanonicalEndpointKind::Subshell
        | CanonicalEndpointKind::BraceGroup
        | CanonicalEndpointKind::Compound
        | CanonicalEndpointKind::Closed
        | CanonicalEndpointKind::Unknown => true,
        _ => left.value == right.value,
    }
}

fn endpoint_label_hash<H: Hasher>(endpoint: &CanonicalEndpoint, hasher: &mut H) {
    match endpoint.kind {
        CanonicalEndpointKind::Stream => {
            if let Some(label) = stream_static_label(&endpoint.value) {
                label.hash(hasher);
            } else {
                "fd:".hash(hasher);
                endpoint.value.hash(hasher);
            }
        }
        CanonicalEndpointKind::File => {
            "file:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::Network => {
            "network:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::HereDocument => {
            "here_document:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::HereString => {
            "here_string:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::CommandSubstitution => {
            "command_substitution:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::ProcessSubstitutionInput => {
            "process_substitution_input:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::ProcessSubstitutionOutput => {
            "process_substitution_output:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::Subshell => "subshell".hash(hasher),
        CanonicalEndpointKind::BraceGroup => "brace_group".hash(hasher),
        CanonicalEndpointKind::Compound => "compound".hash(hasher),
        CanonicalEndpointKind::Closed => "closed".hash(hasher),
        CanonicalEndpointKind::Literal => {
            "literal:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::Variable => {
            "variable:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::Execution => {
            "execution:".hash(hasher);
            endpoint.value.hash(hasher);
        }
        CanonicalEndpointKind::Unknown => "unknown".hash(hasher),
    }
}

fn shared_endpoint_key_eq(
    left: Option<&CanonicalEndpoint>,
    right: Option<&CanonicalEndpoint>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.kind == right.kind
                && left.owner == right.owner
                && left.unresolved == right.unresolved
                && endpoint_label_eq(left, right)
        }
        _ => false,
    }
}

fn shared_endpoint_key_hash<H: Hasher>(endpoint: Option<&CanonicalEndpoint>, hasher: &mut H) {
    match endpoint {
        None => 0u8.hash(hasher),
        Some(endpoint) => {
            1u8.hash(hasher);
            endpoint.kind.hash(hasher);
            endpoint.owner.hash(hasher);
            endpoint.unresolved.hash(hasher);
            endpoint_label_hash(endpoint, hasher);
        }
    }
}

#[derive(Clone, Copy)]
struct SharedEdgeDedupKey<'a> {
    source: Option<&'a CanonicalEndpoint>,
    target: Option<&'a CanonicalEndpoint>,
    operation: CanonicalOperation,
    access: CanonicalAccessMode,
    append: bool,
    certainty: CanonicalCertainty,
    unresolved: bool,
    remote: bool,
    provenance_owner: Option<OccurrenceId>,
    operator: &'a str,
    raw_target: &'a str,
}

impl PartialEq for SharedEdgeDedupKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        shared_endpoint_key_eq(self.source, other.source)
            && shared_endpoint_key_eq(self.target, other.target)
            && self.operation == other.operation
            && self.access == other.access
            && self.append == other.append
            && self.certainty == other.certainty
            && self.unresolved == other.unresolved
            && self.remote == other.remote
            && self.provenance_owner == other.provenance_owner
            && self.operator == other.operator
            && self.raw_target == other.raw_target
    }
}

impl Eq for SharedEdgeDedupKey<'_> {}

impl Hash for SharedEdgeDedupKey<'_> {
    fn hash<H: Hasher>(&self, hasher: &mut H) {
        shared_endpoint_key_hash(self.source, hasher);
        shared_endpoint_key_hash(self.target, hasher);
        self.operation.hash(hasher);
        self.access.hash(hasher);
        self.append.hash(hasher);
        self.certainty.hash(hasher);
        self.unresolved.hash(hasher);
        self.remote.hash(hasher);
        self.provenance_owner.hash(hasher);
        self.operator.hash(hasher);
        self.raw_target.hash(hasher);
    }
}

#[derive(Debug, Default)]
struct EdgeIndex {
    by_provenance: HashMap<OccurrenceId, Vec<usize>>,
    by_endpoint: HashMap<OccurrenceId, Vec<usize>>,
    by_shared_endpoint: HashMap<OccurrenceId, Vec<usize>>,
    by_exposure_endpoint: HashMap<OccurrenceId, Vec<usize>>,
}

impl EdgeIndex {
    fn from_graph(graph: &CanonicalGraph) -> Self {
        let mut index = Self::default();
        let mut seen_provenance: HashMap<OccurrenceId, HashSet<SharedEdgeDedupKey>> =
            HashMap::new();
        let mut seen_endpoint: HashMap<OccurrenceId, HashSet<SharedEdgeDedupKey>> = HashMap::new();
        let mut seen_shared_endpoint: HashMap<OccurrenceId, HashSet<SharedEdgeDedupKey>> =
            HashMap::new();
        let mut seen_exposure: HashMap<OccurrenceId, HashSet<SharedEdgeDedupKey>> = HashMap::new();
        for (edge_index, edge) in graph.edges.iter().enumerate() {
            let provenance = graph.provenance.get(edge.provenance);
            let operator = provenance
                .map(|provenance| provenance.operator.as_str())
                .unwrap_or("");
            let provenance_owner = provenance.map(|provenance| provenance.occurrence);
            let owner_kind = provenance
                .and_then(|provenance| graph.occurrences.get(provenance.occurrence))
                .map(|occurrence| occurrence.kind);
            let is_capture_operator = matches!(operator, "$(...)" | "<(...)" | ">(...)");
            let is_pipe_boundary = matches!(operator, "|" | "|&");
            let is_shared_boundary = operator != "compound"
                && (is_pipe_boundary
                    || (owner_kind.is_some_and(|kind| kind != CanonicalOccurrenceKind::Command)
                        && !operator.is_empty()
                        && !matches!(operator, "command" | "$(...)" | "<(...)" | ">(...)")));
            let shared_key = is_shared_boundary.then(|| {
                let source = graph.endpoints.get(edge.source);
                let target = graph.endpoints.get(edge.target);
                let occurrence_remote = provenance
                    .and_then(|provenance| graph.occurrences.get(provenance.occurrence))
                    .is_some_and(|occurrence| occurrence.remote);
                SharedEdgeDedupKey {
                    source,
                    target,
                    operation: edge.operation,
                    access: edge.mode,
                    append: edge.append || edge.mode == CanonicalAccessMode::Append,
                    certainty: edge.certainty,
                    unresolved: graph.edge_fact_unresolved(edge),
                    remote: edge.remote
                        || provenance.is_some_and(|provenance| provenance.remote)
                        || occurrence_remote,
                    provenance_owner,
                    operator,
                    raw_target: provenance
                        .map(|provenance| provenance.raw_target.as_str())
                        .unwrap_or(""),
                }
            });
            if let Some(owner) = provenance_owner {
                let keep = match &shared_key {
                    Some(key) => seen_provenance.entry(owner).or_default().insert(*key),
                    None => true,
                };
                if keep {
                    index
                        .by_provenance
                        .entry(owner)
                        .or_default()
                        .push(edge_index);
                }
            }
            if operator == "compound" {
                continue;
            }
            let owners = [
                graph
                    .endpoints
                    .get(edge.source)
                    .and_then(|endpoint| endpoint.owner),
                graph
                    .endpoints
                    .get(edge.target)
                    .and_then(|endpoint| endpoint.owner),
            ];
            let mut seen = [None, None];
            for owner in owners.into_iter().flatten() {
                if seen.contains(&Some(owner)) {
                    continue;
                }
                if let Some(slot) = seen.iter_mut().find(|slot| slot.is_none()) {
                    *slot = Some(owner);
                }
                let keep_endpoint = match &shared_key {
                    Some(key) => seen_endpoint.entry(owner).or_default().insert(*key),
                    None => true,
                };
                if keep_endpoint {
                    index.by_endpoint.entry(owner).or_default().push(edge_index);
                }
                if is_pipe_boundary || is_capture_operator {
                    let keep_exposure = if is_pipe_boundary {
                        match &shared_key {
                            Some(key) => seen_exposure.entry(owner).or_default().insert(*key),
                            None => true,
                        }
                    } else {
                        true
                    };
                    if keep_exposure {
                        index
                            .by_exposure_endpoint
                            .entry(owner)
                            .or_default()
                            .push(edge_index);
                    }
                }
                if is_pipe_boundary {
                    let keep_shared = match &shared_key {
                        Some(key) => seen_shared_endpoint.entry(owner).or_default().insert(*key),
                        None => true,
                    };
                    if keep_shared {
                        index
                            .by_shared_endpoint
                            .entry(owner)
                            .or_default()
                            .push(edge_index);
                    }
                }
            }
        }
        index
    }
}

/// Complete canonical dataflow graph attached to an [`IntentProgram`].
pub struct CanonicalGraph {
    occurrences: Vec<CanonicalOccurrence>,
    endpoints: Vec<CanonicalEndpoint>,
    provenance: Vec<CanonicalProvenance>,
    edges: Vec<CanonicalEdge>,
    /// Bounded canonical evidence overflowed or a remote/group analysis gap
    /// prevented complete graph construction.
    pub incomplete: bool,
    stream_adjacency: OnceLock<StreamAdjacency>,
    direction_cache: OnceLock<ExplicitDirections>,
    direction_overrides: HashMap<EndpointId, bool>,
    occurrence_index: OnceLock<OccurrenceIndex>,
    endpoint_index: OnceLock<EndpointIndex>,
    edge_index: OnceLock<EdgeIndex>,
}

impl std::fmt::Debug for CanonicalGraph {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CanonicalGraph")
            .field("occurrences", &self.occurrences)
            .field("endpoints", &self.endpoints)
            .field("provenance", &self.provenance)
            .field("edges", &self.edges)
            .field("incomplete", &self.incomplete)
            .finish()
    }
}

impl Clone for CanonicalGraph {
    fn clone(&self) -> Self {
        Self {
            occurrences: self.occurrences.clone(),
            endpoints: self.endpoints.clone(),
            provenance: self.provenance.clone(),
            edges: self.edges.clone(),
            incomplete: self.incomplete,
            stream_adjacency: OnceLock::new(),
            direction_cache: OnceLock::new(),
            direction_overrides: self.direction_overrides.clone(),
            occurrence_index: OnceLock::new(),
            endpoint_index: OnceLock::new(),
            edge_index: OnceLock::new(),
        }
    }
}

impl PartialEq for CanonicalGraph {
    fn eq(&self, other: &Self) -> bool {
        self.occurrences == other.occurrences
            && self.endpoints == other.endpoints
            && self.provenance == other.provenance
            && self.edges == other.edges
            && self.incomplete == other.incomplete
            && self.direction_overrides == other.direction_overrides
    }
}

impl Eq for CanonicalGraph {}

impl Default for CanonicalGraph {
    fn default() -> Self {
        Self {
            occurrences: Vec::new(),
            endpoints: Vec::new(),
            provenance: Vec::new(),
            edges: Vec::new(),
            incomplete: false,
            stream_adjacency: OnceLock::new(),
            direction_cache: OnceLock::new(),
            direction_overrides: HashMap::new(),
            occurrence_index: OnceLock::new(),
            endpoint_index: OnceLock::new(),
            edge_index: OnceLock::new(),
        }
    }
}

impl CanonicalGraph {
    /// Bounded graph occurrences.
    pub fn occurrences(&self) -> &[CanonicalOccurrence] {
        &self.occurrences
    }

    /// Bounded stream/file/network endpoints.
    pub fn endpoints(&self) -> &[CanonicalEndpoint] {
        &self.endpoints
    }

    /// Bounded provenance records.
    pub fn provenance(&self) -> &[CanonicalProvenance] {
        &self.provenance
    }

    /// Bounded directed dataflow/effect edges.
    pub fn edges(&self) -> &[CanonicalEdge] {
        &self.edges
    }

    /// Mutable endpoint access that invalidates derived stream adjacency.
    pub fn endpoint_mut(&mut self, id: EndpointId) -> Option<&mut CanonicalEndpoint> {
        self.stream_adjacency = OnceLock::new();
        self.endpoint_index = OnceLock::new();
        self.edge_index = OnceLock::new();
        self.endpoints.get_mut(id)
    }

    /// Mutable edge access that invalidates derived stream adjacency.
    pub fn edge_mut(&mut self, id: usize) -> Option<&mut CanonicalEdge> {
        self.stream_adjacency = OnceLock::new();
        self.direction_cache = OnceLock::new();
        self.edge_index = OnceLock::new();
        self.edges.get_mut(id)
    }

    /// Mutable provenance access that invalidates derived stream adjacency.
    pub fn provenance_mut(&mut self, id: ProvenanceId) -> Option<&mut CanonicalProvenance> {
        self.stream_adjacency = OnceLock::new();
        self.direction_cache = OnceLock::new();
        self.edge_index = OnceLock::new();
        self.provenance.get_mut(id)
    }
}

fn charge_view_budget(remaining: &mut usize, bytes: usize) -> bool {
    if bytes <= *remaining {
        *remaining -= bytes;
        true
    } else {
        false
    }
}

fn view_string_bytes(value: &str) -> usize {
    value.len().saturating_add(32)
}

fn view_string_vec_bytes(values: &[String]) -> usize {
    values
        .iter()
        .map(|value| value.len().saturating_add(32))
        .sum::<usize>()
        .saturating_add(32)
}

fn canonical_view_retained_bytes(view: &CanonicalCommandView) -> usize {
    const VIEW_OVERHEAD: usize = 256;
    let edges = view.edges.iter().fold(0usize, |total, fact| {
        total.saturating_add(VIEW_OVERHEAD).saturating_add(
            view_string_bytes(&fact.source)
                .saturating_add(view_string_bytes(&fact.relation))
                .saturating_add(view_string_bytes(&fact.target))
                .saturating_add(view_string_bytes(&fact.operator))
                .saturating_add(view_string_bytes(&fact.program))
                .saturating_add(view_string_bytes(&fact.delegated_program))
                .saturating_add(view_string_vec_bytes(&fact.flags))
                .saturating_add(view_string_vec_bytes(&fact.args))
                .saturating_add(view_string_bytes(&fact.raw_target))
                .saturating_add(view_string_bytes(&fact.access))
                .saturating_add(view_string_bytes(&fact.certainty)),
        )
    });
    let match_records = view.match_records.iter().fold(0usize, |total, record| {
        total.saturating_add(VIEW_OVERHEAD).saturating_add(
            view_string_bytes(&record.operation)
                .saturating_add(view_string_bytes(&record.operator))
                .saturating_add(view_string_bytes(&record.program))
                .saturating_add(view_string_bytes(&record.delegated_program)),
        )
    });
    let operation_target_records =
        view.operation_target_records
            .iter()
            .fold(0usize, |total, record| {
                total.saturating_add(VIEW_OVERHEAD).saturating_add(
                    view_string_bytes(&record.operation)
                        .saturating_add(view_string_bytes(&record.target)),
                )
            });
    let target_records = view
        .target_match_records
        .iter()
        .fold(0usize, |total, record| {
            total.saturating_add(VIEW_OVERHEAD).saturating_add(
                view_string_bytes(&record.operation)
                    .saturating_add(view_string_bytes(&record.operator))
                    .saturating_add(view_string_bytes(&record.target)),
            )
        });
    let provenance = view.provenance.iter().fold(0usize, |total, fact| {
        total
            .saturating_add(VIEW_OVERHEAD)
            .saturating_add(view_string_bytes(&fact.origin))
            .saturating_add(view_string_bytes(&fact.detail))
    });
    let operations = view.operations.iter().fold(0usize, |total, operation| {
        total.saturating_add(view_string_bytes(operation))
    });
    let operators = view.operators.iter().fold(0usize, |total, operator| {
        total.saturating_add(view_string_bytes(operator))
    });
    VIEW_OVERHEAD
        .saturating_add(edges)
        .saturating_add(match_records)
        .saturating_add(target_records)
        .saturating_add(operation_target_records)
        .saturating_add(provenance)
        .saturating_add(operations)
        .saturating_add(operators)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EdgeViewScope {
    OwnerOnly,
    SharedBoundary,
    ChildConnector,
}

#[derive(Default)]
struct StreamExposure {
    exposed_output: HashSet<OccurrenceId>,
    exposed_input: HashSet<OccurrenceId>,
    exposed_output_endpoints: HashSet<EndpointId>,
    exposed_input_endpoints: HashSet<EndpointId>,
    incomplete: bool,
}

struct CommandMembership<'a> {
    graph: &'a CanonicalGraph,
    command_index: usize,
    chain_memo: HashMap<OccurrenceId, (bool, bool)>,
    target_ancestors: HashSet<OccurrenceId>,
    target_occurrences: Vec<OccurrenceId>,
    exposure: Option<StreamExposure>,
}

impl<'a> CommandMembership<'a> {
    fn new(graph: &'a CanonicalGraph, command_index: usize) -> Self {
        let mut target_ancestors = HashSet::new();
        let mut target_occurrences = Vec::new();
        let indexed = graph
            .occurrence_index()
            .by_command
            .get(&command_index)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for &occurrence_id in indexed {
            let Some(occurrence) = graph.occurrences.get(occurrence_id) else {
                continue;
            };
            target_occurrences.push(occurrence.id);
            let mut current = occurrence.parent;
            let mut depth = 0usize;
            while let Some(id) = current {
                if !target_ancestors.insert(id) {
                    break;
                }
                let Some(parent) = graph.occurrences.get(id) else {
                    break;
                };
                current = parent.parent;
                depth += 1;
                if depth > graph.occurrences.len() {
                    break;
                }
            }
        }
        Self {
            graph,
            command_index,
            chain_memo: HashMap::new(),
            target_ancestors,
            target_occurrences,
            exposure: None,
        }
    }

    fn relevant_occurrences(&self) -> HashSet<OccurrenceId> {
        let occurrence_index = self.graph.occurrence_index();
        let mut relevant = self.target_ancestors.clone();
        let mut stack = self.target_occurrences.clone();
        let mut seen_descendants = HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen_descendants.insert(id) {
                continue;
            }
            relevant.insert(id);
            if let Some(children) = occurrence_index.children.get(&id) {
                stack.extend(children.iter().copied());
            }
        }
        relevant
    }

    fn candidate_edges(&mut self) -> Vec<usize> {
        self.ensure_exposure();
        let occurrence_index = self.graph.occurrence_index();
        let mut provenance_relevant: HashSet<OccurrenceId> = self
            .target_ancestors
            .iter()
            .copied()
            .filter(|&ancestor| {
                self.graph
                    .occurrences
                    .get(ancestor)
                    .is_some_and(|occurrence| occurrence.kind != CanonicalOccurrenceKind::Command)
            })
            .collect();
        let mut ancestor_endpoint_relevant = HashSet::new();
        let mut endpoint_relevant = HashSet::new();
        let mut stack = self.target_occurrences.clone();
        let mut seen_descendants = HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen_descendants.insert(id) {
                continue;
            }
            provenance_relevant.insert(id);
            endpoint_relevant.insert(id);
            if let Some(children) = occurrence_index.children.get(&id) {
                stack.extend(children.iter().copied());
            }
        }
        for &ancestor in &self.target_ancestors {
            if self
                .graph
                .occurrences
                .get(ancestor)
                .is_some_and(|occurrence| occurrence.kind != CanonicalOccurrenceKind::Command)
            {
                ancestor_endpoint_relevant.insert(ancestor);
            }
        }
        let mut exposure_endpoint_relevant = HashSet::new();
        if let Some(exposure) = &self.exposure {
            provenance_relevant.extend(exposure.exposed_output.iter().copied());
            provenance_relevant.extend(exposure.exposed_input.iter().copied());
            exposure_endpoint_relevant.extend(exposure.exposed_output.iter().copied());
            exposure_endpoint_relevant.extend(exposure.exposed_input.iter().copied());
        }
        let edge_index = self.graph.edge_index();
        let mut candidates = Vec::new();
        for owner in provenance_relevant {
            if let Some(edges) = edge_index.by_provenance.get(&owner) {
                candidates.extend(edges.iter().copied());
            }
        }
        for owner in endpoint_relevant {
            if let Some(edges) = edge_index.by_endpoint.get(&owner) {
                candidates.extend(edges.iter().copied());
            }
        }
        for owner in ancestor_endpoint_relevant {
            if let Some(edges) = edge_index.by_shared_endpoint.get(&owner) {
                candidates.extend(edges.iter().copied());
            }
        }
        for owner in exposure_endpoint_relevant {
            if let Some(edges) = edge_index.by_exposure_endpoint.get(&owner) {
                candidates.extend(edges.iter().copied());
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        const MAX_VIEW_CANDIDATE_EDGES: usize = 65_536;
        if candidates.len() > MAX_VIEW_CANDIDATE_EDGES {
            candidates.truncate(MAX_VIEW_CANDIDATE_EDGES);
            if let Some(exposure) = &mut self.exposure {
                exposure.incomplete = true;
            }
        }
        candidates
    }

    // Returns `(chain_has_any_command_index, chain_matches_view_command)`.
    fn chain_info(&mut self, occurrence: OccurrenceId) -> (bool, bool) {
        if let Some(info) = self.chain_memo.get(&occurrence) {
            return *info;
        }
        let mut path = Vec::new();
        let mut current = Some(occurrence);
        let mut base = (false, false);
        let mut depth = 0usize;
        while let Some(id) = current {
            if let Some(info) = self.chain_memo.get(&id) {
                base = *info;
                break;
            }
            let Some(occurrence) = self.graph.occurrences.get(id) else {
                break;
            };
            path.push(id);
            current = occurrence.parent;
            depth += 1;
            if depth > self.graph.occurrences.len() {
                break;
            }
        }
        let mut info = base;
        for id in path.into_iter().rev() {
            if let Some(occurrence) = self.graph.occurrences.get(id) {
                if let Some(index) = occurrence.command_index {
                    info.0 = true;
                    if index == self.command_index {
                        info.1 = true;
                    }
                }
            }
            self.chain_memo.insert(id, info);
        }
        info
    }

    fn ensure_exposure(&mut self) {
        if self.exposure.is_some() {
            return;
        }
        let graph = self.graph;
        let adjacency = graph.stream_adjacency();
        let endpoint_index = graph.endpoint_index();
        let mut exposure_occurrences = self.target_occurrences.clone();
        for target in &self.target_occurrences {
            let has_endpoints = endpoint_index.by_owner.contains_key(target);
            if !has_endpoints {
                if let Some(parent) = graph
                    .occurrences()
                    .get(*target)
                    .and_then(|occurrence| occurrence.parent)
                {
                    exposure_occurrences.push(parent);
                }
            }
        }
        let mut stdout_starts = Vec::new();
        let mut stdin_starts = Vec::new();
        let directions = graph.explicit_directions();
        for owner in exposure_occurrences {
            let Some(endpoints) = endpoint_index.by_owner.get(&owner) else {
                continue;
            };
            for &id in endpoints {
                let Some(endpoint) = graph.endpoints.get(id) else {
                    continue;
                };
                if endpoint.kind == CanonicalEndpointKind::Stream {
                    if directions.input.contains(&id) {
                        stdin_starts.push(id);
                    } else if directions.output.contains(&id) {
                        stdout_starts.push(id);
                    } else if endpoint.value == "0" {
                        stdin_starts.push(id);
                    } else {
                        stdout_starts.push(id);
                    }
                }
            }
        }
        let mut exposure = StreamExposure::default();
        let mut allowed_owners = self.target_ancestors.clone();
        allowed_owners.extend(self.target_occurrences.iter().copied());
        // Do not traverse compound connector routes into sibling child
        // commands sharing an ancestor: sibling-to-sibling exposure is the
        // quadratic amplification path (#24). Non-sibling external boundary
        // owners remain traversable so captures attached through a shared
        // boundary stay policy-visible.
        let mut blocked_siblings: HashSet<OccurrenceId> = HashSet::new();
        let occurrence_index = graph.occurrence_index();
        for ancestor in self
            .target_ancestors
            .iter()
            .copied()
            .chain(self.target_occurrences.iter().copied())
        {
            if let Some(children) = occurrence_index.children.get(&ancestor) {
                blocked_siblings.extend(children.iter().copied());
            }
        }
        for target in self
            .target_occurrences
            .iter()
            .copied()
            .chain(self.target_ancestors.iter().copied())
        {
            blocked_siblings.remove(&target);
        }
        const MAX_EXPOSURE_VISITS: usize = 16_384;
        let mut visits = 0usize;
        let mut stack = stdout_starts;
        let mut seen = HashSet::new();
        while let Some(endpoint_id) = stack.pop() {
            visits = visits.saturating_add(1);
            if visits > MAX_EXPOSURE_VISITS {
                exposure.incomplete = true;
                break;
            }
            if !seen.insert(endpoint_id) {
                continue;
            }
            exposure.exposed_output_endpoints.insert(endpoint_id);
            if let Some(owner) = graph
                .endpoints
                .get(endpoint_id)
                .and_then(|endpoint| endpoint.owner)
            {
                exposure.exposed_output.insert(owner);
            }
            if let Some(next) = adjacency.outgoing.get(&endpoint_id) {
                for &candidate in next {
                    let owner = graph
                        .endpoints
                        .get(candidate)
                        .and_then(|endpoint| endpoint.owner);
                    if owner.is_none_or(|owner| {
                        allowed_owners.contains(&owner) || !blocked_siblings.contains(&owner)
                    }) {
                        stack.push(candidate);
                    }
                }
            }
        }
        let mut stack = stdin_starts;
        let mut seen = HashSet::new();
        while let Some(endpoint_id) = stack.pop() {
            visits = visits.saturating_add(1);
            if visits > MAX_EXPOSURE_VISITS {
                exposure.incomplete = true;
                break;
            }
            if !seen.insert(endpoint_id) {
                continue;
            }
            exposure.exposed_input_endpoints.insert(endpoint_id);
            if let Some(owner) = graph
                .endpoints
                .get(endpoint_id)
                .and_then(|endpoint| endpoint.owner)
            {
                exposure.exposed_input.insert(owner);
            }
            if let Some(previous) = adjacency.incoming.get(&endpoint_id) {
                for &candidate in previous {
                    let owner = graph
                        .endpoints
                        .get(candidate)
                        .and_then(|endpoint| endpoint.owner);
                    if owner.is_none_or(|owner| {
                        allowed_owners.contains(&owner) || !blocked_siblings.contains(&owner)
                    }) {
                        stack.push(candidate);
                    }
                }
            }
        }
        self.exposure = Some(exposure);
    }

    fn owner_capture_exposed(&mut self, owner: OccurrenceId, edge: &CanonicalEdge) -> bool {
        self.ensure_exposure();
        let Some(exposure) = self.exposure.as_ref() else {
            return false;
        };
        let source_matches = self
            .graph
            .endpoints
            .get(edge.source)
            .and_then(|endpoint| endpoint.owner)
            == Some(owner);
        let target_matches = self
            .graph
            .endpoints
            .get(edge.target)
            .and_then(|endpoint| endpoint.owner)
            == Some(owner);
        (source_matches && exposure.exposed_output_endpoints.contains(&edge.source))
            || (target_matches && exposure.exposed_input_endpoints.contains(&edge.target))
    }

    fn occurrence_visible(&mut self, occurrence: OccurrenceId) -> bool {
        self.owner_matches_command(occurrence)
    }

    fn owner_matches_command(&mut self, occurrence: OccurrenceId) -> bool {
        let (_, matches) = self.chain_info(occurrence);
        if matches {
            return true;
        }
        // Only an unindexed boundary occurrence itself can stand for a
        // descendant command carrier. An indexed outer ancestor must not hide
        // an inner unindexed boundary's descendant relationship.
        let owner_unindexed = self
            .graph
            .occurrences
            .get(occurrence)
            .is_some_and(|candidate| candidate.command_index.is_none());
        owner_unindexed && self.target_ancestors.contains(&occurrence)
    }

    fn owner_chain_matches_command(&mut self, occurrence: OccurrenceId) -> bool {
        self.chain_info(occurrence).1
    }

    fn owner_boundary_ancestor(&self, occurrence: OccurrenceId) -> bool {
        self.graph
            .occurrences
            .get(occurrence)
            .is_some_and(|candidate| {
                candidate.kind != CanonicalOccurrenceKind::Command
                    && self.target_ancestors.contains(&occurrence)
            })
    }

    fn edge_scope(&self, edge: &CanonicalEdge) -> EdgeViewScope {
        let provenance = self.graph.provenance.get(edge.provenance);
        let operator = provenance
            .map(|provenance| provenance.operator.as_str())
            .unwrap_or("");
        // Group-body connectors are child-specific; their provenance owner is
        // the child occurrence, and their shared parent endpoint must not make
        // them visible to sibling commands (or nested unindexed siblings).
        if operator == "compound" {
            return EdgeViewScope::ChildConnector;
        }
        if matches!(operator, "|" | "|&") {
            return EdgeViewScope::SharedBoundary;
        }
        let owner_kind = provenance
            .and_then(|provenance| self.graph.occurrences.get(provenance.occurrence))
            .map(|occurrence| occurrence.kind);
        if owner_kind.is_some_and(|kind| kind != CanonicalOccurrenceKind::Command)
            && !operator.is_empty()
            && !matches!(operator, "command" | "$(...)" | "<(...)" | ">(...)")
        {
            return EdgeViewScope::SharedBoundary;
        }
        EdgeViewScope::OwnerOnly
    }

    fn edge_visible(&mut self, edge: &CanonicalEdge) -> bool {
        let provenance_owner = self
            .graph
            .provenance
            .get(edge.provenance)
            .map(|provenance| provenance.occurrence);
        // Child-specific group connectors follow the child provenance owner
        // only. Shared boundary edges (pipes, group redirects) attach to every
        // side's command carrier, including an indexed producer paired with an
        // unindexed compound consumer.
        match self.edge_scope(edge) {
            EdgeViewScope::ChildConnector => {
                provenance_owner.is_some_and(|owner| self.owner_matches_command(owner))
            }
            EdgeViewScope::OwnerOnly => {
                if let Some(owner) = provenance_owner {
                    if self.owner_chain_matches_command(owner) {
                        return true;
                    }
                    let owner_occurrence = self.graph.occurrences.get(owner);
                    let owner_unindexed = owner_occurrence
                        .is_some_and(|occurrence| occurrence.command_index.is_none());
                    let owner_compound_boundary = owner_occurrence.is_some_and(|occurrence| {
                        occurrence.kind != CanonicalOccurrenceKind::Command
                    });
                    if (owner_unindexed || owner_compound_boundary)
                        && self.owner_capture_exposed(owner, edge)
                    {
                        return true;
                    }
                }
                let source_owner = self
                    .graph
                    .endpoints
                    .get(edge.source)
                    .and_then(|endpoint| endpoint.owner);
                let target_owner = self
                    .graph
                    .endpoints
                    .get(edge.target)
                    .and_then(|endpoint| endpoint.owner);
                [source_owner, target_owner]
                    .into_iter()
                    .flatten()
                    .any(|owner| self.owner_chain_matches_command(owner))
            }
            EdgeViewScope::SharedBoundary => {
                let operator = self
                    .graph
                    .provenance
                    .get(edge.provenance)
                    .map(|provenance| provenance.operator.as_str())
                    .unwrap_or("");
                if provenance_owner.is_some_and(|owner| {
                    self.owner_matches_command(owner) || self.owner_boundary_ancestor(owner)
                }) {
                    return true;
                }
                if matches!(operator, "|" | "|&") {
                    let source_owner = self
                        .graph
                        .endpoints
                        .get(edge.source)
                        .and_then(|endpoint| endpoint.owner);
                    let target_owner = self
                        .graph
                        .endpoints
                        .get(edge.target)
                        .and_then(|endpoint| endpoint.owner);
                    return [source_owner, target_owner]
                        .into_iter()
                        .flatten()
                        .any(|owner| {
                            self.owner_matches_command(owner) || self.owner_boundary_ancestor(owner)
                        });
                }
                false
            }
        }
    }
}

fn occurrence_provenance_detail_hash(occurrence: Option<&CanonicalOccurrence>) -> u64 {
    let mut hasher = DefaultHasher::new();
    if let Some(occurrence) = occurrence {
        hasher.write(occurrence.program.as_bytes());
        if !occurrence.delegated_program.is_empty() {
            hasher.write(b" -> ");
            hasher.write(occurrence.delegated_program.as_bytes());
        }
    }
    hasher.finish()
}

fn hash_provenance_from_detail(operator: &str, detail_hash: u64) -> u64 {
    let mut hasher = DefaultHasher::new();
    operator.hash(&mut hasher);
    detail_hash.hash(&mut hasher);
    hasher.finish()
}

fn provenance_fact_matches(
    fact: &ProvenanceFact,
    origin: &str,
    program: &str,
    delegated_program: &str,
) -> bool {
    if fact.origin != origin {
        return false;
    }
    if delegated_program.is_empty() {
        return fact.detail == program;
    }
    let bytes = fact.detail.as_bytes();
    let program_bytes = program.as_bytes();
    let delegated_bytes = delegated_program.as_bytes();
    bytes.len()
        == program_bytes
            .len()
            .saturating_add(4)
            .saturating_add(delegated_bytes.len())
        && bytes.starts_with(program_bytes)
        && bytes
            .get(program_bytes.len()..program_bytes.len().saturating_add(4))
            .is_some_and(|separator| separator == b" -> ")
        && bytes.ends_with(delegated_bytes)
}

#[derive(Clone, Copy)]
struct OccurrenceMetadata {
    hash: u64,
    bytes: usize,
}

fn occurrence_metadata(occurrence: Option<&CanonicalOccurrence>) -> OccurrenceMetadata {
    const STRING_OVERHEAD: usize = 32;
    let program = occurrence.map_or("", |occurrence| occurrence.program.as_str());
    let delegated = occurrence.map_or("", |occurrence| occurrence.delegated_program.as_str());
    let flags = occurrence.map_or(&[][..], |occurrence| occurrence.flags.as_slice());
    let args = occurrence.map_or(&[][..], |occurrence| occurrence.args.as_slice());
    let mut hasher = DefaultHasher::new();
    program.hash(&mut hasher);
    delegated.hash(&mut hasher);
    flags.hash(&mut hasher);
    args.hash(&mut hasher);
    let flags_bytes = flags
        .iter()
        .map(|flag| flag.len().saturating_add(STRING_OVERHEAD))
        .sum::<usize>();
    let args_bytes = args
        .iter()
        .map(|arg| arg.len().saturating_add(STRING_OVERHEAD))
        .sum::<usize>();
    OccurrenceMetadata {
        hash: hasher.finish(),
        bytes: program
            .len()
            .saturating_add(delegated.len().saturating_add(2 * STRING_OVERHEAD))
            .saturating_add(flags_bytes)
            .saturating_add(args_bytes),
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_edge_fact_fields(
    hasher: &mut DefaultHasher,
    source: &str,
    relation: &str,
    target: &str,
    operator: &str,
    occurrence_hash: u64,
    raw_target: &str,
    access: &str,
    append: bool,
    unresolved: bool,
    certainty: &str,
    remote: bool,
) {
    source.hash(hasher);
    relation.hash(hasher);
    target.hash(hasher);
    operator.hash(hasher);
    occurrence_hash.hash(hasher);
    raw_target.hash(hasher);
    access.hash(hasher);
    append.hash(hasher);
    unresolved.hash(hasher);
    certainty.hash(hasher);
    remote.hash(hasher);
}

#[allow(clippy::too_many_arguments)]
fn edge_fact_fields_match(
    fact: &CanonicalEdgeFact,
    metadata_equal: bool,
    source: &str,
    relation: &str,
    target: &str,
    operator: &str,
    program: &str,
    delegated_program: &str,
    flags: &[String],
    args: &[String],
    raw_target: &str,
    access: &str,
    append: bool,
    unresolved: bool,
    certainty: &str,
    remote: bool,
) -> bool {
    fact.source == source
        && fact.relation == relation
        && fact.target == target
        && fact.operator == operator
        && (metadata_equal
            || (fact.program == program
                && fact.delegated_program == delegated_program
                && fact.flags.as_slice() == flags
                && fact.args.as_slice() == args))
        && fact.raw_target == raw_target
        && fact.access == access
        && fact.append == append
        && fact.unresolved == unresolved
        && fact.certainty == certainty
        && fact.remote == remote
}

impl CanonicalGraph {
    /// Create an empty canonical graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn stream_adjacency(&self) -> &StreamAdjacency {
        self.stream_adjacency
            .get_or_init(|| StreamAdjacency::from_graph(self))
    }

    pub(crate) fn direction_overrides(&self) -> &HashMap<EndpointId, bool> {
        &self.direction_overrides
    }

    pub(crate) fn mark_endpoint_direction(&mut self, endpoint: EndpointId, input: bool) {
        self.direction_overrides.insert(endpoint, input);
        self.direction_cache = OnceLock::new();
    }

    pub(crate) fn explicit_directions(&self) -> &ExplicitDirections {
        self.direction_cache.get_or_init(|| {
            let mut directions = explicit_directions_for(&self.edges, &self.provenance);
            for (&endpoint, &input) in &self.direction_overrides {
                directions.set(endpoint, input);
            }
            directions
        })
    }

    fn occurrence_index(&self) -> &OccurrenceIndex {
        self.occurrence_index
            .get_or_init(|| OccurrenceIndex::from_graph(self))
    }

    fn endpoint_index(&self) -> &EndpointIndex {
        self.endpoint_index
            .get_or_init(|| EndpointIndex::from_graph(self))
    }

    fn edge_index(&self) -> &EdgeIndex {
        self.edge_index.get_or_init(|| EdgeIndex::from_graph(self))
    }

    /// Append an occurrence and return its stable index.
    pub fn push_occurrence(&mut self, mut occurrence: CanonicalOccurrence) -> OccurrenceId {
        self.stream_adjacency = OnceLock::new();
        self.direction_cache = OnceLock::new();
        self.occurrence_index = OnceLock::new();
        self.edge_index = OnceLock::new();
        let id = self.occurrences.len();
        occurrence.id = id;
        self.occurrences.push(occurrence);
        id
    }

    /// Append an endpoint and return its stable index.
    pub fn push_endpoint(&mut self, endpoint: CanonicalEndpoint) -> EndpointId {
        self.stream_adjacency = OnceLock::new();
        self.direction_cache = OnceLock::new();
        self.endpoint_index = OnceLock::new();
        self.edge_index = OnceLock::new();
        let id = self.endpoints.len();
        self.endpoints.push(endpoint);
        id
    }

    /// Append provenance and return its stable index.
    pub fn push_provenance(&mut self, provenance: CanonicalProvenance) -> ProvenanceId {
        self.stream_adjacency = OnceLock::new();
        self.direction_cache = OnceLock::new();
        self.edge_index = OnceLock::new();
        let id = self.provenance.len();
        self.provenance.push(provenance);
        id
    }

    /// Append a directed edge.
    pub fn push_edge(&mut self, edge: CanonicalEdge) -> usize {
        self.stream_adjacency = OnceLock::new();
        self.direction_cache = OnceLock::new();
        self.edge_index = OnceLock::new();
        let id = self.edges.len();
        self.edges.push(edge);
        id
    }

    fn endpoint_label_or_unknown(&self, endpoint: EndpointId) -> String {
        self.endpoints
            .get(endpoint)
            .map(CanonicalEndpoint::label)
            .unwrap_or_else(|| "unknown".to_string())
    }

    fn edge_owner_unresolved(&self, edge: &CanonicalEdge) -> bool {
        let provenance_occurrence = self
            .provenance
            .get(edge.provenance)
            .map(|provenance| provenance.occurrence);
        let source_owner = self.endpoints.get(edge.source).and_then(|e| e.owner);
        let target_owner = self.endpoints.get(edge.target).and_then(|e| e.owner);
        [provenance_occurrence, source_owner, target_owner]
            .into_iter()
            .flatten()
            .any(|id| self.occurrences.get(id).is_some_and(|o| o.unresolved))
    }

    fn edge_fact_unresolved(&self, edge: &CanonicalEdge) -> bool {
        let source_unresolved = self
            .endpoints
            .get(edge.source)
            .is_none_or(|endpoint| endpoint.unresolved);
        let target_unresolved = self
            .endpoints
            .get(edge.target)
            .is_none_or(|endpoint| endpoint.unresolved);
        edge.unresolved
            || source_unresolved
            || target_unresolved
            || self.edge_owner_unresolved(edge)
    }

    /// Convert one graph edge into a policy-visible fact.
    #[must_use]
    pub fn edge_fact(&self, edge: &CanonicalEdge) -> CanonicalEdgeFact {
        let provenance = self.provenance.get(edge.provenance);
        let occurrence = provenance.and_then(|p| self.occurrences.get(p.occurrence));
        let operator = provenance.map(|p| p.operator.clone()).unwrap_or_default();
        let raw_target = provenance.map(|p| p.raw_target.clone()).unwrap_or_default();
        let remote = edge.remote
            || provenance.is_some_and(|p| p.remote)
            || occurrence.is_some_and(|o| o.remote);
        CanonicalEdgeFact {
            source: self.endpoint_label_or_unknown(edge.source),
            relation: edge.operation.as_str().to_string(),
            target: self.endpoint_label_or_unknown(edge.target),
            operator,
            program: occurrence.map(|o| o.program.clone()).unwrap_or_default(),
            delegated_program: occurrence
                .map(|o| o.delegated_program.clone())
                .unwrap_or_default(),
            flags: occurrence.map(|o| o.flags.clone()).unwrap_or_default(),
            args: occurrence.map(|o| o.args.clone()).unwrap_or_default(),
            raw_target,
            access: edge.mode.as_str().to_string(),
            append: edge.append || edge.mode == CanonicalAccessMode::Append,
            unresolved: self.edge_fact_unresolved(edge),
            certainty: edge.certainty.as_str().to_string(),
            remote,
        }
    }

    fn estimate_edge_fact_bytes(&self, edge: &CanonicalEdge, occurrence_bytes: usize) -> usize {
        const STRING_OVERHEAD: usize = 32;
        let endpoint_bytes = |id: EndpointId| {
            self.endpoints
                .get(id)
                .map_or(64, |endpoint| endpoint.value.len().saturating_add(96))
        };
        let provenance = self.provenance.get(edge.provenance);
        256usize
            .saturating_add(endpoint_bytes(edge.source))
            .saturating_add(endpoint_bytes(edge.target))
            .saturating_add(provenance.map_or(0, |p| {
                p.operator
                    .len()
                    .saturating_add(p.raw_target.len())
                    .saturating_add(2 * STRING_OVERHEAD)
            }))
            .saturating_add(occurrence_bytes)
    }

    /// Build the canonical per-command view for the intent at `command_index`.
    #[must_use]
    pub fn command_view(&self, command_index: usize) -> CanonicalCommandView {
        let mut view = CanonicalCommandView {
            incomplete: self.incomplete,
            ..CanonicalCommandView::default()
        };
        let mut membership = CommandMembership::new(self, command_index);
        for occurrence_id in membership.relevant_occurrences() {
            if self
                .occurrences
                .get(occurrence_id)
                .is_some_and(|occurrence| occurrence.unresolved)
                && membership.occurrence_visible(occurrence_id)
            {
                view.unresolved = true;
                break;
            }
        }
        let mut seen_fact_hashes: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut fact_metadata_ids: Vec<Option<OccurrenceId>> = Vec::new();
        let mut occurrence_metadata_cache: HashMap<OccurrenceId, OccurrenceMetadata> =
            HashMap::new();
        let mut occurrence_detail_hashes: HashMap<OccurrenceId, u64> = HashMap::new();
        let mut occurrence_program_cache: HashMap<Option<OccurrenceId>, (Arc<str>, Arc<str>)> =
            HashMap::new();
        let mut seen_provenance_identities: HashSet<(Option<OccurrenceId>, &str)> = HashSet::new();
        let mut seen_record_identities: HashSet<(Option<OccurrenceId>, &'static str, &str, &str)> =
            HashSet::new();
        let mut seen_match_identities: HashSet<(Option<OccurrenceId>, &'static str, &str)> =
            HashSet::new();
        let empty_metadata = occurrence_metadata(None);
        let empty_detail_hash = occurrence_provenance_detail_hash(None);
        let mut seen_match_records: HashSet<CanonicalMatchRecord> = HashSet::new();
        let mut seen_target_match_records: HashSet<CanonicalTargetMatchRecord> = HashSet::new();
        let mut seen_operation_target_identities: HashSet<(&'static str, &str)> = HashSet::new();
        let mut seen_operations: HashSet<String> = HashSet::new();
        let mut seen_operators: HashSet<String> = HashSet::new();
        let mut seen_provenance_hashes: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut program_cache: HashMap<&str, Arc<str>> = HashMap::new();
        let mut delegated_cache: HashMap<&str, Arc<str>> = HashMap::new();
        let mut operator_cache: HashMap<&str, Arc<str>> = HashMap::new();
        let mut raw_target_cache: HashMap<&str, Arc<str>> = HashMap::new();
        let mut operation_cache: HashMap<&'static str, Arc<str>> = HashMap::new();
        let mut record_budget = CANONICAL_MAX_VIEW_RECORD_BYTES;
        let mut records_exhausted = false;
        let mut provenance_bytes = 0usize;
        let mut materialized_bytes = 0usize;
        let candidate_edges = membership.candidate_edges();
        if membership
            .exposure
            .as_ref()
            .is_some_and(|exposure| exposure.incomplete)
        {
            view.incomplete = true;
            view.unresolved = true;
        }
        for edge_index in candidate_edges {
            let Some(edge) = self.edges.get(edge_index) else {
                continue;
            };
            if !membership.edge_visible(edge) {
                continue;
            }
            let provenance = self.provenance.get(edge.provenance);
            let operator = provenance
                .map(|provenance| provenance.operator.as_str())
                .unwrap_or("");
            let raw_target = provenance
                .map(|provenance| provenance.raw_target.as_str())
                .unwrap_or("");
            let occurrence = provenance.and_then(|p| self.occurrences.get(p.occurrence));
            let occurrence_id = occurrence.map(|occurrence| occurrence.id);
            let relation = edge.operation.as_str();
            let access = edge.mode.as_str();
            let certainty = edge.certainty.as_str();
            let append = edge.append || edge.mode == CanonicalAccessMode::Append;
            let unresolved = self.edge_fact_unresolved(edge);
            let remote = edge.remote
                || provenance.is_some_and(|p| p.remote)
                || occurrence.is_some_and(|o| o.remote);
            if edge.certainty != CanonicalCertainty::Known {
                view.incomplete = true;
            }
            if unresolved {
                view.unresolved = true;
            }
            let operation = relation.to_string();
            if seen_operations.insert(operation) {
                view.operations.push(relation.to_string());
            }
            let operator_string = operator.to_string();
            if seen_operators.insert(operator_string) {
                view.operators.push(operator.to_string());
            }
            let program = occurrence
                .map(|occurrence| occurrence.program.as_str())
                .unwrap_or("");
            let delegated_program = occurrence
                .map(|occurrence| occurrence.delegated_program.as_str())
                .unwrap_or("");
            let match_identity = (occurrence_id, relation, operator);
            let match_identity_cached =
                !records_exhausted && seen_match_identities.contains(&match_identity);
            let target_identity = (occurrence_id, relation, operator, raw_target);
            let target_identity_cached =
                !records_exhausted && seen_record_identities.contains(&target_identity);
            if !records_exhausted && !(match_identity_cached && target_identity_cached) {
                let operation_shared = if let Some(operation) =
                    operation_cache.get(relation).cloned()
                {
                    Some(operation)
                } else if charge_view_budget(&mut record_budget, relation.len().saturating_add(96))
                {
                    let operation: Arc<str> = Arc::from(relation);
                    operation_cache.insert(relation, Arc::clone(&operation));
                    Some(operation)
                } else {
                    records_exhausted = true;
                    view.match_records_incomplete = true;
                    view.incomplete = true;
                    None
                };
                let operator_shared = if records_exhausted {
                    None
                } else if let Some(operator) = operator_cache.get(operator).cloned() {
                    Some(operator)
                } else if charge_view_budget(&mut record_budget, operator.len().saturating_add(96))
                {
                    let operator_arc: Arc<str> = Arc::from(operator);
                    operator_cache.insert(operator, Arc::clone(&operator_arc));
                    Some(operator_arc)
                } else {
                    records_exhausted = true;
                    view.match_records_incomplete = true;
                    view.incomplete = true;
                    None
                };
                let raw_target_shared = if records_exhausted {
                    None
                } else if let Some(target) = raw_target_cache.get(raw_target).cloned() {
                    Some(target)
                } else if charge_view_budget(
                    &mut record_budget,
                    raw_target.len().saturating_add(96),
                ) {
                    let target_arc: Arc<str> = Arc::from(raw_target);
                    raw_target_cache.insert(raw_target, Arc::clone(&target_arc));
                    Some(target_arc)
                } else {
                    records_exhausted = true;
                    view.match_records_incomplete = true;
                    view.incomplete = true;
                    None
                };
                let (program_shared, delegated_shared) =
                    if records_exhausted || match_identity_cached {
                        (None, None)
                    } else if let Some((program_arc, delegated_arc)) =
                        occurrence_program_cache.get(&occurrence_id).cloned()
                    {
                        (Some(program_arc), Some(delegated_arc))
                    } else {
                        let program_shared =
                            if let Some(program_arc) = program_cache.get(program).cloned() {
                                Some(program_arc)
                            } else if charge_view_budget(
                                &mut record_budget,
                                program.len().saturating_add(96),
                            ) {
                                let program_arc: Arc<str> = Arc::from(program);
                                program_cache.insert(program, Arc::clone(&program_arc));
                                Some(program_arc)
                            } else {
                                records_exhausted = true;
                                view.match_records_incomplete = true;
                                view.incomplete = true;
                                None
                            };
                        let delegated_shared = if records_exhausted {
                            None
                        } else if let Some(delegated_arc) =
                            delegated_cache.get(delegated_program).cloned()
                        {
                            Some(delegated_arc)
                        } else if charge_view_budget(
                            &mut record_budget,
                            delegated_program.len().saturating_add(96),
                        ) {
                            let delegated_arc: Arc<str> = Arc::from(delegated_program);
                            delegated_cache.insert(delegated_program, Arc::clone(&delegated_arc));
                            Some(delegated_arc)
                        } else {
                            records_exhausted = true;
                            view.match_records_incomplete = true;
                            view.incomplete = true;
                            None
                        };
                        if let (Some(program_arc), Some(delegated_arc)) =
                            (&program_shared, &delegated_shared)
                        {
                            occurrence_program_cache.insert(
                                occurrence_id,
                                (Arc::clone(program_arc), Arc::clone(delegated_arc)),
                            );
                        }
                        (program_shared, delegated_shared)
                    };
                if let (Some(operation), Some(operator_arc), Some(raw_target_arc)) =
                    (operation_shared, operator_shared, raw_target_shared)
                {
                    if !match_identity_cached {
                        if let (Some(program_arc), Some(delegated_arc)) =
                            (program_shared, delegated_shared)
                        {
                            let match_record = CanonicalMatchRecord {
                                operation: Arc::clone(&operation),
                                operator: Arc::clone(&operator_arc),
                                program: program_arc,
                                delegated_program: delegated_arc,
                            };
                            if !seen_match_records.contains(&match_record) {
                                let record_bytes = relation
                                    .len()
                                    .saturating_add(operator.len())
                                    .saturating_add(program.len())
                                    .saturating_add(delegated_program.len())
                                    .saturating_add(160);
                                if charge_view_budget(&mut record_budget, record_bytes) {
                                    seen_match_records.insert(match_record.clone());
                                    view.match_records.push(match_record);
                                } else {
                                    records_exhausted = true;
                                    view.match_records_incomplete = true;
                                    view.incomplete = true;
                                }
                            }
                        }
                    }
                    if !records_exhausted {
                        let target_record = CanonicalTargetMatchRecord {
                            operation: Arc::clone(&operation),
                            operator: Arc::clone(&operator_arc),
                            target: Arc::clone(&raw_target_arc),
                        };
                        if !seen_target_match_records.contains(&target_record) {
                            let record_bytes = relation
                                .len()
                                .saturating_add(operator.len())
                                .saturating_add(raw_target.len())
                                .saturating_add(128);
                            if charge_view_budget(&mut record_budget, record_bytes) {
                                seen_target_match_records.insert(target_record.clone());
                                view.target_match_records.push(target_record);
                            } else {
                                records_exhausted = true;
                                view.match_records_incomplete = true;
                                view.incomplete = true;
                            }
                        }
                    }
                }
                if !records_exhausted {
                    if !match_identity_cached {
                        seen_match_identities.insert(match_identity);
                    }
                    if !target_identity_cached {
                        seen_record_identities.insert(target_identity);
                    }
                }
            }
            let descriptor_modification = edge.operation == CanonicalOperation::Modify
                && matches!(
                    edge.mode,
                    CanonicalAccessMode::Duplicate | CanonicalAccessMode::Close
                );
            let file_correlated_operation = !descriptor_modification
                && (self.endpoints.get(edge.source).is_some_and(|endpoint| {
                    matches!(
                        endpoint.kind,
                        CanonicalEndpointKind::File | CanonicalEndpointKind::Network
                    )
                }) || self.endpoints.get(edge.target).is_some_and(|endpoint| {
                    matches!(
                        endpoint.kind,
                        CanonicalEndpointKind::File | CanonicalEndpointKind::Network
                    )
                }));
            if !records_exhausted && file_correlated_operation {
                let identity = (relation, raw_target);
                if !seen_operation_target_identities.contains(&identity) {
                    let record_bytes = relation
                        .len()
                        .saturating_add(raw_target.len())
                        .saturating_add(96);
                    if charge_view_budget(&mut record_budget, record_bytes) {
                        seen_operation_target_identities.insert(identity);
                        let operation_target_record = CanonicalOperationTargetRecord {
                            operation: Arc::from(relation),
                            target: Arc::from(raw_target),
                        };
                        view.operation_target_records.push(operation_target_record);
                    } else {
                        records_exhausted = true;
                        view.match_records_incomplete = true;
                        view.incomplete = true;
                    }
                }
            }
            let provenance_identity = (occurrence_id, operator);
            if !seen_provenance_identities.contains(&provenance_identity) {
                let provenance_detail_len = if delegated_program.is_empty() {
                    program.len()
                } else {
                    program
                        .len()
                        .saturating_add(4)
                        .saturating_add(delegated_program.len())
                };
                let provenance_fact_bytes = operator
                    .len()
                    .saturating_add(provenance_detail_len)
                    .saturating_add(128);
                let detail_hash = match occurrence_id {
                    Some(id) => *occurrence_detail_hashes
                        .entry(id)
                        .or_insert_with(|| occurrence_provenance_detail_hash(occurrence)),
                    None => empty_detail_hash,
                };
                let provenance_hash = hash_provenance_from_detail(operator, detail_hash);
                let provenance_duplicate = seen_provenance_hashes
                    .get(&provenance_hash)
                    .is_some_and(|indices| {
                        indices.iter().any(|&index| {
                            view.provenance.get(index).is_some_and(|fact| {
                                provenance_fact_matches(fact, operator, program, delegated_program)
                            })
                        })
                    });
                if provenance_duplicate {
                    // No new retained evidence.
                } else if provenance_bytes.saturating_add(provenance_fact_bytes)
                    <= CANONICAL_MAX_VIEW_PROVENANCE_BYTES
                {
                    let provenance_fact = ProvenanceFact {
                        origin: operator.to_string(),
                        detail: if delegated_program.is_empty() {
                            program.to_string()
                        } else {
                            format!("{program} -> {delegated_program}")
                        },
                    };
                    let index = view.provenance.len();
                    provenance_bytes = provenance_bytes.saturating_add(provenance_fact_bytes);
                    view.provenance.push(provenance_fact);
                    seen_provenance_hashes
                        .entry(provenance_hash)
                        .or_default()
                        .push(index);
                } else {
                    view.incomplete = true;
                }
                seen_provenance_identities.insert(provenance_identity);
            }
            let source_label = self.endpoint_label_or_unknown(edge.source);
            let target_label = self.endpoint_label_or_unknown(edge.target);
            let flags: &[String] = occurrence
                .map(|occurrence| occurrence.flags.as_slice())
                .unwrap_or(&[]);
            let args: &[String] = occurrence
                .map(|occurrence| occurrence.args.as_slice())
                .unwrap_or(&[]);
            let metadata = match occurrence_id {
                Some(id) => *occurrence_metadata_cache
                    .entry(id)
                    .or_insert_with(|| occurrence_metadata(occurrence)),
                None => empty_metadata,
            };
            let mut hasher = DefaultHasher::new();
            hash_edge_fact_fields(
                &mut hasher,
                &source_label,
                relation,
                &target_label,
                operator,
                metadata.hash,
                raw_target,
                access,
                append,
                unresolved,
                certainty,
                remote,
            );
            let hash = hasher.finish();
            let duplicate = seen_fact_hashes.get(&hash).is_some_and(|indices| {
                indices.iter().any(|&index| {
                    let metadata_equal =
                        fact_metadata_ids.get(index).copied().unwrap_or(None) == occurrence_id;
                    edge_fact_fields_match(
                        &view.edges[index],
                        metadata_equal,
                        &source_label,
                        relation,
                        &target_label,
                        operator,
                        program,
                        delegated_program,
                        flags,
                        args,
                        raw_target,
                        access,
                        append,
                        unresolved,
                        certainty,
                        remote,
                    )
                })
            });
            if duplicate {
                continue;
            }
            let estimated = self.estimate_edge_fact_bytes(edge, metadata.bytes);
            if materialized_bytes.saturating_add(estimated) > CANONICAL_MAX_VIEW_FACT_BYTES {
                view.incomplete = true;
                continue;
            }
            materialized_bytes = materialized_bytes.saturating_add(estimated);
            let fact = CanonicalEdgeFact {
                source: source_label,
                relation: relation.to_string(),
                target: target_label,
                operator: operator.to_string(),
                program: program.to_string(),
                delegated_program: delegated_program.to_string(),
                flags: flags.to_vec(),
                args: args.to_vec(),
                raw_target: raw_target.to_string(),
                access: access.to_string(),
                append,
                unresolved,
                certainty: certainty.to_string(),
                remote,
            };
            let index = view.edges.len();
            view.edges.push(fact);
            fact_metadata_ids.push(occurrence_id);
            seen_fact_hashes.entry(hash).or_default().push(index);
        }
        view
    }

    /// Build a command view while charging an aggregate materialization
    /// budget shared across an evaluation. Exhaustion returns a fail-closed
    /// marker view (`view_budget_exhausted`) instead of retaining unbounded
    /// copies across commands.
    #[must_use]
    pub fn command_view_budgeted(
        &self,
        command_index: usize,
        budget: &mut CanonicalViewBudget,
    ) -> CanonicalCommandView {
        if budget.exhausted {
            return CanonicalCommandView {
                incomplete: true,
                view_budget_exhausted: true,
                ..CanonicalCommandView::default()
            };
        }
        let view = self.command_view(command_index);
        if !budget.charge_bytes(canonical_view_retained_bytes(&view)) {
            return CanonicalCommandView {
                incomplete: true,
                view_budget_exhausted: true,
                ..CanonicalCommandView::default()
            };
        }
        view
    }

    fn edge_is_known(&self, edge: &CanonicalEdge) -> bool {
        if edge.certainty != CanonicalCertainty::Known
            || edge.unresolved
            || self.edge_owner_unresolved(edge)
        {
            return false;
        }
        let source_known = self
            .endpoints
            .get(edge.source)
            .is_some_and(|endpoint| !endpoint.unresolved);
        let target_known = self
            .endpoints
            .get(edge.target)
            .is_some_and(|endpoint| !endpoint.unresolved);
        source_known && target_known
    }

    fn projection_output_of(edge: &CanonicalEdge) -> Option<(CanonicalOutputAccess, bool)> {
        if edge.operation != CanonicalOperation::Write {
            return None;
        }
        let append = edge.append || edge.mode == CanonicalAccessMode::Append;
        if append {
            return Some((CanonicalOutputAccess::Append, true));
        }
        match edge.mode {
            CanonicalAccessMode::ReadWrite => Some((CanonicalOutputAccess::ReadWrite, false)),
            CanonicalAccessMode::Write
            | CanonicalAccessMode::Clobber
            | CanonicalAccessMode::Transfer => Some((CanonicalOutputAccess::Truncate, false)),
            CanonicalAccessMode::Read
            | CanonicalAccessMode::Append
            | CanonicalAccessMode::Duplicate
            | CanonicalAccessMode::Close => None,
        }
    }

    /// Compute the semantic read -> decode/encode -> write projections over
    /// connected directed paths in this graph.
    ///
    /// `incomplete` on the returned report is set when the graph is incomplete
    /// or when projection search exhausts its bounded state budget; callers
    /// must not treat a truncated report as exhaustive.
    #[must_use]
    pub fn project_equivalence(&self) -> CanonicalProjectionReport {
        let mut outgoing: HashMap<EndpointId, Vec<usize>> = HashMap::new();
        for (index, edge) in self.edges.iter().enumerate() {
            outgoing.entry(edge.source).or_default().push(index);
        }
        let mut report = CanonicalProjectionReport {
            projections: Vec::new(),
            incomplete: self.incomplete,
        };
        let mut seen_projections: HashSet<CanonicalProjection> = HashSet::new();
        let mut explored_states = 0usize;
        let mut explored_edges = 0usize;
        let mut retained_projection_bytes = 0usize;
        let mut retained_state_bytes = 0usize;
        let mut search_incomplete = false;
        'reads: for (start_index, start) in self.edges.iter().enumerate() {
            if start.operation != CanonicalOperation::Read {
                continue;
            }
            let Some(start_source) = self.endpoints.get(start.source) else {
                continue;
            };
            if start_source.kind != CanonicalEndpointKind::File {
                continue;
            }
            let input = start_source.label();
            let base_complete = !self.incomplete && self.edge_is_known(start);
            let mut queue: VecDeque<ProjectionQueueState> = VecDeque::new();
            let mut seen_states: HashSet<(EndpointId, Vec<CanonicalOperation>, bool)> =
                HashSet::new();
            let initial_state = (start.target, Vec::new(), base_complete);
            let initial_bytes = projection_state_retained_bytes(&initial_state.1).saturating_mul(2);
            if retained_state_bytes.saturating_add(initial_bytes)
                > CANONICAL_MAX_PROJECTION_RETAINED_BYTES
            {
                search_incomplete = true;
                break 'reads;
            }
            retained_state_bytes = retained_state_bytes.saturating_add(initial_bytes);
            seen_states.insert(initial_state.clone());
            queue.push_back(initial_state);
            while let Some((endpoint, transforms, complete)) = queue.pop_front() {
                explored_states = explored_states.saturating_add(1);
                if explored_states > CANONICAL_MAX_PROJECTION_STATES {
                    search_incomplete = true;
                    break 'reads;
                }
                let Some(edge_indices) = outgoing.get(&endpoint) else {
                    continue;
                };
                for &edge_index in edge_indices {
                    explored_edges = explored_edges.saturating_add(1);
                    if explored_edges > CANONICAL_MAX_PROJECTION_STATES {
                        search_incomplete = true;
                        break 'reads;
                    }
                    if edge_index == start_index {
                        continue;
                    }
                    let Some(edge) = self.edges.get(edge_index) else {
                        continue;
                    };
                    let edge_complete = self.edge_is_known(edge);
                    let next_complete = complete && edge_complete;
                    match edge.operation {
                        CanonicalOperation::Write => {
                            let Some(target) = self.endpoints.get(edge.target) else {
                                continue;
                            };
                            if target.kind != CanonicalEndpointKind::File {
                                continue;
                            }
                            let Some((output_access, append)) = Self::projection_output_of(edge)
                            else {
                                continue;
                            };
                            let projection_bytes = input
                                .len()
                                .saturating_add(
                                    transforms
                                        .len()
                                        .saturating_mul(std::mem::size_of::<CanonicalOperation>()),
                                )
                                .saturating_mul(2)
                                .saturating_add(128);
                            let projection = CanonicalProjection {
                                input: input.clone(),
                                transformations: transforms.clone(),
                                output_access,
                                append,
                                complete: next_complete,
                            };
                            if seen_projections.contains(&projection) {
                                continue;
                            }
                            if retained_projection_bytes.saturating_add(projection_bytes)
                                > CANONICAL_MAX_PROJECTION_RETAINED_BYTES
                            {
                                search_incomplete = true;
                                break 'reads;
                            }
                            retained_projection_bytes =
                                retained_projection_bytes.saturating_add(projection_bytes);
                            seen_projections.insert(projection.clone());
                            report.projections.push(projection);
                        }
                        CanonicalOperation::StreamTransfer => {
                            let next = (edge.target, transforms.clone(), next_complete);
                            if !seen_states.contains(&next) {
                                let bytes =
                                    projection_state_retained_bytes(&next.1).saturating_mul(2);
                                if retained_state_bytes.saturating_add(bytes)
                                    > CANONICAL_MAX_PROJECTION_RETAINED_BYTES
                                {
                                    search_incomplete = true;
                                    break 'reads;
                                }
                                retained_state_bytes = retained_state_bytes.saturating_add(bytes);
                                seen_states.insert(next.clone());
                                queue.push_back(next);
                            }
                        }
                        CanonicalOperation::Decode | CanonicalOperation::Encode => {
                            // Build the history at its exact final length so the
                            // queued state and its seen-set clone do not retain
                            // growth slack that the byte accounting omits.
                            let mut next_transforms =
                                Vec::with_capacity(transforms.len().saturating_add(1));
                            next_transforms.extend_from_slice(&transforms);
                            next_transforms.push(edge.operation);
                            let next = (edge.target, next_transforms, next_complete);
                            if !seen_states.contains(&next) {
                                let bytes =
                                    projection_state_retained_bytes(&next.1).saturating_mul(2);
                                if retained_state_bytes.saturating_add(bytes)
                                    > CANONICAL_MAX_PROJECTION_RETAINED_BYTES
                                {
                                    search_incomplete = true;
                                    break 'reads;
                                }
                                retained_state_bytes = retained_state_bytes.saturating_add(bytes);
                                seen_states.insert(next.clone());
                                queue.push_back(next);
                            }
                        }
                        CanonicalOperation::Read
                        | CanonicalOperation::Modify
                        | CanonicalOperation::Delete
                        | CanonicalOperation::Execute => {}
                    }
                }
            }
        }
        report.incomplete = self.incomplete || search_incomplete;
        report
    }
}

fn projection_state_retained_bytes(transforms: &[CanonicalOperation]) -> usize {
    64usize.saturating_add(
        transforms
            .len()
            .saturating_mul(std::mem::size_of::<CanonicalOperation>()),
    )
}

fn retained_bytes(value: &str) -> usize {
    value.len()
}

fn slice_bytes(values: &[String]) -> usize {
    values
        .iter()
        .map(|value| value.len().saturating_add(std::mem::size_of::<String>()))
        .sum()
}

/// Bounded canonical graph builder used while lowering. Budget overflow never
/// evicts previously retained evidence; it marks the graph incomplete and
/// increments `overflow_count` so policy-visible carriers can emit `Unknown`.
pub(crate) struct CanonicalBuilder {
    graph: CanonicalGraph,
    remaining_bytes: usize,
    overflow_count: u64,
}

impl CanonicalBuilder {
    pub(crate) fn new() -> Self {
        Self {
            graph: CanonicalGraph::new(),
            remaining_bytes: CANONICAL_MAX_RETAINED_BYTES,
            overflow_count: 0,
        }
    }

    pub(crate) fn graph(&self) -> &CanonicalGraph {
        &self.graph
    }

    pub(crate) fn endpoint_mut(&mut self, id: EndpointId) -> Option<&mut CanonicalEndpoint> {
        self.graph.endpoint_mut(id)
    }

    pub(crate) fn mark_endpoint_direction(&mut self, id: EndpointId, input: bool) {
        if !self.graph.direction_overrides().contains_key(&id) && !self.charge(32) {
            return;
        }
        self.graph.mark_endpoint_direction(id, input);
    }

    pub(crate) fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    fn mark_overflow(&mut self) {
        self.graph.incomplete = true;
        self.overflow_count = self.overflow_count.saturating_add(1);
    }

    fn charge(&mut self, bytes: usize) -> bool {
        if bytes <= self.remaining_bytes {
            self.remaining_bytes -= bytes;
            true
        } else {
            self.mark_overflow();
            false
        }
    }

    pub(crate) fn force_incomplete(&mut self) {
        self.graph.incomplete = true;
    }

    pub(crate) fn note_overflow(&mut self) {
        self.mark_overflow();
    }

    pub(crate) fn add_occurrence(
        &mut self,
        parent: Option<OccurrenceId>,
        kind: CanonicalOccurrenceKind,
        remote: bool,
    ) -> Option<OccurrenceId> {
        if self.graph.occurrences.len() >= CANONICAL_MAX_OCCURRENCES {
            self.mark_overflow();
            return None;
        }
        if !self.charge(32) {
            return None;
        }
        let id = self.graph.push_occurrence(CanonicalOccurrence {
            id: 0,
            command_index: None,
            parent,
            kind,
            remote,
            unresolved: false,
            program: String::new(),
            effective_program: String::new(),
            delegated_program: String::new(),
            flags: Vec::new(),
            args: Vec::new(),
        });
        Some(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_occurrence_metadata(
        &mut self,
        occurrence: OccurrenceId,
        program: &str,
        effective_program: &str,
        delegated_program: &str,
        flags: &[String],
        args: &[String],
        unresolved: bool,
    ) {
        let bytes = retained_bytes(program)
            .saturating_add(retained_bytes(effective_program))
            .saturating_add(retained_bytes(delegated_program))
            .saturating_add(slice_bytes(flags))
            .saturating_add(slice_bytes(args));
        if !self.charge(bytes) {
            return;
        }
        let Some(slot) = self.graph.occurrences.get_mut(occurrence) else {
            return;
        };
        slot.program = program.to_string();
        slot.effective_program = effective_program.to_string();
        slot.delegated_program = delegated_program.to_string();
        slot.flags = flags.to_vec();
        slot.args = args.to_vec();
        slot.unresolved |= unresolved;
        self.graph.occurrence_index = OnceLock::new();
    }

    pub(crate) fn set_occurrence_command_index(
        &mut self,
        occurrence: OccurrenceId,
        command_index: usize,
    ) {
        if let Some(slot) = self.graph.occurrences.get_mut(occurrence) {
            slot.command_index = Some(command_index);
        }
        self.graph.occurrence_index = OnceLock::new();
    }

    pub(crate) fn add_endpoint(
        &mut self,
        kind: CanonicalEndpointKind,
        owner: Option<OccurrenceId>,
        value: &str,
        unresolved: bool,
    ) -> Option<EndpointId> {
        if self.graph.endpoints.len() >= CANONICAL_MAX_ENDPOINTS {
            self.mark_overflow();
            return None;
        }
        if !self.charge(24usize.saturating_add(retained_bytes(value))) {
            return None;
        }
        Some(self.graph.push_endpoint(CanonicalEndpoint {
            kind,
            owner,
            value: value.to_string(),
            unresolved,
        }))
    }

    pub(crate) fn add_provenance(
        &mut self,
        occurrence: OccurrenceId,
        operator: &str,
        raw_target: &str,
        remote: bool,
    ) -> Option<ProvenanceId> {
        if self.graph.provenance.len() >= CANONICAL_MAX_PROVENANCE {
            self.mark_overflow();
            return None;
        }
        let bytes = 24usize
            .saturating_add(retained_bytes(operator))
            .saturating_add(retained_bytes(raw_target));
        if !self.charge(bytes) {
            return None;
        }
        Some(self.graph.push_provenance(CanonicalProvenance {
            occurrence,
            operator: operator.to_string(),
            raw_target: raw_target.to_string(),
            remote,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_edge(
        &mut self,
        operation: CanonicalOperation,
        source: EndpointId,
        target: EndpointId,
        provenance: ProvenanceId,
        mode: CanonicalAccessMode,
        append: bool,
        certainty: CanonicalCertainty,
        unresolved: bool,
        remote: bool,
    ) -> Option<usize> {
        if self.graph.edges.len() >= CANONICAL_MAX_EDGES {
            self.mark_overflow();
            return None;
        }
        if !self.charge(64) {
            return None;
        }
        Some(self.graph.push_edge(CanonicalEdge {
            operation,
            source,
            target,
            provenance,
            mode,
            append,
            certainty,
            unresolved,
            remote,
        }))
    }

    pub(crate) fn merge_remote_graph(
        &mut self,
        mut remote: CanonicalGraph,
        outer_occurrence: Option<OccurrenceId>,
        mark_remote: bool,
    ) -> bool {
        let occurrence_offset = self.graph.occurrences.len();
        let endpoint_offset = self.graph.endpoints.len();
        let provenance_offset = self.graph.provenance.len();
        let edge_offset = self.graph.edges.len();
        if occurrence_offset.saturating_add(remote.occurrences.len()) > CANONICAL_MAX_OCCURRENCES
            || endpoint_offset.saturating_add(remote.endpoints.len()) > CANONICAL_MAX_ENDPOINTS
            || provenance_offset.saturating_add(remote.provenance.len()) > CANONICAL_MAX_PROVENANCE
            || edge_offset.saturating_add(remote.edges.len()) > CANONICAL_MAX_EDGES
        {
            self.mark_overflow();
            return false;
        }
        let bytes = remote
            .occurrences
            .iter()
            .map(|o| {
                32usize
                    + o.program.len()
                    + o.effective_program.len()
                    + o.delegated_program.len()
                    + slice_bytes(&o.flags)
                    + slice_bytes(&o.args)
            })
            .sum::<usize>()
            .saturating_add(
                remote
                    .endpoints
                    .iter()
                    .map(|e| 24 + e.value.len())
                    .sum::<usize>(),
            )
            .saturating_add(
                remote
                    .provenance
                    .iter()
                    .map(|p| 24 + p.operator.len() + p.raw_target.len())
                    .sum::<usize>(),
            )
            .saturating_add(remote.direction_overrides.len().saturating_mul(32))
            .saturating_add(remote.edges.len().saturating_mul(64));
        if !self.charge(bytes) {
            return false;
        }
        for occurrence in &mut remote.occurrences {
            occurrence.id = occurrence.id.saturating_add(occurrence_offset);
            occurrence.remote |= mark_remote;
            // Remote command indices refer to the remote lowering context,
            // whose intents are never appended to the local intent list. Clear
            // them so command views reach remote facts only through the
            // remapped ancestor chain (the SSH carrier), not a colliding local
            // command index.
            occurrence.command_index = None;
            occurrence.parent = occurrence
                .parent
                .map(|parent| parent.saturating_add(occurrence_offset))
                .or(outer_occurrence);
        }
        for endpoint in &mut remote.endpoints {
            endpoint.owner = endpoint
                .owner
                .map(|owner| owner.saturating_add(occurrence_offset));
        }
        for provenance in &mut remote.provenance {
            provenance.occurrence = provenance.occurrence.saturating_add(occurrence_offset);
            provenance.remote |= mark_remote;
        }
        for edge in &mut remote.edges {
            edge.source = edge.source.saturating_add(endpoint_offset);
            edge.target = edge.target.saturating_add(endpoint_offset);
            edge.provenance = edge.provenance.saturating_add(provenance_offset);
            edge.remote |= mark_remote;
        }
        self.graph.occurrences.append(&mut remote.occurrences);
        self.graph.endpoints.append(&mut remote.endpoints);
        self.graph.provenance.append(&mut remote.provenance);
        self.graph.edges.append(&mut remote.edges);
        for (endpoint, input) in remote.direction_overrides {
            self.graph
                .direction_overrides
                .insert(endpoint.saturating_add(endpoint_offset), input);
        }
        self.graph.incomplete |= remote.incomplete;
        self.graph.stream_adjacency = OnceLock::new();
        self.graph.direction_cache = OnceLock::new();
        self.graph.occurrence_index = OnceLock::new();
        self.graph.endpoint_index = OnceLock::new();
        self.graph.edge_index = OnceLock::new();
        true
    }

    pub(crate) fn weaken_edges(&mut self, edge_indices: &[usize]) {
        for &index in edge_indices {
            if let Some(edge) = self.graph.edges.get_mut(index) {
                if edge.certainty == CanonicalCertainty::Known {
                    edge.certainty = CanonicalCertainty::Possible;
                }
            }
        }
    }

    pub(crate) fn into_graph(self) -> CanonicalGraph {
        self.graph
    }
}

impl Default for CanonicalBuilder {
    fn default() -> Self {
        Self::new()
    }
}
