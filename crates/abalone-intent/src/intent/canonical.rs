//! Canonical read/write/stream dataflow graph and equivalence projection.
//!
//! This module is the shared semantic layer between shell syntax operators,
//! command intent classification, network payload provenance, and policy
//! evaluation. It is a static analysis model only: edges describe possible
//! static data movement/effects, never runtime execution or filesystem state.

use std::collections::{HashMap, HashSet, VecDeque};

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

/// Compact provenance fact exposed alongside canonical edges.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProvenanceFact {
    pub origin: String,
    pub detail: String,
}

/// Per-command canonical view used by evaluation and structured reasons.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CanonicalCommandView {
    pub edges: Vec<CanonicalEdgeFact>,
    pub operations: Vec<String>,
    pub operators: Vec<String>,
    pub provenance: Vec<ProvenanceFact>,
    pub unresolved: bool,
    pub incomplete: bool,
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

type ProjectionQueueState = (
    EndpointId,
    Vec<CanonicalOperation>,
    bool,
    HashSet<(EndpointId, Vec<CanonicalOperation>)>,
);

/// Complete canonical dataflow graph attached to an [`IntentProgram`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CanonicalGraph {
    pub occurrences: Vec<CanonicalOccurrence>,
    pub endpoints: Vec<CanonicalEndpoint>,
    pub provenance: Vec<CanonicalProvenance>,
    pub edges: Vec<CanonicalEdge>,
    /// Bounded canonical evidence overflowed or a remote/group analysis gap
    /// prevented complete graph construction.
    pub incomplete: bool,
}

impl CanonicalGraph {
    /// Create an empty canonical graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append an occurrence and return its stable index.
    pub fn push_occurrence(&mut self, mut occurrence: CanonicalOccurrence) -> OccurrenceId {
        let id = self.occurrences.len();
        occurrence.id = id;
        self.occurrences.push(occurrence);
        id
    }

    /// Append an endpoint and return its stable index.
    pub fn push_endpoint(&mut self, endpoint: CanonicalEndpoint) -> EndpointId {
        let id = self.endpoints.len();
        self.endpoints.push(endpoint);
        id
    }

    /// Append provenance and return its stable index.
    pub fn push_provenance(&mut self, provenance: CanonicalProvenance) -> ProvenanceId {
        let id = self.provenance.len();
        self.provenance.push(provenance);
        id
    }

    /// Append a directed edge.
    pub fn push_edge(&mut self, edge: CanonicalEdge) -> usize {
        let id = self.edges.len();
        self.edges.push(edge);
        id
    }

    /// Convert one graph edge into a policy-visible fact.
    #[must_use]
    pub fn edge_fact(&self, edge: &CanonicalEdge) -> CanonicalEdgeFact {
        let source = self
            .endpoints
            .get(edge.source)
            .cloned()
            .unwrap_or(CanonicalEndpoint {
                kind: CanonicalEndpointKind::Unknown,
                owner: None,
                value: String::new(),
                unresolved: true,
            });
        let target = self
            .endpoints
            .get(edge.target)
            .cloned()
            .unwrap_or(CanonicalEndpoint {
                kind: CanonicalEndpointKind::Unknown,
                owner: None,
                value: String::new(),
                unresolved: true,
            });
        let provenance = self.provenance.get(edge.provenance).cloned();
        let occurrence = provenance
            .as_ref()
            .and_then(|p| self.occurrences.get(p.occurrence).cloned());
        let operator = provenance
            .as_ref()
            .map(|p| p.operator.clone())
            .unwrap_or_default();
        let raw_target = provenance
            .as_ref()
            .map(|p| p.raw_target.clone())
            .unwrap_or_default();
        let remote = edge.remote
            || provenance.as_ref().is_some_and(|p| p.remote)
            || occurrence.as_ref().is_some_and(|o| o.remote);
        CanonicalEdgeFact {
            source: source.label(),
            relation: edge.operation.as_str().to_string(),
            target: target.label(),
            operator,
            program: occurrence
                .as_ref()
                .map(|o| o.program.clone())
                .unwrap_or_default(),
            delegated_program: occurrence
                .as_ref()
                .map(|o| o.delegated_program.clone())
                .unwrap_or_default(),
            flags: occurrence
                .as_ref()
                .map(|o| o.flags.clone())
                .unwrap_or_default(),
            args: occurrence
                .as_ref()
                .map(|o| o.args.clone())
                .unwrap_or_default(),
            raw_target,
            access: edge.mode.as_str().to_string(),
            append: edge.append || edge.mode == CanonicalAccessMode::Append,
            unresolved: edge.unresolved || source.unresolved || target.unresolved,
            certainty: edge.certainty.as_str().to_string(),
            remote,
        }
    }

    fn occurrence_chain_has_command(&self, occurrence: OccurrenceId, command_index: usize) -> bool {
        let mut current = Some(occurrence);
        let mut depth = 0usize;
        while let Some(id) = current {
            let Some(occurrence) = self.occurrences.get(id) else {
                break;
            };
            if occurrence.command_index == Some(command_index) {
                return true;
            }
            current = occurrence.parent;
            depth += 1;
            if depth > self.occurrences.len() {
                break;
            }
        }
        false
    }

    fn edge_is_in_command_view(&self, edge: &CanonicalEdge, command_index: usize) -> bool {
        let provenance_occ = self.provenance.get(edge.provenance).map(|p| p.occurrence);
        let source_owner = self.endpoints.get(edge.source).and_then(|e| e.owner);
        let target_owner = self.endpoints.get(edge.target).and_then(|e| e.owner);
        [provenance_occ, source_owner, target_owner]
            .into_iter()
            .flatten()
            .any(|occ| self.occurrence_chain_has_command(occ, command_index))
    }

    /// Build the canonical per-command view for the intent at `command_index`.
    #[must_use]
    pub fn command_view(&self, command_index: usize) -> CanonicalCommandView {
        let mut view = CanonicalCommandView {
            incomplete: self.incomplete,
            ..CanonicalCommandView::default()
        };
        let mut seen_facts: HashSet<CanonicalEdgeFact> = HashSet::new();
        let mut seen_operations: HashSet<String> = HashSet::new();
        let mut seen_operators: HashSet<String> = HashSet::new();
        let mut seen_provenance: HashSet<ProvenanceFact> = HashSet::new();
        for edge in &self.edges {
            if !self.edge_is_in_command_view(edge, command_index) {
                continue;
            }
            let fact = self.edge_fact(edge);
            if fact.certainty != CanonicalCertainty::Known.as_str() {
                view.incomplete = true;
            }
            if fact.unresolved {
                view.unresolved = true;
            }
            if seen_operations.insert(fact.relation.clone()) {
                view.operations.push(fact.relation.clone());
            }
            if seen_operators.insert(fact.operator.clone()) {
                view.operators.push(fact.operator.clone());
            }
            let provenance_fact = ProvenanceFact {
                origin: fact.operator.clone(),
                detail: if fact.delegated_program.is_empty() {
                    fact.program.clone()
                } else {
                    format!("{} -> {}", fact.program, fact.delegated_program)
                },
            };
            if seen_provenance.insert(provenance_fact.clone()) {
                view.provenance.push(provenance_fact);
            }
            if seen_facts.insert(fact.clone()) {
                view.edges.push(fact);
            }
        }
        view
    }

    fn edge_is_known(&self, edge: &CanonicalEdge) -> bool {
        if edge.certainty != CanonicalCertainty::Known || edge.unresolved {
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
    #[must_use]
    pub fn project_equivalence(&self) -> Vec<CanonicalProjection> {
        let mut outgoing: HashMap<EndpointId, Vec<usize>> = HashMap::new();
        for (index, edge) in self.edges.iter().enumerate() {
            outgoing.entry(edge.source).or_default().push(index);
        }
        let mut projections = Vec::new();
        let mut seen_projections: HashSet<CanonicalProjection> = HashSet::new();
        let mut explored_states = 0usize;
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
            let mut initial_seen = HashSet::new();
            let state_key = (start.target, Vec::new());
            initial_seen.insert(state_key);
            queue.push_back((start.target, Vec::new(), base_complete, initial_seen));
            while let Some((endpoint, transforms, complete, mut visited)) = queue.pop_front() {
                explored_states = explored_states.saturating_add(1);
                if explored_states > CANONICAL_MAX_PROJECTION_STATES {
                    break 'reads;
                }
                let Some(edge_indices) = outgoing.get(&endpoint) else {
                    continue;
                };
                for &edge_index in edge_indices {
                    if edge_index == start_index {
                        continue;
                    }
                    let Some(edge) = self.edges.get(edge_index) else {
                        continue;
                    };
                    let edge_complete = self.edge_is_known(edge);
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
                            let projection = CanonicalProjection {
                                input: input.clone(),
                                transformations: transforms.clone(),
                                output_access,
                                append,
                                complete: complete && edge_complete,
                            };
                            if seen_projections.insert(projection.clone()) {
                                projections.push(projection);
                            }
                        }
                        CanonicalOperation::StreamTransfer => {
                            let next_key = (edge.target, transforms.clone());
                            if visited.insert(next_key.clone()) {
                                queue.push_back((
                                    edge.target,
                                    transforms.clone(),
                                    complete && edge_complete,
                                    visited.clone(),
                                ));
                            }
                        }
                        CanonicalOperation::Decode | CanonicalOperation::Encode => {
                            let mut next_transforms = transforms.clone();
                            next_transforms.push(edge.operation);
                            let next_key = (edge.target, next_transforms.clone());
                            if visited.insert(next_key.clone()) {
                                queue.push_back((
                                    edge.target,
                                    next_transforms,
                                    complete && edge_complete,
                                    visited.clone(),
                                ));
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
        projections
    }
}

fn retained_bytes(value: &str) -> usize {
    value.len()
}

fn slice_bytes(values: &[String]) -> usize {
    values.iter().map(|value| value.len()).sum()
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
    }

    pub(crate) fn set_occurrence_command_index(
        &mut self,
        occurrence: OccurrenceId,
        command_index: usize,
    ) {
        if let Some(slot) = self.graph.occurrences.get_mut(occurrence) {
            slot.command_index = Some(command_index);
        }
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
            .saturating_add(remote.edges.len().saturating_mul(64));
        if !self.charge(bytes) {
            return false;
        }
        for occurrence in &mut remote.occurrences {
            occurrence.id = occurrence.id.saturating_add(occurrence_offset);
            occurrence.remote = true;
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
            provenance.remote = true;
        }
        for edge in &mut remote.edges {
            edge.source = edge.source.saturating_add(endpoint_offset);
            edge.target = edge.target.saturating_add(endpoint_offset);
            edge.provenance = edge.provenance.saturating_add(provenance_offset);
            edge.remote = true;
        }
        self.graph.occurrences.append(&mut remote.occurrences);
        self.graph.endpoints.append(&mut remote.endpoints);
        self.graph.provenance.append(&mut remote.provenance);
        self.graph.edges.append(&mut remote.edges);
        self.graph.incomplete |= remote.incomplete;
        true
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
