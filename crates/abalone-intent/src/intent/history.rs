//! Symbolic prior-command state and history-aware repetition facts (#12/#13).
//!
//! Pure static analysis over caller-supplied prior command strings. No
//! filesystem, environment, command output, or runtime policy state is used.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::*;

const MAX_HISTORY_STATES: usize = 16_384;
const MAX_HISTORY_EDGES_PER_COMMAND: usize = 4_096;
const MAX_HISTORY_REQUEST_MATCHES: usize = 4_096;
const MAX_HISTORY_PRIOR_COMMANDS: usize = 4_096;

/// Parsed prior-command analysis input from the facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorCommandInput {
    pub program: Option<IntentProgram>,
    pub denied: bool,
    pub malformed: bool,
    /// Admission/aggregate budget truncation was observed before lowering.
    pub incomplete: bool,
}

impl PriorCommandInput {
    /// Construct a malformed/unparseable prior-command input.
    #[must_use]
    pub fn malformed_input() -> Self {
        Self {
            program: None,
            denied: false,
            malformed: true,
            incomplete: false,
        }
    }
}

/// One symbolic prior path state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PriorPathState {
    /// Lexically normalized path (`.`/duplicate slashes collapsed; `..` not
    /// resolved).
    pub path: String,
    /// Raw path spelling from the producing/read command.
    pub raw_path: String,
    /// Content provenance labels (`downloaded`, `decoded`, `encoded`,
    /// `from_file`, `generated_by_command`, `from_stdin`, `from_network`,
    /// `written_by_prior_command`, or `unknown`).
    pub provenance: Vec<String>,
    pub program: String,
    pub delegated_program: String,
    pub source_url: Option<String>,
    pub executable: bool,
    pub uncertain: bool,
    pub untrusted_prior: bool,
    pub written_by_prior_command: bool,
}

impl PriorPathState {
    fn retained_bytes(&self) -> usize {
        128usize
            .saturating_add(self.path.len())
            .saturating_add(self.raw_path.len())
            .saturating_add(self.program.len())
            .saturating_add(self.delegated_program.len())
            .saturating_add(self.source_url.as_ref().map_or(0, String::len))
            .saturating_add(self.provenance.iter().map(|p| p.len() + 16).sum::<usize>())
    }

    fn add_provenance(&mut self, label: &str) {
        if !self.provenance.iter().any(|existing| existing == label) {
            self.provenance.push(label.to_string());
        }
    }

    fn has_provenance(&self, label: &str) -> bool {
        self.provenance.iter().any(|existing| existing == label)
    }
}

/// Cross-boundary history fact for a current command.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HistoryEdgeFact {
    /// `execution_of_prior_file`, `download_to_execution`,
    /// `decoded_to_execution`, `read_of_prior_downloaded_file`, or
    /// `read_of_prior_file`.
    pub relation: String,
    pub target: String,
    pub raw_target: String,
    pub provenance: Vec<String>,
    pub program: String,
    pub delegated_program: String,
    pub source_url: Option<String>,
    pub untrusted_prior: bool,
}

impl HistoryEdgeFact {
    fn retained_bytes(&self) -> usize {
        128usize
            .saturating_add(self.relation.len())
            .saturating_add(self.target.len())
            .saturating_add(self.raw_target.len())
            .saturating_add(self.program.len())
            .saturating_add(self.delegated_program.len())
            .saturating_add(self.source_url.as_ref().map_or(0, String::len))
            .saturating_add(self.provenance.iter().map(|p| p.len() + 16).sum::<usize>())
    }
}

/// History-aware repeated network-request fact for one current signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HistoryNetworkRequestMatch {
    /// Canonical underlying program signature (wrapper-resolved).
    pub program: String,
    /// Outer current command program spelling (e.g. `env`).
    pub outer_program: String,
    pub delegated_program: String,
    pub host: String,
    pub method: String,
    pub direction: String,
    pub matching_requests: usize,
    pub matching_run: usize,
}

impl HistoryNetworkRequestMatch {
    fn retained_bytes(&self) -> usize {
        96usize
            .saturating_add(self.program.len())
            .saturating_add(self.outer_program.len())
            .saturating_add(self.delegated_program.len())
            .saturating_add(self.host.len())
            .saturating_add(self.method.len())
            .saturating_add(self.direction.len())
    }
}

/// History facts exposed for one current command view.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandHistoryFacts {
    pub edges: Vec<HistoryEdgeFact>,
    pub touched_states: Vec<PriorPathState>,
    /// Maximum matching request occurrence count over current signatures;
    /// absent when the current command has no concrete (non-dynamic) request.
    pub matching_requests: Option<usize>,
    /// Maximum consecutive matching command-string run over current signatures.
    pub matching_run: Option<usize>,
    pub request_matches: Vec<HistoryNetworkRequestMatch>,
}

impl CommandHistoryFacts {
    pub fn retained_bytes(&self) -> usize {
        self.edges
            .iter()
            .map(HistoryEdgeFact::retained_bytes)
            .sum::<usize>()
            .saturating_add(
                self.touched_states
                    .iter()
                    .map(PriorPathState::retained_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(
                self.request_matches
                    .iter()
                    .map(HistoryNetworkRequestMatch::retained_bytes)
                    .sum::<usize>(),
            )
    }
}

/// Complete symbolic history analysis attached to an `IntentProgram`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HistoryAnalysis {
    pub prior_states: Vec<PriorPathState>,
    pub current_commands: Vec<CommandHistoryFacts>,
    pub prior_command_count: usize,
    pub prior_malformed: bool,
    pub prior_denied: bool,
    pub prior_unknown: bool,
    pub incomplete: bool,
}

impl HistoryAnalysis {
    pub fn retained_bytes(&self) -> usize {
        self.prior_states
            .iter()
            .map(PriorPathState::retained_bytes)
            .sum::<usize>()
            .saturating_add(
                self.current_commands
                    .iter()
                    .map(CommandHistoryFacts::retained_bytes)
                    .sum::<usize>(),
            )
    }
}

fn dynamic_path(raw: &str) -> bool {
    raw.is_empty()
        || raw == UNRESOLVED_FILE_TARGET
        || raw == "-"
        || raw == "<implicit>"
        || raw.contains('$')
        || raw.contains('`')
        || raw.contains("{{")
        || raw.contains("}}")
        || raw.contains("<(")
        || raw.contains(">(")
}

/// Lexically normalize a prior path without resolving `..` or environment.
fn normalize_history_path(raw: &str) -> Option<String> {
    if dynamic_path(raw) {
        return None;
    }
    let absolute = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        return Some(if absolute {
            "/".to_string()
        } else {
            ".".to_string()
        });
    }
    if absolute {
        Some(format!("/{}", parts.join("/")))
    } else {
        Some(parts.join("/"))
    }
}

fn push_unique_string(values: &mut Vec<String>, value: &str) {
    if !values.iter().any(|existing| existing == value) {
        values.push(value.to_string());
    }
}

fn normalized_paths(paths: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in paths {
        if let Some(path) = normalize_history_path(raw) {
            if !out.iter().any(|(existing, _)| existing == &path) {
                out.push((path, raw.clone()));
            }
        }
    }
    out
}

fn view_file_reads(view: &CanonicalCommandView) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for edge in &view.edges {
        if edge.relation != "read" {
            continue;
        }
        if let Some(raw) = edge.source.strip_prefix("file:") {
            if let Some(path) = normalize_history_path(raw) {
                if !out.iter().any(|(existing, _)| existing == &path) {
                    out.push((path, raw.to_string()));
                }
            }
        }
    }
    out
}

fn view_has_operation(view: &CanonicalCommandView, operation: &str) -> bool {
    view.operations.iter().any(|existing| existing == operation)
}

fn state_content_labels(state: Option<&PriorPathState>) -> Vec<String> {
    let mut labels = Vec::new();
    if let Some(state) = state {
        for label in [
            "downloaded",
            "decoded",
            "encoded",
            "from_file",
            "from_stdin",
            "from_network",
        ] {
            if state.has_provenance(label) {
                labels.push(label.to_string());
            }
        }
    }
    labels
}

fn provenance_contains(provenance: &[String], label: &str) -> bool {
    provenance.iter().any(|existing| existing == label)
}

fn build_prior_request_units(prior: &[PriorCommandInput]) -> Vec<Vec<NetworkRequestOccurrence>> {
    prior
        .iter()
        .take(MAX_HISTORY_PRIOR_COMMANDS)
        .map(|input| {
            input
                .program
                .as_ref()
                .map(|program| program.network_requests.clone())
                .unwrap_or_default()
        })
        .collect()
}

fn network_signature(
    request: &NetworkRequestOccurrence,
) -> Option<(String, String, String, String)> {
    if request.unresolved || request.host.is_empty() {
        return None;
    }
    Some((
        request.canonical_program().to_string(),
        request.host.clone(),
        request.method.to_ascii_uppercase(),
        request.direction.as_str().to_string(),
    ))
}

fn request_unit_matches(
    unit: &[NetworkRequestOccurrence],
    signature: &(String, String, String, String),
) -> (bool, usize) {
    let mut command_matches = false;
    let mut occurrence_matches = 0usize;
    for request in unit {
        if let Some(candidate) = network_signature(request) {
            if &candidate == signature {
                command_matches = true;
                occurrence_matches += 1;
            }
        }
    }
    (command_matches, occurrence_matches)
}

fn pipeline_downloads(program: &IntentProgram) -> BTreeMap<usize, String> {
    let mut downloads: BTreeMap<usize, String> = BTreeMap::new();
    for request in &program.network_requests {
        if request.direction == NetworkRequestDirection::Receive {
            downloads
                .entry(request.command_index)
                .or_insert_with(|| request.raw_url.clone());
        }
    }
    if downloads.is_empty() {
        return downloads;
    }
    let graph = &program.canonical;
    let mut owners: HashMap<_, usize> = HashMap::new();
    for occurrence in graph.occurrences() {
        if let Some(command_index) = occurrence.command_index {
            owners.insert(occurrence.id, command_index);
        }
    }
    let mut changed = true;
    let mut rounds = 0usize;
    while changed && rounds < 64 {
        changed = false;
        rounds += 1;
        for edge in graph.edges() {
            if edge.operation != CanonicalOperation::StreamTransfer {
                continue;
            }
            let provenance = &graph.provenance()[edge.provenance];
            if !matches!(provenance.operator.as_str(), "|" | "|&") {
                continue;
            }
            let Some(source_occurrence) = graph
                .endpoints()
                .get(edge.source)
                .and_then(|endpoint| endpoint.owner)
            else {
                continue;
            };
            let Some(target_occurrence) = graph
                .endpoints()
                .get(edge.target)
                .and_then(|endpoint| endpoint.owner)
            else {
                continue;
            };
            let Some(source_command) = owners.get(&source_occurrence).copied() else {
                continue;
            };
            let Some(target_command) = owners.get(&target_occurrence).copied() else {
                continue;
            };
            if let Some(url) = downloads.get(&source_command).cloned() {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    downloads.entry(target_command)
                {
                    entry.insert(url);
                    changed = true;
                }
            }
        }
    }
    downloads
}

fn chmod_mode_effect(intent: &CommandIntent) -> (bool, bool) {
    if intent.effective_program() != "chmod" {
        return (false, false);
    }
    let mut set = false;
    let mut clear = false;
    for token in intent.flags.iter().chain(intent.positional_args.iter()) {
        let value = token.trim();
        if let Some(short) = value.strip_prefix('-') {
            if !short.is_empty()
                && short
                    .chars()
                    .all(|ch| matches!(ch, 'x' | 'X' | 'R' | 'w' | 'r' | 'v' | 'c' | 'f'))
                && short.chars().any(|ch| matches!(ch, 'x' | 'X'))
            {
                clear = true;
                continue;
            }
        }
        if value.chars().all(|ch| matches!(ch, '0'..='7')) && !value.is_empty() && value.len() <= 4
        {
            let permission_digits: Vec<u32> = value
                .chars()
                .rev()
                .take(3)
                .filter_map(|digit| digit.to_digit(8))
                .collect();
            if permission_digits.iter().any(|digit| digit & 1 == 1) {
                set = true;
            } else {
                clear = true;
            }
            continue;
        }
        let looks_like_mode = value.contains('+')
            || value.contains('=')
            || value.starts_with("-x")
            || value.starts_with("u+x")
            || value.starts_with("a+x")
            || value.starts_with("g+x");
        if looks_like_mode && value.contains('x') {
            if value.contains("-x") || value.starts_with("-") {
                clear = true;
            } else {
                set = true;
            }
        }
    }
    (set, clear)
}

/// Build symbolic prior state and cross-boundary facts from prior lowered
/// command strings and the current lowered program.
#[must_use]
pub fn build_history_analysis(
    prior: &[PriorCommandInput],
    current: &IntentProgram,
) -> HistoryAnalysis {
    let mut analysis = HistoryAnalysis {
        prior_command_count: prior.len(),
        prior_unknown: false,
        prior_denied: false,
        prior_malformed: false,
        incomplete: false,
        ..HistoryAnalysis::default()
    };
    if prior.len() > MAX_HISTORY_PRIOR_COMMANDS {
        analysis.incomplete = true;
    }
    let mut states: BTreeMap<String, PriorPathState> = BTreeMap::new();
    let mut retained_prior_bytes = 0usize;
    let mut unknown_seen = false;
    for (input_index, input) in prior.iter().enumerate() {
        if input_index >= MAX_HISTORY_PRIOR_COMMANDS {
            analysis.incomplete = true;
        }
        analysis.prior_denied |= input.denied;
        if input.incomplete {
            analysis.incomplete = true;
            analysis.prior_unknown = true;
            unknown_seen = true;
            for state in states.values_mut() {
                state.uncertain = true;
                state.add_provenance("unknown");
            }
            continue;
        }
        if input_index >= MAX_HISTORY_PRIOR_COMMANDS {
            break;
        }
        if input.malformed || input.program.is_none() {
            analysis.prior_malformed = true;
            analysis.prior_unknown = true;
            unknown_seen = true;
            for state in states.values_mut() {
                state.uncertain = true;
                state.add_provenance("unknown");
            }
            continue;
        }
        let program = input.program.as_ref().expect("checked Some");
        let pipeline_downloads = pipeline_downloads(program);
        for (command_index, intent) in program.intents.iter().enumerate() {
            let remote_carrier = !intent.remote_hosts.is_empty();
            if remote_carrier {
                analysis.prior_unknown = true;
            }
            let view = program.canonical.command_view(command_index);
            let command_unknown = intent.has_unknown()
                || view.unresolved
                || view.incomplete
                || program.canonical.incomplete;
            let state_uncertain = command_unknown
                || intent.in_conditional
                || input.denied
                || !pipeline_downloads.is_empty();
            if command_unknown {
                analysis.prior_unknown = true;
                unknown_seen = true;
                for state in states.values_mut() {
                    state.uncertain = true;
                    state.add_provenance("unknown");
                }
            }
            let requests: Vec<&NetworkRequestOccurrence> = program
                .network_requests
                .iter()
                .filter(|request| request.command_index == command_index)
                .collect();
            let pipeline_url = pipeline_downloads.get(&command_index);
            let downloaded = pipeline_url.is_some()
                || requests.iter().any(|request| {
                    request.direction == NetworkRequestDirection::Receive
                        || request.payloads.iter().any(|payload| {
                            *payload == NetworkPayloadCategory::File
                                && request.direction == NetworkRequestDirection::Receive
                        })
                });
            let source_url = pipeline_url.cloned().or_else(|| {
                requests
                    .iter()
                    .find(|request| request.direction == NetworkRequestDirection::Receive)
                    .map(|request| request.raw_url.clone())
            });
            let decoded = view_has_operation(&view, "decode");
            let encoded = view_has_operation(&view, "encode");
            let mut read_paths = Vec::new();
            let mut write_paths: Vec<(String, bool)> = Vec::new();
            let mut delete_paths = Vec::new();
            let mut modify_paths = Vec::new();
            for effect in &intent.effects {
                if remote_carrier {
                    continue;
                }
                match effect {
                    Effect::FileRead { paths } => {
                        for (path, raw) in normalized_paths(paths) {
                            if !read_paths
                                .iter()
                                .any(|(existing, _): &(String, String)| existing == &path)
                            {
                                read_paths.push((path, raw));
                            }
                        }
                    }
                    Effect::FileWrite { paths, append } => {
                        for (path, _) in normalized_paths(paths) {
                            if !write_paths.iter().any(|(existing, _)| existing == &path) {
                                write_paths.push((path, *append));
                            }
                        }
                    }
                    Effect::FileDelete { paths, .. } => {
                        for (path, _) in normalized_paths(paths) {
                            if !delete_paths.contains(&path) {
                                delete_paths.push(path);
                            }
                        }
                    }
                    Effect::FileMetadata { paths } => {
                        for (path, _) in normalized_paths(paths) {
                            if !modify_paths.contains(&path) {
                                modify_paths.push(path);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if remote_carrier {
                for redirect in &intent.redirects {
                    if redirect.is_write {
                        for (path, _) in normalized_paths(std::slice::from_ref(&redirect.target)) {
                            if !write_paths.iter().any(|(existing, _)| existing == &path) {
                                write_paths.push((path, false));
                            }
                        }
                    } else if matches!(redirect.kind, RedirectKind::Stdin | RedirectKind::ReadWrite)
                    {
                        for (path, raw) in normalized_paths(std::slice::from_ref(&redirect.target))
                        {
                            if !read_paths
                                .iter()
                                .any(|(existing, _): &(String, String)| existing == &path)
                            {
                                read_paths.push((path, raw));
                            }
                        }
                    }
                }
            } else {
                for (path, raw) in view_file_reads(&view) {
                    if !read_paths
                        .iter()
                        .any(|(existing, _): &(String, String)| existing == &path)
                    {
                        read_paths.push((path, raw));
                    }
                }
            }
            let effective = intent.effective_program().to_string();
            let is_copy = effective == "cp";
            let is_move = effective == "mv";
            let is_install = effective == "install";
            let (exec_set, exec_clear) = chmod_mode_effect(intent);
            let definite_transition =
                !input.denied && !intent.in_conditional && !command_unknown && !input.incomplete;
            for path in &delete_paths {
                if definite_transition {
                    let prefix = format!("{path}/");
                    states.retain(|candidate, _| {
                        if path.contains('/') {
                            candidate != path && !candidate.starts_with(&prefix)
                        } else {
                            candidate != path
                        }
                    });
                } else {
                    for (candidate, state) in states.iter_mut() {
                        if candidate == path || candidate.starts_with(&format!("{path}/")) {
                            state.uncertain = true;
                            state.add_provenance("unknown");
                        }
                    }
                }
            }
            for path in &modify_paths {
                if let Some(state) = states.get_mut(path) {
                    if exec_set {
                        state.executable = true;
                    }
                    if exec_clear {
                        state.executable = false;
                    }
                    if !definite_transition {
                        state.uncertain = true;
                        state.add_provenance("unknown");
                    }
                    state.written_by_prior_command = true;
                    push_unique_string(&mut state.provenance, "written_by_prior_command");
                } else if exec_set {
                    states.insert(
                        path.clone(),
                        PriorPathState {
                            path: path.clone(),
                            raw_path: path.clone(),
                            provenance: vec![
                                "written_by_prior_command".to_string(),
                                "unknown".to_string(),
                            ],
                            program: intent.program.clone(),
                            delegated_program: intent.delegated_program.clone().unwrap_or_default(),
                            source_url: None,
                            executable: true,
                            uncertain: true,
                            untrusted_prior: true,
                            written_by_prior_command: true,
                        },
                    );
                }
            }
            let mut inherited_labels: Vec<String> = Vec::new();
            for (path, _) in &read_paths {
                if let Some(state) = states.get(path) {
                    for label in state_content_labels(Some(state)) {
                        push_unique_string(&mut inherited_labels, &label);
                    }
                }
            }
            let source_state_for_transfer = if is_move || is_copy || is_install {
                read_paths
                    .iter()
                    .filter_map(|(path, _)| states.get(path).cloned())
                    .next()
            } else {
                None
            };
            let mut new_labels: Vec<String> = Vec::new();
            if downloaded {
                push_unique_string(&mut new_labels, "downloaded");
                push_unique_string(&mut new_labels, "from_network");
            }
            if decoded {
                push_unique_string(&mut new_labels, "decoded");
            }
            if encoded {
                push_unique_string(&mut new_labels, "encoded");
            }
            if !read_paths.is_empty() {
                push_unique_string(&mut new_labels, "from_file");
            }
            for label in &inherited_labels {
                push_unique_string(&mut new_labels, label);
            }
            if (effective == "cat" || effective == "tee" || effective == "dd")
                && read_paths.is_empty()
            {
                push_unique_string(&mut new_labels, "from_stdin");
            }
            if new_labels.is_empty() {
                push_unique_string(&mut new_labels, "generated_by_command");
            }
            if downloaded || decoded || encoded {
                push_unique_string(&mut new_labels, "generated_by_command");
            }
            push_unique_string(&mut new_labels, "written_by_prior_command");
            for (destination, append) in &write_paths {
                let existing = states.get(destination).cloned();
                let mut state = if let Some(source_state) = &source_state_for_transfer {
                    let mut transferred = source_state.clone();
                    transferred.path = destination.clone();
                    transferred.raw_path = destination.clone();
                    transferred.program = intent.program.clone();
                    transferred.delegated_program =
                        intent.delegated_program.clone().unwrap_or_default();
                    transferred.uncertain |= state_uncertain;
                    transferred.untrusted_prior = true;
                    transferred.written_by_prior_command = true;
                    for label in &new_labels {
                        transferred.add_provenance(label);
                    }
                    transferred
                } else if *append {
                    if let Some(mut existing) = existing.clone() {
                        for label in &new_labels {
                            existing.add_provenance(label);
                        }
                        existing.program = intent.program.clone();
                        existing.delegated_program =
                            intent.delegated_program.clone().unwrap_or_default();
                        existing.uncertain |= state_uncertain;
                        existing.written_by_prior_command = true;
                        existing.untrusted_prior = true;
                        existing
                    } else {
                        PriorPathState {
                            path: destination.clone(),
                            raw_path: destination.clone(),
                            provenance: new_labels.clone(),
                            program: intent.program.clone(),
                            delegated_program: intent.delegated_program.clone().unwrap_or_default(),
                            source_url: source_url.clone(),
                            executable: false,
                            uncertain: state_uncertain,
                            untrusted_prior: true,
                            written_by_prior_command: true,
                        }
                    }
                } else if effective == "touch" {
                    if let Some(previous) = existing.clone() {
                        let mut kept = previous;
                        kept.uncertain |= state_uncertain;
                        kept.written_by_prior_command = true;
                        kept.untrusted_prior = true;
                        for label in &new_labels {
                            kept.add_provenance(label);
                        }
                        kept
                    } else {
                        PriorPathState {
                            path: destination.clone(),
                            raw_path: destination.clone(),
                            provenance: new_labels.clone(),
                            program: intent.program.clone(),
                            delegated_program: intent.delegated_program.clone().unwrap_or_default(),
                            source_url: source_url.clone(),
                            executable: false,
                            uncertain: state_uncertain,
                            untrusted_prior: true,
                            written_by_prior_command: true,
                        }
                    }
                } else {
                    PriorPathState {
                        path: destination.clone(),
                        raw_path: destination.clone(),
                        provenance: new_labels.clone(),
                        program: intent.program.clone(),
                        delegated_program: intent.delegated_program.clone().unwrap_or_default(),
                        source_url: source_url.clone(),
                        executable: existing.as_ref().is_some_and(|state| state.executable),
                        uncertain: state_uncertain,
                        untrusted_prior: true,
                        written_by_prior_command: true,
                    }
                };
                if state.source_url.is_none() {
                    state.source_url = source_url.clone();
                }
                if !definite_transition {
                    if let Some(previous) = &existing {
                        for label in &previous.provenance {
                            state.add_provenance(label);
                        }
                        if state.source_url.is_none() {
                            state.source_url = previous.source_url.clone();
                        }
                        state.executable |= previous.executable;
                        state.uncertain = true;
                        state.add_provenance("unknown");
                    }
                }
                let state_bytes = state.retained_bytes();
                if retained_prior_bytes.saturating_add(state_bytes) > 8 * 1024 * 1024 {
                    analysis.incomplete = true;
                    break;
                }
                retained_prior_bytes = retained_prior_bytes.saturating_add(state_bytes);
                if states.len() >= MAX_HISTORY_STATES && !states.contains_key(destination) {
                    analysis.incomplete = true;
                    break;
                }
                states.insert(destination.clone(), state);
            }
            if is_move {
                if definite_transition {
                    for (source, _) in &read_paths {
                        if !write_paths.iter().any(|(dest, _)| dest == source) {
                            states.remove(source);
                        }
                    }
                } else {
                    for (source, _) in &read_paths {
                        if let Some(state) = states.get_mut(source) {
                            state.uncertain = true;
                            state.add_provenance("unknown");
                        }
                    }
                }
            }
            if command_unknown {
                // Already marked existing states uncertain above.
            }
        }
        if states.len() >= MAX_HISTORY_STATES {
            analysis.incomplete = true;
        }
    }
    let _ = unknown_seen;
    let prior_states: Vec<PriorPathState> = states.values().cloned().collect();
    analysis.prior_states = prior_states.clone();
    let prior_request_units = build_prior_request_units(prior);

    for (command_index, intent) in current.intents.iter().enumerate() {
        let view = current.canonical.command_view(command_index);
        let mut facts = CommandHistoryFacts::default();
        let mut read_paths = view_file_reads(&view);
        for effect in &intent.effects {
            if let Effect::FileRead { paths } = effect {
                for (path, raw) in normalized_paths(paths) {
                    if !read_paths.iter().any(|(existing, _)| existing == &path) {
                        read_paths.push((path, raw));
                    }
                }
            }
        }
        let has_execute_edge = view_has_operation(&view, "execute");
        let mut executed_paths: Vec<(String, String)> = Vec::new();
        if has_execute_edge {
            for edge in &view.edges {
                if edge.relation != "execute"
                    || !matches!(edge.operator.as_str(), "execute" | "source")
                {
                    continue;
                }
                if edge.raw_target.is_empty() {
                    continue;
                }
                if let Some(path) = normalize_history_path(&edge.raw_target) {
                    if !executed_paths.iter().any(|(existing, _)| existing == &path) {
                        executed_paths.push((path, edge.raw_target.clone()));
                    }
                }
            }
            let shell_stdin_mode = matches!(
                intent.effective_program(),
                "sh" | "bash" | "zsh" | "dash" | "ksh" | "mksh" | "ash" | "fish"
            ) && !intent.flags.iter().any(|flag| {
                flag == "-c"
                    || flag == "--command"
                    || (flag.starts_with('-') && flag[1..].contains('c'))
            }) && intent
                .positional_args
                .iter()
                .all(|arg| arg.starts_with('-'));
            if shell_stdin_mode {
                for entry in &read_paths {
                    if !executed_paths
                        .iter()
                        .any(|(existing, _)| existing == &entry.0)
                    {
                        executed_paths.push(entry.clone());
                    }
                }
            }
        }
        let delegated_path = current
            .delegated_paths
            .get(command_index)
            .and_then(|path| path.as_deref());
        for program in [
            intent.program.as_str(),
            intent
                .delegated_program
                .as_deref()
                .unwrap_or(intent.program.as_str()),
            intent.effective_program(),
        ]
        .into_iter()
        .chain(delegated_path)
        {
            if let Some(path) = normalize_history_path(program) {
                if states.contains_key(&path)
                    && !executed_paths.iter().any(|(existing, _)| existing == &path)
                {
                    executed_paths.push((path, program.to_string()));
                }
            }
        }
        let mut seen_edges: HashSet<(String, String)> = HashSet::new();
        let mut touched_paths: HashSet<String> = HashSet::new();
        let mut edge_truncated = false;
        let mut retained_edge_bytes = 0usize;
        let mut push_edge = |facts: &mut CommandHistoryFacts,
                             seen: &mut HashSet<(String, String)>,
                             relation: &str,
                             path: &str,
                             raw: &str,
                             state: &PriorPathState,
                             touched: &mut HashSet<String>| {
            if seen.insert((relation.to_string(), path.to_string())) {
                let edge_bytes = 256usize
                    .saturating_add(relation.len())
                    .saturating_add(path.len())
                    .saturating_add(raw.len())
                    .saturating_add(state.retained_bytes());
                if facts.edges.len() >= MAX_HISTORY_EDGES_PER_COMMAND
                    || retained_edge_bytes.saturating_add(edge_bytes) > 4 * 1024 * 1024
                {
                    edge_truncated = true;
                } else {
                    retained_edge_bytes = retained_edge_bytes.saturating_add(edge_bytes);
                    facts.edges.push(HistoryEdgeFact {
                        relation: relation.to_string(),
                        target: path.to_string(),
                        raw_target: raw.to_string(),
                        provenance: state.provenance.clone(),
                        program: state.program.clone(),
                        delegated_program: state.delegated_program.clone(),
                        source_url: state.source_url.clone(),
                        untrusted_prior: true,
                    });
                }
            }
            touched.insert(path.to_string());
        };
        for (path, raw) in &read_paths {
            if let Some(state) = states.get(path) {
                if provenance_contains(&state.provenance, "downloaded") {
                    push_edge(
                        &mut facts,
                        &mut seen_edges,
                        "read_of_prior_downloaded_file",
                        path,
                        raw,
                        state,
                        &mut touched_paths,
                    );
                }
                push_edge(
                    &mut facts,
                    &mut seen_edges,
                    "read_of_prior_file",
                    path,
                    raw,
                    state,
                    &mut touched_paths,
                );
            }
        }
        for (path, raw) in &executed_paths {
            if let Some(state) = states.get(path) {
                push_edge(
                    &mut facts,
                    &mut seen_edges,
                    "execution_of_prior_file",
                    path,
                    raw,
                    state,
                    &mut touched_paths,
                );
                if provenance_contains(&state.provenance, "downloaded") {
                    push_edge(
                        &mut facts,
                        &mut seen_edges,
                        "download_to_execution",
                        path,
                        raw,
                        state,
                        &mut touched_paths,
                    );
                }
                if provenance_contains(&state.provenance, "decoded") {
                    push_edge(
                        &mut facts,
                        &mut seen_edges,
                        "decoded_to_execution",
                        path,
                        raw,
                        state,
                        &mut touched_paths,
                    );
                }
            }
        }
        facts.touched_states = touched_paths
            .iter()
            .filter_map(|path| states.get(path).cloned())
            .collect();
        facts
            .touched_states
            .sort_by(|left, right| left.path.cmp(&right.path));
        if edge_truncated {
            analysis.incomplete = true;
        }

        // #13 repetition analysis for this current command's concrete request
        // signatures.
        let current_requests: Vec<&NetworkRequestOccurrence> = current
            .network_requests
            .iter()
            .filter(|request| request.command_index == command_index)
            .collect();
        let mut signature_order: Vec<(String, String, String, String)> = Vec::new();
        let mut signature_current: Vec<&NetworkRequestOccurrence> = Vec::new();
        for request in &current_requests {
            if let Some(signature) = network_signature(request) {
                if !signature_order.contains(&signature) {
                    signature_order.push(signature);
                    signature_current.push(request);
                }
            }
        }
        let mut max_requests = None;
        let mut max_run = None;
        for (signature, representative) in signature_order.iter().zip(signature_current.iter()) {
            let current_matches = current_requests
                .iter()
                .filter(|request| network_signature(request).as_ref() == Some(signature))
                .count();
            let mut total = current_matches;
            let mut run = if current_matches > 0 { 1usize } else { 0usize };
            let mut run_open = current_matches > 0;
            let mut prior_occurrences = 0usize;
            for unit in &prior_request_units {
                let (_, matches) = request_unit_matches(unit, signature);
                total += matches;
                prior_occurrences += matches;
            }
            for unit in prior_request_units.iter().rev() {
                if !run_open {
                    break;
                }
                let (unit_matches, _) = request_unit_matches(unit, signature);
                if unit_matches {
                    run += 1;
                } else {
                    run_open = false;
                }
            }
            let _ = prior_occurrences;
            if facts.request_matches.len() < MAX_HISTORY_REQUEST_MATCHES {
                facts.request_matches.push(HistoryNetworkRequestMatch {
                    program: signature.0.clone(),
                    outer_program: representative.program.clone(),
                    delegated_program: representative.delegated_program.clone(),
                    host: signature.1.clone(),
                    method: signature.2.clone(),
                    direction: signature.3.clone(),
                    matching_requests: total,
                    matching_run: run,
                });
            } else {
                analysis.incomplete = true;
            }
            max_requests = Some(max_requests.map_or(total, |value: usize| value.max(total)));
            max_run = Some(max_run.map_or(run, |value: usize| value.max(run)));
        }
        facts.matching_requests = max_requests;
        facts.matching_run = max_run;
        analysis.current_commands.push(facts);
    }
    analysis
}
