use std::collections::HashSet;

use super::effects::{describe_env_mutation, env_mutation_keys_truncated, sanitize_file_target};
use super::*;

/// Layer 2 IR: Semantic intent representation lowered from Layer 1 syntax IR (`IrProgram`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentProgram {
    pub dialect: ShellDialect,
    pub hints: IntentHints,
    /// Bounded syntax counts collected once from the original parsed program.
    pub complexity: ShellComplexity,
    pub intents: Vec<CommandIntent>,
    /// Parallel literal delegated executable paths before wrapper basename
    /// normalization, used for history execution matching.
    pub delegated_paths: Vec<Option<String>>,
    pub has_pipes: bool,
    pub has_conditionals: bool,
    pub has_subshells: bool,
    pub has_background: bool,
    /// Canonical read/write/stream dataflow graph lowered from the syntax and
    /// command intents. Structural provenance only; never runtime state.
    pub canonical: CanonicalGraph,
    /// Ordered network request occurrences across all commands (issue #11).
    /// Retained before target deduplication for exact request-level policy.
    pub network_requests: Vec<NetworkRequestOccurrence>,
    /// Optional symbolic prior-command history analysis (#12/#13). `None` for
    /// stateless checks with omitted history.
    pub history: Option<HistoryAnalysis>,
}

/// Standardized semantic intent kind for a lowered command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentKind {
    ReadFiles {
        targets: Vec<String>,
    },
    WriteFiles {
        targets: Vec<String>,
        append: bool,
    },
    ModifyFiles {
        targets: Vec<String>,
        recursive: bool,
    },
    DeleteFiles {
        targets: Vec<String>,
        recursive: bool,
        force: bool,
    },
    NetworkSend {
        targets: Vec<String>,
        domains: Vec<String>,
        ip_addresses: Vec<String>,
        ports: Vec<u16>,
    },
    NetworkReceive {
        targets: Vec<String>,
        domains: Vec<String>,
        ip_addresses: Vec<String>,
        ports: Vec<u16>,
    },
    DnsResolve {
        domains: Vec<String>,
        ip_addresses: Vec<String>,
        ports: Vec<u16>,
        raw_operands: Vec<String>,
    },
    NetworkListen {
        ports: Vec<u16>,
    },
    ProcessControl {
        targets: Vec<String>,
        signal: Option<String>,
    },
    PrivilegeEscalation,
    ArbitraryExec {
        runner: String,
    },
    SystemInspect,
    TextOutput,
    ControlFlowCheck,
    VariableAssignment,
    ExternalCommand,
}

impl IntentKind {
    /// Return the canonical snake_case name of this intent kind.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            IntentKind::ReadFiles { .. } => "read_files",
            IntentKind::WriteFiles { .. } => "write_files",
            IntentKind::ModifyFiles { .. } => "modify_files",
            IntentKind::DeleteFiles { .. } => "delete_files",
            IntentKind::NetworkSend { .. } => "network_send",
            IntentKind::NetworkReceive { .. } => "network_receive",
            IntentKind::DnsResolve { .. } => "dns_resolve",
            IntentKind::NetworkListen { .. } => "network_listen",
            IntentKind::ProcessControl { .. } => "process_control",
            IntentKind::PrivilegeEscalation => "privilege_escalation",
            IntentKind::ArbitraryExec { .. } => "arbitrary_exec",
            IntentKind::SystemInspect => "system_inspect",
            IntentKind::TextOutput => "text_output",
            IntentKind::ControlFlowCheck => "control_flow_check",
            IntentKind::VariableAssignment => "variable_assignment",
            IntentKind::ExternalCommand => "external_command",
        }
    }

    /// Return the standardized verb for this intent kind.
    #[must_use]
    pub fn verb(&self) -> IntentVerb {
        match self {
            IntentKind::ReadFiles { .. } => IntentVerb::Read,
            IntentKind::WriteFiles { .. } => IntentVerb::Write,
            IntentKind::ModifyFiles { .. } => IntentVerb::Modify,
            IntentKind::DeleteFiles { .. } => IntentVerb::Delete,
            IntentKind::NetworkSend { .. } => IntentVerb::Send,
            IntentKind::NetworkReceive { .. } => IntentVerb::Receive,
            IntentKind::DnsResolve { .. } => IntentVerb::Resolve,
            IntentKind::NetworkListen { .. } => IntentVerb::Listen,
            IntentKind::ProcessControl { .. } => IntentVerb::Signal,
            IntentKind::PrivilegeEscalation => IntentVerb::Elevate,
            IntentKind::ArbitraryExec { .. } | IntentKind::ExternalCommand => IntentVerb::Execute,
            IntentKind::SystemInspect => IntentVerb::Inspect,
            IntentKind::TextOutput => IntentVerb::Output,
            IntentKind::ControlFlowCheck => IntentVerb::Check,
            IntentKind::VariableAssignment => IntentVerb::Assign,
        }
    }

    /// Return the network operation carried by this intent kind, if any.
    #[must_use]
    pub fn network_operation(&self) -> Option<NetworkOperation> {
        match self {
            IntentKind::NetworkSend { .. } => Some(NetworkOperation::Send),
            IntentKind::NetworkReceive { .. } => Some(NetworkOperation::Receive),
            IntentKind::DnsResolve { .. } => Some(NetworkOperation::Resolve),
            IntentKind::NetworkListen { .. } => Some(NetworkOperation::Listen),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectIntent {
    pub fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: String,
    pub is_write: bool,
    /// Primary network operation carried by special `/dev/tcp` or `/dev/udp`
    /// targets (first entry of `network_operations`).
    pub network_operation: Option<NetworkOperation>,
    /// All network operations carried by special `/dev/tcp` or `/dev/udp`
    /// targets. `<>` opens a bidirectional endpoint (`receive` + `send`).
    pub network_operations: Vec<NetworkOperation>,
}

fn normalize_lexical_path(path: &str) -> String {
    if path.is_empty()
        || path == UNRESOLVED_FILE_TARGET
        || path.contains('$')
        || path.contains("://")
    {
        return path.to_string();
    }
    let double_slash_prefix = path.starts_with("//") && !path.starts_with("///");
    let dot_slash_prefix = path.starts_with("./");
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        parts.pop();
                        continue;
                    }
                }
                if !absolute {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    if double_slash_prefix {
        if parts.is_empty() {
            "//".to_string()
        } else {
            format!("//{}", parts.join("/"))
        }
    } else if absolute {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else if dot_slash_prefix {
        format!("./{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandIntent {
    pub program: String,
    pub family: CoreutilFamily,
    /// Standardized intents with the primary intent first.
    pub intents: Vec<IntentKind>,
    /// Resolved environment flavor for this command.
    pub flavor: EnvironmentFlavor,
    /// Delegated command name for wrappers such as `busybox` and `env`.
    pub delegated_program: Option<String>,
    /// SSH transport hosts (destination and `HostName` override) when an
    /// inline remote command was analyzed; empty otherwise.
    pub remote_hosts: Vec<String>,
    /// Primary-purpose tags resolved for this invocation, including wrapper chain.
    pub tags: crate::catalog::CommandTagSet,
    pub effects: Vec<Effect>,
    pub flags: Vec<String>,
    pub positional_args: Vec<String>,
    pub env_keys: Vec<String>,
    pub redirects: Vec<RedirectIntent>,
    pub variables_used: Vec<String>,
    /// True when any variable expansion was observed, even if bounded
    /// evidence storage omitted the variable names.
    pub has_variable: bool,
    pub has_command_sub: bool,
    pub in_pipeline: bool,
    pub in_conditional: bool,
    pub in_subshell: bool,
    pub in_background: bool,
}

impl CommandIntent {
    /// Return the effective executable/program name: the delegated wrapper
    /// target when present, otherwise the final path component of `program`.
    #[must_use]
    pub fn effective_program(&self) -> &str {
        let target = self.delegated_program.as_deref().unwrap_or(&self.program);
        target.rsplit('/').next().unwrap_or(target)
    }

    /// Return the primary standardized intent, if any.
    #[must_use]
    pub fn primary_intent(&self) -> Option<&IntentKind> {
        self.intents.first()
    }

    /// Return primary-purpose tags for this command.
    ///
    /// Tags are resolved during lowering from the catalog and the full wrapper
    /// chain, so wrappers cannot bypass a tag denylist for the delegated tool
    /// and qualified/dialect-external invocations do not regain shell-builtin tags.
    #[must_use]
    pub fn tags(&self) -> crate::catalog::CommandTagSet {
        self.tags
    }

    /// Return canonical snake_case tag names in declaration order.
    #[must_use]
    pub fn tag_names(&self) -> Vec<&'static str> {
        self.tags().names()
    }

    /// Return the primary intent name, defaulting to `external_command`.
    #[must_use]
    pub fn primary_intent_name(&self) -> &'static str {
        self.primary_intent()
            .map(IntentKind::as_str)
            .unwrap_or("external_command")
    }

    /// Return deduplicated standardized intent names in primary-first order.
    #[must_use]
    pub fn intent_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        for intent in &self.intents {
            let name = intent.as_str();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// Return deduplicated standardized verbs in intent order.
    #[must_use]
    pub fn verbs(&self) -> Vec<IntentVerb> {
        let mut verbs = Vec::new();
        for intent in &self.intents {
            let verb = intent.verb();
            if !verbs.contains(&verb) {
                verbs.push(verb);
            }
        }
        verbs
    }

    /// Whether analysis relied on a conservative unknown/unresolved fallback.
    #[must_use]
    pub fn has_unknown(&self) -> bool {
        self.effects
            .iter()
            .any(|effect| matches!(effect, Effect::Unknown { .. }))
    }

    /// Return deduplicated effect category names for this command.
    #[must_use]
    pub fn effect_categories(&self) -> Vec<&'static str> {
        let mut cats = Vec::new();
        for eff in &self.effects {
            let c = eff.category();
            if !cats.contains(&c) {
                cats.push(c);
            }
        }
        cats
    }

    /// Return all deduplicated file paths read, written, deleted, or modified.
    #[must_use]
    pub fn affected_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            match eff {
                Effect::FileRead { paths: ps }
                | Effect::FileWrite { paths: ps, .. }
                | Effect::FileDelete { paths: ps, .. }
                | Effect::FileMetadata { paths: ps } => {
                    for p in ps {
                        let normalized = normalize_lexical_path(p);
                        if seen.insert(normalized.clone()) {
                            paths.push(normalized);
                        }
                    }
                }
                _ => {}
            }
        }
        paths
    }

    /// Return all deduplicated network/bind port numbers targeted by this command.
    #[must_use]
    pub fn affected_ports(&self) -> Vec<u16> {
        let mut ports = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            match eff {
                Effect::Network { ports: ps, .. } | Effect::PortBind { ports: ps } => {
                    for &p in ps {
                        if seen.insert(p) {
                            ports.push(p);
                        }
                    }
                }
                _ => {}
            }
        }
        ports
    }

    /// Return all deduplicated raw network host or URL targets for this command.
    #[must_use]
    pub fn network_targets(&self) -> Vec<String> {
        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            if let Effect::Network { targets: ts, .. } = eff {
                for t in ts {
                    if seen.insert(t.as_str()) {
                        targets.push(t.clone());
                    }
                }
            }
        }
        targets
    }

    /// Return deduplicated DNS domain names associated with network effects.
    #[must_use]
    pub fn network_domains(&self) -> Vec<String> {
        let mut domains = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            if let Effect::Network { domains: ds, .. } = eff {
                for d in ds {
                    if seen.insert(d.as_str()) {
                        domains.push(d.clone());
                    }
                }
            }
        }
        domains
    }

    /// Return deduplicated IP addresses associated with network effects.
    #[must_use]
    pub fn network_ip_addresses(&self) -> Vec<String> {
        let mut ips = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            if let Effect::Network {
                ip_addresses: addrs,
                ..
            } = eff
            {
                for addr in addrs {
                    if seen.insert(addr.as_str()) {
                        ips.push(addr.clone());
                    }
                }
            }
        }
        ips
    }

    /// Return deduplicated rejected/unparsed raw network operands retained as
    /// policy-visible evidence separately from classified domain/IP targets.
    #[must_use]
    pub fn network_raw_operands(&self) -> Vec<String> {
        let mut operands = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            if let Effect::Network {
                raw_operands: raws, ..
            } = eff
            {
                for raw in raws {
                    if seen.insert(raw.as_str()) {
                        operands.push(raw.clone());
                    }
                }
            }
        }
        operands
    }

    /// Return deduplicated standardized network operations for this command.
    #[must_use]
    pub fn network_operations(&self) -> Vec<NetworkOperation> {
        let mut ops = Vec::new();
        let mut seen = HashSet::new();
        for eff in &self.effects {
            if let Effect::Network {
                operations: eff_ops,
                ..
            } = eff
            {
                for &op in eff_ops {
                    if seen.insert(op) {
                        ops.push(op);
                    }
                }
            }
        }
        ops
    }

    /// Returns `true` if this command has any network effect.
    #[must_use]
    pub fn has_network_effect(&self) -> bool {
        self.effects
            .iter()
            .any(|e| matches!(e, Effect::Network { .. }))
    }

    /// Returns `true` if this command writes or appends to files.
    #[must_use]
    pub fn has_file_write(&self) -> bool {
        self.effects
            .iter()
            .any(|effect| matches!(effect, Effect::FileWrite { .. }))
    }

    /// Returns `true` if this command deletes files.
    #[must_use]
    pub fn has_file_delete(&self) -> bool {
        self.effects
            .iter()
            .any(|effect| matches!(effect, Effect::FileDelete { .. }))
    }

    /// Returns `true` if this command binds a local network port.
    #[must_use]
    pub fn has_port_bind(&self) -> bool {
        self.effects
            .iter()
            .any(|e| matches!(e, Effect::PortBind { .. }))
    }

    /// Returns `true` if this command performs a DNS resolution.
    #[must_use]
    pub fn has_dns_resolve(&self) -> bool {
        self.network_operations()
            .contains(&NetworkOperation::Resolve)
    }

    /// Returns `true` if this command sends network data.
    #[must_use]
    pub fn has_network_send(&self) -> bool {
        self.network_operations().contains(&NetworkOperation::Send)
    }

    /// Returns `true` if this command receives network data.
    #[must_use]
    pub fn has_network_receive(&self) -> bool {
        self.network_operations()
            .contains(&NetworkOperation::Receive)
    }

    /// Returns `true` if this command listens for incoming network connections.
    #[must_use]
    pub fn has_network_listen(&self) -> bool {
        self.network_operations()
            .contains(&NetworkOperation::Listen)
    }

    /// Return human-readable descriptions of all actions this command will take.
    #[must_use]
    pub fn describe_actions(&self) -> Vec<String> {
        let env_keys_truncated = env_mutation_keys_truncated(&self.effects);
        let mut actions: Vec<String> = self
            .effects
            .iter()
            .map(|effect| match effect {
                Effect::EnvMutation { keys } if keys.is_empty() && env_keys_truncated => {
                    describe_env_mutation(keys, true)
                }
                _ => effect.describe(),
            })
            .collect();
        if self.is_synthetic_redirect_marker() {
            let redirect_action = if actions.is_empty() {
                Some(self.describe_synthetic_redirect_action())
            } else {
                self.describe_unrepresented_redirect_action()
            };
            if let Some(action) = redirect_action {
                actions.push(action);
            }
        } else if self.is_synthetic_pipeline_marker() {
            actions.push("analyze pipeline canonical dataflow (non-executing)".to_string());
        } else if actions.is_empty() {
            actions.push(format!(
                "run `{}` ({})",
                self.program,
                self.primary_intent_name()
            ));
        }
        actions
    }

    // Synthetic `:redirect` intents are created only for parser-lowered
    // redirect-only/compound redirects (never for a user command named
    // `:redirect`, which resolves as an ExternalCommand). Keep the marker
    // distinguishable without changing real executable reporting.
    fn is_synthetic_redirect_marker(&self) -> bool {
        self.program == ":redirect"
            && self.family == CoreutilFamily::ShellBuiltin
            && self.delegated_program.is_none()
            && !self.intents.is_empty()
            && self.intents.iter().all(|intent| {
                matches!(
                    intent,
                    IntentKind::ReadFiles { .. }
                        | IntentKind::WriteFiles { .. }
                        | IntentKind::NetworkSend { .. }
                        | IntentKind::NetworkReceive { .. }
                        | IntentKind::DnsResolve { .. }
                        | IntentKind::ControlFlowCheck
                )
            })
    }

    pub(crate) fn is_synthetic_pipeline_marker(&self) -> bool {
        self.program == ":pipeline"
            && self.family == CoreutilFamily::ShellBuiltin
            && self.delegated_program.is_none()
            && !self.intents.is_empty()
            && self
                .intents
                .iter()
                .all(|intent| matches!(intent, IntentKind::ControlFlowCheck))
    }

    fn describe_synthetic_redirect_action(&self) -> String {
        let redirects: Vec<&RedirectIntent> = self.redirects.iter().collect();
        describe_redirect_list(&redirects)
    }

    // Effect-free redirects (descriptor duplication, here-strings, and
    // here-documents) do not produce file/network effects, so their action
    // description must still be appended when other effects (for example a
    // key-free inherited trap env_mutation marker) are present.
    fn describe_unrepresented_redirect_action(&self) -> Option<String> {
        let redirects: Vec<&RedirectIntent> = self
            .redirects
            .iter()
            .filter(|redirect| {
                matches!(
                    redirect.kind,
                    RedirectKind::DupIn
                        | RedirectKind::DupOut
                        | RedirectKind::HereString
                        | RedirectKind::HereDoc
                        | RedirectKind::HereDocStrip
                )
            })
            .collect();
        if redirects.is_empty() {
            None
        } else {
            Some(describe_redirect_list(&redirects))
        }
    }
}

// Return whether a descriptor-duplication operand is ordinary descriptor
// syntax (bounded all-digit duplication, exact `-` close, or bounded digits
// with a trailing `-` move) rather than an arbitrary payload that display must
// omit. `u32::MAX` has ten decimal digits; capping before parsing rejects
// oversized digit operands in constant time.
const MAX_DESCRIPTOR_OPERAND_DIGITS: usize = 10;

fn is_descriptor_operand_text(target: &str) -> bool {
    if target == "-" {
        return true;
    }
    let digits = target.strip_suffix('-').unwrap_or(target);
    if digits.is_empty()
        || digits.len() > MAX_DESCRIPTOR_OPERAND_DIGITS
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    digits.parse::<u32>().is_ok()
}

fn describe_redirect_list(redirects: &[&RedirectIntent]) -> String {
    if redirects.is_empty() {
        return "apply redirects".to_string();
    }
    let redirects = redirects
        .iter()
        .map(|redirect| {
            let fd = redirect.fd.map(|fd| fd.to_string()).unwrap_or_default();
            let (operator, spaced) = match redirect.kind {
                RedirectKind::Stdin => ("<", true),
                RedirectKind::StdoutTruncate => (">", true),
                RedirectKind::StdoutAppend => (">>", true),
                RedirectKind::StdoutClobber => (">|", true),
                RedirectKind::ReadWrite => ("<>", true),
                RedirectKind::DupIn => ("<&", false),
                RedirectKind::DupOut => (">&", false),
                RedirectKind::StdoutStderrTruncate => {
                    if redirect.fd.is_some() {
                        (">&", false)
                    } else {
                        ("&>", true)
                    }
                }
                RedirectKind::StdoutStderrAppend => {
                    if redirect.fd.is_some() {
                        (">&", false)
                    } else {
                        ("&>>", true)
                    }
                }
                RedirectKind::HereString => ("<<<", true),
                RedirectKind::HereDoc => ("<<", true),
                RedirectKind::HereDocStrip => ("<<-", true),
            };
            // Here-string, here-document, and descriptor payloads are arbitrary
            // data that may embed credential-bearing URLs after any prefix.
            // Omit the payload from human-readable descriptions instead of
            // trying to sanitize every embedded URL form; structured redirect
            // records remain unchanged for policy/IR consumers. Ordinary
            // descriptor numbers and close/move syntax stay readable.
            let (target, omitted) = match redirect.kind {
                RedirectKind::HereString => ("<here-string payload omitted>".to_string(), true),
                RedirectKind::HereDoc | RedirectKind::HereDocStrip => {
                    ("<here-document payload omitted>".to_string(), true)
                }
                RedirectKind::DupIn | RedirectKind::DupOut
                    if !is_descriptor_operand_text(&redirect.target) =>
                {
                    ("<descriptor operand omitted>".to_string(), true)
                }
                _ => (sanitize_file_target(&redirect.target), false),
            };
            let separator = if spaced || omitted { " " } else { "" };
            if target.is_empty() {
                format!("{fd}{operator}")
            } else {
                format!("{fd}{operator}{separator}{target}")
            }
        })
        .collect::<Vec<_>>();
    format!("apply redirects: {}", redirects.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network_command(effects: Vec<Effect>) -> CommandIntent {
        CommandIntent {
            program: "curl".to_string(),
            family: CoreutilFamily::External,
            intents: Vec::new(),
            flavor: EnvironmentFlavor::Auto,
            delegated_program: None,
            remote_hosts: Vec::new(),
            tags: Default::default(),
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys: Vec::new(),
            redirects: Vec::new(),
            variables_used: Vec::new(),
            has_variable: false,
            has_command_sub: false,
            in_pipeline: false,
            in_conditional: false,
            in_subshell: false,
            in_background: false,
        }
    }

    #[test]
    fn network_accessors_preserve_order_and_deduplicate_across_effects() {
        let mut effects = Vec::new();
        let mut expected_targets = Vec::new();
        let mut expected_domains = Vec::new();
        let mut expected_ips = Vec::new();

        for index in 0..64 {
            let target = format!("https://host{index}.example/");
            let domain = format!("host{index}.example");
            let ip = format!("10.0.2.{index}");
            effects.push(Effect::Network {
                targets: vec![target.clone(), target.clone()],
                domains: vec![domain.clone(), domain.clone()],
                ip_addresses: vec![ip.clone(), ip.clone()],
                raw_operands: Vec::new(),
                ports: vec![443, 443],
                operations: vec![NetworkOperation::Send, NetworkOperation::Send],
                outbound: true,
                listen: false,
            });
            expected_targets.push(target);
            expected_domains.push(domain);
            expected_ips.push(ip);
            if index % 8 == 0 {
                effects.push(Effect::Network {
                    targets: vec!["https://host0.example/".to_string()],
                    domains: vec!["host0.example".to_string()],
                    ip_addresses: vec!["10.0.2.0".to_string()],
                    raw_operands: Vec::new(),
                    ports: vec![443],
                    operations: vec![NetworkOperation::Resolve, NetworkOperation::Send],
                    outbound: true,
                    listen: false,
                });
            }
        }

        let command = network_command(effects);
        assert_eq!(command.network_targets(), expected_targets);
        assert_eq!(command.network_domains(), expected_domains);
        assert_eq!(command.network_ip_addresses(), expected_ips);
        assert_eq!(
            command.network_operations(),
            vec![NetworkOperation::Send, NetworkOperation::Resolve]
        );
        assert_eq!(command.affected_ports(), vec![443]);
    }
}
