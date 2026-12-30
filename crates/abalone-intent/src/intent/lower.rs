use std::collections::{HashMap, HashSet};

use super::canonical::{explicit_directions_for, CanonicalBuilder};
use super::effects::{
    dev_network_target_unresolved, TRAP_EVIDENCE_OVERFLOW_REASON, TRUNCATED_REDIRECT_TARGET,
};
use super::*;
use crate::catalog::CommandTagSet;
use crate::vocab::CommandTag;
use abalone_syntax::ir::IrPipelineOp;

// Leading trap prefix assignments are copied into policy-visible intent
// evidence once. Bound both entry count and expanded bytes (charged against
// the program synthesis budget); over-budget string evidence is truncated and
// fails closed with a static `Effect::Unknown` reason instead of growing
// without bound or multiplying keys across handler command intents. Prefix
// keys and value-derived variable names use independent budgets, and value
// words are always traversed so constant-size flags such as
// `has_command_sub` and variable presence survive evidence truncation.
const TRAP_EVIDENCE_MAX_ENTRIES: usize = 65_536;
const TRAP_EVIDENCE_MAX_BYTES: usize = 1024 * 1024;

const TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON: &str =
    "trap redirect evidence exceeded the bounded synthesis budget";
const MAX_INHERITED_DESCRIPTORS: usize = 128;
const MAX_INHERITED_FD: u32 = 4096;
// Arithmetic-loop header variable evidence is bounded once per loop and
// attached to the first body intent at the loop's lowering depth; later body
// intents receive only the constant-size `has_variable` presence flag.
const ARITHMETIC_LOOP_EVIDENCE_OVERFLOW_REASON: &str =
    "arithmetic loop variable evidence exceeded the bounded synthesis budget";
// Redirect records charge two copies of the target (record plus derived
// effects/contexts), so the largest retainable target is half the byte cap.
const REDIRECT_TARGET_MAX_BYTES: usize = TRAP_EVIDENCE_MAX_BYTES / 2;
// Canonical edges retain a tighter bounded target copy: each target is
// duplicated into an endpoint plus provenance, and retaining multi-hundred-KiB
// here-string payloads would consume the canonical graph budget and crowd out
// structural facts. Oversized canonical targets become the fail-closed
// truncated marker and mark the endpoint/edge unresolved.
const CANONICAL_REDIRECT_TARGET_MAX_BYTES: usize = 4096;
// Only the network prefix (`/dev/tcp/`, `/dev/udp/`) needs classification for
// targets too large to retain; render a tiny bounded prefix instead of the
// full target.
const REDIRECT_TARGET_CLASSIFY_PREFIX_BYTES: usize = 16;
// Overflow representatives are keyed by effect/kind signature and reserved
// separately from the shared target budgets, so they cannot consume capacity
// needed by subsequent known targets. The signature space is finite; this cap
// keeps the retained fallback set explicitly bounded.
const REDIRECT_OVERFLOW_REPRESENTATIVE_MAX_ENTRIES: usize = 128;
const MAX_SSH_REMOTE_COMMAND_DEPTH: usize = 8;
const CANONICAL_EVIDENCE_OVERFLOW_REASON: &str =
    "canonical dataflow evidence exceeded the bounded synthesis budget";
const CANONICAL_IMPLICIT_TARGET: &str = "<implicit>";
const CANONICAL_CARRIER_ANCHOR_LIMIT: usize = 16;
const DYNAMIC_DESCRIPTOR_UNKNOWN_REASON: &str =
    "dynamic descriptor redirect target could not be resolved statically";

#[derive(Clone)]
struct CanonicalStreams {
    stdin: EndpointId,
    stdout: EndpointId,
    stderr: EndpointId,
    fds: HashMap<u32, EndpointId>,
    bindings: HashMap<u32, Option<EndpointId>>,
    /// Descriptor fds explicitly redirected by this occurrence; default 0-2
    /// placeholders are inherited unless explicitly rebound locally.
    explicit_bindings: HashSet<u32>,
    /// Distinct descriptor slot endpoints for standard fds rebound to
    /// external destinations, keeping original stream endpoints separate.
    rebound_slots: HashMap<u32, EndpointId>,
    /// Descriptor fds whose current binding is an input direction.
    input_bindings: HashSet<u32>,
    /// Standard fds whose inherited binding is an output direction even
    /// though the descriptor number defaults to input (notably `0>&1`).
    output_bindings: HashSet<u32>,
    /// Descriptor fds opened for both reading and writing (`<>`).
    readwrite_bindings: HashSet<u32>,
    /// Pre-implicit-`|&` stderr override state for pipeline certainty.
    pipeline_stderr_overridden: Option<bool>,
    /// Separate stream routing endpoints for group file-open bindings so
    /// file routing stays connected without exposing the original stream.
    stream_routes: HashMap<u32, EndpointId>,
    /// Target fds whose duplication source was absent locally and may resolve
    /// against an enclosing compound's final descriptor bindings.
    deferred_descriptor_sources: HashMap<u32, u32>,
    /// Edge IDs most recently opened by a redirect for each target fd. Only
    /// these redirect-open routes are weakened when a later binding replaces
    /// them; command-origin effects, descriptor snapshots, and boundary
    /// connectors are not rewritten.
    active_redirect_edges: HashMap<u32, Vec<usize>>,
    /// Descriptor-like stream endpoints used only by command-origin file
    /// effects (operand reads/writes), kept distinct from descriptor routing
    /// endpoints so independent operands cannot fabricate connected paths.
    command_fds: HashMap<u32, EndpointId>,
    pipeline_first: bool,
    pipeline_last: bool,
}

fn canonical_file_target_unresolved(target: &str) -> bool {
    target == UNRESOLVED_FILE_TARGET
        || target.split('/').any(|part| part == "..")
        || target == TRUNCATED_REDIRECT_TARGET
        || target.contains('$')
        || target.contains('`')
        || target.contains("{{")
        || target.contains("}}")
        || target.contains("<(")
        || target.contains(">(")
}

fn redirect_process_substitution(redirect: &IrRedirect) -> Option<bool> {
    match redirect.target.parts.as_slice() {
        [abalone_syntax::ir::IrWordPart::ProcessSub { is_output, .. }] => Some(*is_output),
        _ => None,
    }
}

fn canonical_network_target_unresolved(target: &str) -> bool {
    target == TRUNCATED_REDIRECT_TARGET
        || target.contains("unknown.invalid")
        || target.contains("unresolved")
        || canonical_file_target_unresolved(target)
}

fn canonical_redirect_operator(redirect: &IrRedirect, raw_target: &str) -> String {
    let fd = redirect.fd.map(|fd| fd.to_string()).unwrap_or_default();
    match redirect.kind {
        RedirectKind::Stdin => format!("{fd}<"),
        RedirectKind::StdoutTruncate => format!("{fd}>"),
        RedirectKind::StdoutAppend => format!("{fd}>>"),
        RedirectKind::StdoutClobber => format!("{fd}>|"),
        RedirectKind::ReadWrite => format!("{fd}<>"),
        RedirectKind::DupIn => {
            if raw_target == "-" {
                format!("{fd}<&-")
            } else {
                format!("{fd}<&")
            }
        }
        RedirectKind::DupOut => {
            if raw_target == "-" {
                format!("{fd}>&-")
            } else {
                format!("{fd}>&")
            }
        }
        RedirectKind::StdoutStderrTruncate => {
            if redirect.fd.is_some() {
                format!("{fd}>&")
            } else {
                "&>".to_string()
            }
        }
        RedirectKind::StdoutStderrAppend => {
            if redirect.fd.is_some() {
                format!("{fd}>&")
            } else {
                "&>>".to_string()
            }
        }
        RedirectKind::HereString => format!("{fd}<<<"),
        RedirectKind::HereDoc => format!("{fd}<<"),
        RedirectKind::HereDocStrip => format!("{fd}<<-"),
    }
}

/// Parsed descriptor-duplication operand with Bash move/close distinction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CanonicalDescriptorOperand {
    Close,
    Duplicate(u32),
    Move(u32),
}

/// Parse a descriptor-duplication operand. `Close` is `-`, `Duplicate(fd)`
/// duplicates that descriptor, `Move(fd)` is a Bash `fd-` move (duplicate then
/// close the source), and `None` is an unresolved or unsupported target.
fn canonical_descriptor_operand(
    raw: &str,
    dialect: ShellDialect,
) -> Option<CanonicalDescriptorOperand> {
    if raw == "-" {
        return Some(CanonicalDescriptorOperand::Close);
    }
    let (digits, is_move) = if dialect == ShellDialect::Bash {
        match raw.strip_suffix('-') {
            Some(digits) => (digits, true),
            None => (raw, false),
        }
    } else {
        (raw, false)
    };
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().map(|fd| {
        if is_move {
            CanonicalDescriptorOperand::Move(fd)
        } else {
            CanonicalDescriptorOperand::Duplicate(fd)
        }
    })
}

fn canonical_program_unresolved(program: &str) -> bool {
    program.contains('$')
        || program.contains('`')
        || program.contains("{{")
        || program.contains("}}")
        || program.contains("<(")
        || program.contains(">(")
}

fn canonical_implicit_targets(targets: &[String]) -> Vec<Option<&str>> {
    if targets.iter().all(String::is_empty) {
        vec![None]
    } else {
        targets
            .iter()
            .filter(|target| !target.is_empty())
            .map(|target| Some(target.as_str()))
            .collect()
    }
}

fn lower_word_has_dynamic_arithmetic(word: &IrWord) -> bool {
    word.parts.iter().any(lower_part_has_dynamic_arithmetic)
}

fn lower_part_has_dynamic_arithmetic(part: &IrWordPart) -> bool {
    match part {
        IrWordPart::Arithmetic(expr) => {
            expr.contains("$(") || expr.contains("${") || expr.contains('`')
        }
        IrWordPart::Variable(variable) => variable.modifier.as_ref().is_some_and(|modifier| {
            modifier
                .parts()
                .iter()
                .any(lower_part_has_dynamic_arithmetic)
        }),
        IrWordPart::DoubleQuoted(parts) => parts.iter().any(lower_part_has_dynamic_arithmetic),
        _ => false,
    }
}

fn lower_word_has_dynamic_parameter_suffix(word: &IrWord) -> bool {
    word.parts
        .iter()
        .any(lower_part_has_dynamic_parameter_suffix)
}

fn lower_part_has_dynamic_parameter_suffix(part: &IrWordPart) -> bool {
    match part {
        IrWordPart::Variable(variable) => {
            variable
                .suffix
                .as_deref()
                .is_some_and(|suffix| suffix.contains('$') || suffix.contains('`'))
                || variable.modifier.as_ref().is_some_and(|modifier| {
                    modifier
                        .parts()
                        .iter()
                        .any(lower_part_has_dynamic_parameter_suffix)
                })
        }
        IrWordPart::DoubleQuoted(parts) => {
            parts.iter().any(lower_part_has_dynamic_parameter_suffix)
        }
        _ => false,
    }
}

const SHELL_INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "hush",
];

fn is_shell_interpreter(program: &str) -> bool {
    SHELL_INTERPRETERS.contains(&program)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellInvocation {
    Command(String),
    Script(String),
    Stdin,
}

fn shell_invocation(raw_args: &[String]) -> ShellInvocation {
    const SHELL_OPTION_CHARS: &str = "abefhiklmnoprstuvxBCDEHPT";
    let mut i = 0usize;
    let mut command_mode = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "-c" || arg == "--command" {
            command_mode = true;
            i += 1;
            continue;
        }
        if arg == "-s" {
            return ShellInvocation::Stdin;
        }
        if arg.starts_with("--") {
            if matches!(arg.as_str(), "--rcfile" | "--init-file") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let short = &arg[1..];
            let chars: Vec<char> = short.chars().collect();
            let mut offset = 0usize;
            while offset < chars.len() {
                let ch = chars[offset];
                match ch {
                    'c' => {
                        command_mode = true;
                        if offset + 1 < chars.len() {
                            let rest: String = chars[offset + 1..].iter().collect();
                            if rest.chars().any(|c| !SHELL_OPTION_CHARS.contains(c)) {
                                return ShellInvocation::Command(rest);
                            }
                        }
                    }
                    's' => return ShellInvocation::Stdin,
                    'o' => {
                        if offset + 1 >= chars.len() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
                offset += 1;
            }
            i += 1;
            continue;
        }
        if command_mode {
            return ShellInvocation::Command(arg.clone());
        }
        if arg == "-" {
            return ShellInvocation::Stdin;
        }
        return ShellInvocation::Script(arg.clone());
    }
    if command_mode {
        if let Some(command) = raw_args.get(i) {
            return ShellInvocation::Command(command.clone());
        }
        return ShellInvocation::Stdin;
    }
    if let Some(arg) = raw_args.get(i) {
        return ShellInvocation::Script(arg.clone());
    }
    ShellInvocation::Stdin
}

fn literal_shell_stdin_script(redirects: &[abalone_syntax::ir::IrRedirect]) -> Option<String> {
    for redirect in redirects.iter().rev() {
        if matches!(
            redirect.kind,
            abalone_syntax::ir::RedirectKind::HereDoc
                | abalone_syntax::ir::RedirectKind::HereDocStrip
        ) {
            if let Some(body) = &redirect.here_doc_body {
                if !body.trim().is_empty() {
                    return Some(body.clone());
                }
            }
        }
        if redirect.kind == abalone_syntax::ir::RedirectKind::HereString {
            let text = redirect.target.display_text();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

/// Return the last `< file` stdin redirect, if any. Mixed redirects are applied
/// left-to-right by the shell; a later file redirect overrides an earlier
/// heredoc/here-string, so callers keep conservative unresolved script evidence
/// for both routes.
fn last_stdin_file_redirect(redirects: &[abalone_syntax::ir::IrRedirect]) -> Option<String> {
    redirects.iter().rev().find_map(|redirect| {
        (redirect.kind == abalone_syntax::ir::RedirectKind::Stdin)
            .then(|| redirect.target.display_text())
    })
}

fn truncated_label(value: &str) -> String {
    value.chars().take(128).collect()
}

fn su_command_string(raw_args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "-c" || arg == "--command" {
            return raw_args.get(i + 1).cloned();
        }
        if let Some(value) = arg.strip_prefix("--command=") {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
        if arg.starts_with("-c") && arg.len() > 2 {
            return Some(arg[2..].to_string());
        }
        i += 1;
    }
    None
}

fn shell_quote_token(token: &str) -> String {
    if !token.is_empty()
        && token.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '.' | '/' | ':' | '@' | '%' | '+' | '=' | '-')
        })
    {
        return token.to_string();
    }
    format!("'{}'", token.replace('\'', "'\\''"))
}

fn find_exec_commands(raw_args: &[String]) -> Vec<String> {
    let mut commands = Vec::new();
    let mut i = 0usize;
    while i < raw_args.len() {
        if matches!(
            raw_args[i].as_str(),
            "-exec" | "-execdir" | "-ok" | "-okdir"
        ) {
            i += 1;
            let mut tokens = Vec::new();
            while i < raw_args.len() && raw_args[i] != ";" && raw_args[i] != "+" {
                tokens.push(raw_args[i].clone());
                i += 1;
            }
            if i < raw_args.len() {
                i += 1;
            }
            if !tokens.is_empty() {
                let script = tokens
                    .iter()
                    .map(|token| shell_quote_token(token))
                    .collect::<Vec<_>>()
                    .join(" ");
                commands.push(script);
            }
            continue;
        }
        i += 1;
    }
    commands
}

fn shell_pipe_literal_input(left: &IrCommand, right: &IrCommand) -> Option<(String, bool)> {
    let left_program = left.program.as_ref()?.display_text();
    let left_base = left_program.rsplit('/').next().unwrap_or(&left_program);
    if !matches!(left_base, "echo" | "printf") {
        return None;
    }
    if !left.args.iter().all(IrWord::is_fully_static) {
        return None;
    }
    let right_program = right.program.as_ref()?.display_text();
    let right_base = right_program.rsplit('/').next().unwrap_or(&right_program);
    if !is_shell_interpreter(right_base) {
        return None;
    }
    let right_raw: Vec<String> = right.args.iter().map(IrWord::display_text).collect();
    if !matches!(shell_invocation(&right_raw), ShellInvocation::Stdin) {
        return None;
    }
    if left_base == "printf" {
        let args: Vec<String> = left.args.iter().map(IrWord::display_text).collect();
        if args.len() != 1 {
            return None;
        }
        let text = decode_printf_escapes(&args[0]);
        return (!text.is_empty()).then_some((text, true));
    }
    let text = left
        .args
        .iter()
        .map(IrWord::display_text)
        .collect::<Vec<_>>()
        .join(" ");
    (!text.is_empty()).then_some((text, false))
}

fn command_is_shell_stdin(command: &IrCommand) -> bool {
    let Some(program) = command.program.as_ref() else {
        return false;
    };
    let program = program.display_text();
    let base = program.rsplit('/').next().unwrap_or(&program);
    if !is_shell_interpreter(base) {
        return false;
    }
    let raw: Vec<String> = command.args.iter().map(IrWord::display_text).collect();
    matches!(shell_invocation(&raw), ShellInvocation::Stdin)
}

/// Statically decode the backslash escapes that `printf` emits for a single
/// format operand. Unsupported/extra format operands are rejected by callers
/// and handled by conservative unresolved shell evidence.
fn decode_printf_escapes(format: &str) -> String {
    let mut out = String::with_capacity(format.len());
    let mut chars = format.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000c}'),
            Some('v') => out.push('\u{000b}'),
            Some('a') => out.push('\u{0007}'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn dynamic_heredoc_body(body: &str) -> bool {
    body.contains("$(") || body.contains('`') || body.contains("${")
}

fn append_unknown_reason(effects: &mut Vec<Effect>, reason: &str) {
    if !effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::Unknown { reason: existing } if existing == reason
        )
    }) {
        effects.push(Effect::Unknown {
            reason: reason.to_string(),
        });
    }
}

fn ensure_file_read_path(effects: &mut Vec<Effect>, path: &str) {
    let target = path.to_string();
    if let Some(Effect::FileRead { paths }) = effects
        .iter_mut()
        .find(|effect| matches!(effect, Effect::FileRead { .. }))
    {
        if !paths.contains(&target) {
            paths.push(target);
        }
    } else {
        effects.push(Effect::FileRead {
            paths: vec![target],
        });
    }
}

fn ensure_file_write_path(effects: &mut Vec<Effect>, path: &str) {
    let target = path.to_string();
    if let Some(Effect::FileWrite {
        paths,
        append: false,
    }) = effects
        .iter_mut()
        .find(|effect| matches!(effect, Effect::FileWrite { append: false, .. }))
    {
        if !paths.contains(&target) {
            paths.push(target);
        }
    } else {
        effects.push(Effect::FileWrite {
            paths: vec![target],
            append: false,
        });
    }
}

fn ensure_unresolved_read_write(effects: &mut Vec<Effect>) {
    ensure_file_read_path(effects, UNRESOLVED_FILE_TARGET);
    ensure_file_write_path(effects, UNRESOLVED_FILE_TARGET);
}

/// Conservative file evidence for a shell/script route whose executed content
/// is not statically analyzed or is dynamic: it may read or write anywhere.
fn mark_unresolved_shell_route(effects: &mut Vec<Effect>, reason: &str) {
    ensure_unresolved_read_write(effects);
    append_unknown_reason(effects, reason);
}

/// Record the script file read plus conservative evidence for an unanalyzed
/// shell/source script body, whose commands may read or write any path.
fn mark_unanalyzed_script_route(effects: &mut Vec<Effect>, path: &str, label: &str) {
    let target = if path.is_empty()
        || path == UNRESOLVED_FILE_TARGET
        || path.contains('$')
        || path.contains('`')
        || path.contains("<(")
        || path.contains(">(")
    {
        UNRESOLVED_FILE_TARGET
    } else {
        path
    };
    ensure_file_read_path(effects, target);
    ensure_unresolved_read_write(effects);
    append_unknown_reason(
        effects,
        &format!("{label} script content is not statically analyzed"),
    );
}

fn append_canonical_overflow(overflow_before: u64, overflow_after: u64, effects: &mut Vec<Effect>) {
    if overflow_after > overflow_before
        && !effects.iter().any(|effect| {
            matches!(
                effect,
                Effect::Unknown { reason } if reason == CANONICAL_EVIDENCE_OVERFLOW_REASON
            )
        })
    {
        effects.push(Effect::Unknown {
            reason: CANONICAL_EVIDENCE_OVERFLOW_REASON.to_string(),
        });
    }
}

fn canonical_occurrence_kind_for_statement(stmt: &IrStatement) -> CanonicalOccurrenceKind {
    match stmt {
        IrStatement::Subshell(_) => CanonicalOccurrenceKind::Subshell,
        IrStatement::BraceGroup(_) => CanonicalOccurrenceKind::BraceGroup,
        IrStatement::Trap(_) => CanonicalOccurrenceKind::Trap,
        IrStatement::Function(_) => CanonicalOccurrenceKind::Function,
        _ => CanonicalOccurrenceKind::Compound,
    }
}

fn canonical_group_connects_body(stmt: &IrStatement) -> bool {
    !matches!(stmt, IrStatement::Trap(_) | IrStatement::Function(_))
}

struct TrapEnvEvidence {
    env_keys: Vec<String>,
    variables_used: Vec<String>,
    has_variable: bool,
    has_command_sub: bool,
    overflow: bool,
}

struct RedirectEvidence {
    redirects: Vec<RedirectIntent>,
    variables_used: Vec<String>,
    has_variable: bool,
    has_command_sub: bool,
    overflow: bool,
}

struct RedirectCarrier {
    start: usize,
    end: usize,
    depth: Option<usize>,
}

struct TrailingRedirectResult {
    synthetic_carrier: Option<usize>,
    evidence: Option<RedirectEvidence>,
}

struct RedirectReservation {
    primary: RedirectGroup,
    effectful: RedirectGroup,
    split_effect_free: bool,
}

// Outcome of a pre-scan effectful target reservation. The shared synthesis
// budget charge is made once during pre-scan (before sibling metadata in an
// enclosing redirect target commits any budget), then reused by the real
// redirect-evidence phase so no target is lowered or charged twice.
#[derive(Clone, Copy, Debug)]
enum EffectfulReservation {
    Reserved { copy_bytes: usize },
    BudgetExhausted,
    LocalOverflow,
}

struct RedirectEvidenceLimits {
    bytes: usize,
    entries: usize,
    overflow: bool,
}

impl RedirectEvidenceLimits {
    fn new() -> Self {
        Self {
            bytes: 0,
            entries: 0,
            overflow: false,
        }
    }

    fn reserve_local(&mut self, target_len: usize) -> Option<usize> {
        // Charge a conservative two copies (record plus derived
        // effects/contexts) so synthetic targets cannot amplify beyond the
        // synthesis budget. A failed charge does not consume local state,
        // allowing later bounded entries to survive an oversized target or
        // variable.
        let copy_bytes = target_len.checked_mul(2)?;
        let next_bytes = self.bytes.checked_add(copy_bytes)?;
        let next_entries = self.entries.checked_add(1)?;
        if next_entries > TRAP_EVIDENCE_MAX_ENTRIES || next_bytes > TRAP_EVIDENCE_MAX_BYTES {
            self.overflow = true;
            return None;
        }
        Some(copy_bytes)
    }

    fn commit_local(&mut self, copy_bytes: usize) {
        // `reserve_local` already validated the addition and entry limit.
        self.bytes += copy_bytes;
        self.entries += 1;
    }

    fn charge(&mut self, target_len: usize) -> bool {
        // Apply local caps and the shared aggregate budget atomically: a
        // failed aggregate charge must not burn local capacity that a later
        // smaller entry could use.
        let Some(copy_bytes) = self.reserve_local(target_len) else {
            return false;
        };
        if !crate::budget::try_consume_synthesis_budget(copy_bytes) {
            self.overflow = true;
            return false;
        }
        self.commit_local(copy_bytes);
        true
    }
}

// One coherent redirect-evidence bucket. Effectful targets charge local caps
// and the shared synthesis budget first; deferred metadata (targets and
// variable names) is then selected in source order, charging both local and
// aggregate limits atomically so a failed large entry does not block later
// smaller ones. Records are merged back into source order and bounded by entry
// count, expanded target bytes, and the program synthesis budget; the first
// record of a nonempty bucket is retained as a bounded marker so policy
// `has_redirect`/write/kind visibility survives truncation with `Unknown`.
struct RedirectGroup {
    redirects: Vec<RedirectIntent>,
    effectful_records: Vec<(usize, RedirectIntent)>,
    metadata_records: Vec<(usize, RedirectIntent)>,
    variables_used: Vec<String>,
    variables_seen: HashSet<String>,
    has_variable: bool,
    has_command_sub: bool,
    overflow: bool,
    // Effect-free metadata (here-strings, here-documents, descriptor-only
    // redirects) and effectful redirects keep independent target budgets so a
    // saturating here-string cannot evict a subsequent known write/read/network
    // target.
    metadata_target_limits: RedirectEvidenceLimits,
    effectful_target_limits: RedirectEvidenceLimits,
    variable_limits: RedirectEvidenceLimits,
    // First source index observed by this group, used to preserve one bounded
    // overflow marker for metadata-only first records.
    first_index: Option<usize>,
    finalized: bool,
    // Constant-size fallback representatives reserved separately from shared
    // target budgets, keyed by effect/kind signature.
    overflow_signatures: Vec<(RedirectKind, bool, Option<NetworkOperation>)>,
}

impl RedirectGroup {
    fn new() -> Self {
        Self {
            redirects: Vec::new(),
            effectful_records: Vec::new(),
            metadata_records: Vec::new(),
            variables_used: Vec::new(),
            variables_seen: HashSet::new(),
            has_variable: false,
            has_command_sub: false,
            overflow: false,
            metadata_target_limits: RedirectEvidenceLimits::new(),
            effectful_target_limits: RedirectEvidenceLimits::new(),
            variable_limits: RedirectEvidenceLimits::new(),
            first_index: None,
            finalized: false,
            overflow_signatures: Vec::new(),
        }
    }

    fn observe_index(&mut self, index: usize) {
        if self.first_index.is_none() {
            self.first_index = Some(index);
        }
    }

    fn has_effectful_records(&self) -> bool {
        !self.effectful_records.is_empty()
    }

    fn collect_word_effects(&mut self, word: &IrWord) {
        self.has_variable |= word.has_variable();
        for part in &word.parts {
            self.collect_part_effects(part);
        }
    }

    fn collect_part_effects(&mut self, part: &IrWordPart) {
        match part {
            IrWordPart::Variable(variable) => {
                self.record_variable_name(&variable.name);
                if let Some(modifier) = &variable.modifier {
                    for inner in modifier.parts() {
                        self.collect_part_effects(inner);
                    }
                }
            }
            IrWordPart::Arithmetic(expr) => {
                for name in abalone_syntax::ir::arithmetic_expression_variables(expr) {
                    self.record_variable_name(&name);
                }
            }
            IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => {
                self.has_command_sub = true;
            }
            IrWordPart::DoubleQuoted(parts) => {
                for inner in parts {
                    self.collect_part_effects(inner);
                }
            }
            IrWordPart::Literal(_) | IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) => {}
        }
    }

    fn record_variable_name(&mut self, name: &str) {
        self.has_variable = true;
        if !self.variables_seen.contains(name) {
            if self.variable_limits.charge(name.len()) {
                self.variables_seen.insert(name.to_string());
                self.variables_used.push(name.to_string());
            } else {
                self.overflow = true;
            }
        }
    }

    fn record_effectful(
        &mut self,
        index: usize,
        redirect: RedirectIntent,
        target_truncated: bool,
        reservation: Option<EffectfulReservation>,
    ) {
        let fits = if target_truncated {
            self.effectful_target_limits.overflow = true;
            false
        } else {
            match reservation {
                Some(EffectfulReservation::Reserved { copy_bytes }) => {
                    match self
                        .effectful_target_limits
                        .reserve_local(redirect.target.len())
                    {
                        Some(actual_bytes) => {
                            debug_assert_eq!(
                                actual_bytes, copy_bytes,
                                "pre-reserved effectful target size changed during lowering"
                            );
                            self.effectful_target_limits.commit_local(copy_bytes);
                            true
                        }
                        None => false,
                    }
                }
                Some(EffectfulReservation::BudgetExhausted) => {
                    if self
                        .effectful_target_limits
                        .reserve_local(redirect.target.len())
                        .is_some()
                    {
                        self.effectful_target_limits.overflow = true;
                    }
                    false
                }
                Some(EffectfulReservation::LocalOverflow) => {
                    self.effectful_target_limits.overflow = true;
                    false
                }
                None => self.effectful_target_limits.charge(redirect.target.len()),
            }
        };
        if fits {
            self.effectful_records.push((index, redirect));
            return;
        }
        self.overflow = true;
        self.record_effectful_overflow(index, redirect);
    }

    fn record_effectful_overflow(&mut self, index: usize, mut redirect: RedirectIntent) {
        redirect.target = TRUNCATED_REDIRECT_TARGET.to_string();
        let signature = (redirect.kind, redirect.is_write, redirect.network_operation);
        if self.overflow_signatures.contains(&signature)
            || self.overflow_signatures.len() >= REDIRECT_OVERFLOW_REPRESENTATIVE_MAX_ENTRIES
        {
            return;
        }
        self.overflow_signatures.push(signature);
        self.effectful_records.push((index, redirect));
    }

    fn record_metadata(
        &mut self,
        index: usize,
        mut redirect: RedirectIntent,
        target_truncated: bool,
    ) {
        let fits = if target_truncated {
            self.metadata_target_limits.overflow = true;
            false
        } else {
            self.metadata_target_limits.charge(redirect.target.len())
        };
        if fits {
            self.metadata_records.push((index, redirect));
            return;
        }
        self.overflow = true;
        // Keep one bounded marker for the first record of the bucket; later
        // overflowed metadata is represented by the bucket's `Unknown`.
        if self.first_index == Some(index) {
            redirect.target = TRUNCATED_REDIRECT_TARGET.to_string();
            self.metadata_records.push((index, redirect));
        }
    }

    // Merge effectful and metadata records back into source order. Callers
    // finalize only when the collected evidence is actually retained (or
    // overflowed and must fail closed).
    fn finalize(&mut self) {
        if self.finalized {
            return;
        }
        let mut effectful = std::mem::take(&mut self.effectful_records)
            .into_iter()
            .peekable();
        let mut metadata = std::mem::take(&mut self.metadata_records)
            .into_iter()
            .peekable();
        let mut redirects = Vec::with_capacity(effectful.len() + metadata.len());
        loop {
            let take_effectful = match (effectful.peek(), metadata.peek()) {
                (Some((effect_index, _)), Some((metadata_index, _))) => {
                    effect_index <= metadata_index
                }
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let next = if take_effectful {
                effectful.next()
            } else {
                metadata.next()
            };
            if let Some((_, redirect)) = next {
                redirects.push(redirect);
            }
        }
        self.redirects = redirects;
        self.finalized = true;
    }

    fn has_overflow(&self) -> bool {
        self.overflow
            || self.metadata_target_limits.overflow
            || self.effectful_target_limits.overflow
            || self.variable_limits.overflow
    }

    fn into_evidence(self) -> RedirectEvidence {
        let has_variable = self.has_variable || !self.variables_used.is_empty();
        let overflow = self.overflow
            || self.metadata_target_limits.overflow
            || self.effectful_target_limits.overflow
            || self.variable_limits.overflow;
        RedirectEvidence {
            redirects: self.redirects,
            variables_used: self.variables_used,
            has_variable,
            has_command_sub: self.has_command_sub,
            overflow,
        }
    }
}

impl TrapEnvEvidence {
    fn empty() -> Self {
        Self {
            env_keys: Vec::new(),
            variables_used: Vec::new(),
            has_variable: false,
            has_command_sub: false,
            overflow: false,
        }
    }
}

struct TrapEvidenceLimits {
    bytes: usize,
    entries: usize,
    overflow: bool,
}

impl TrapEvidenceLimits {
    fn new() -> Self {
        Self {
            bytes: 0,
            entries: 0,
            overflow: false,
        }
    }

    fn charge(&mut self, len: usize) -> bool {
        // Evidence is copied into both intent fields and mutation effects.
        let Some(copy_bytes) = len.checked_mul(2) else {
            self.overflow = true;
            return false;
        };
        let Some(next_bytes) = self.bytes.checked_add(copy_bytes) else {
            self.overflow = true;
            return false;
        };
        let Some(next_entries) = self.entries.checked_add(1) else {
            self.overflow = true;
            return false;
        };
        if next_entries > TRAP_EVIDENCE_MAX_ENTRIES
            || next_bytes > TRAP_EVIDENCE_MAX_BYTES
            || !crate::budget::try_consume_synthesis_budget(copy_bytes)
        {
            self.overflow = true;
            return false;
        }
        self.bytes = next_bytes;
        self.entries = next_entries;
        true
    }
}

fn collect_trap_word_evidence(
    word: &IrWord,
    evidence: &mut TrapEnvEvidence,
    limits: &mut TrapEvidenceLimits,
    vars_seen: &mut HashSet<String>,
) {
    for part in &word.parts {
        collect_trap_part_evidence(part, evidence, limits, vars_seen);
    }
}

fn collect_trap_part_evidence(
    part: &IrWordPart,
    evidence: &mut TrapEnvEvidence,
    limits: &mut TrapEvidenceLimits,
    vars_seen: &mut HashSet<String>,
) {
    match part {
        IrWordPart::Variable(variable) => {
            evidence.has_variable = true;
            if !vars_seen.contains(variable.name.as_str()) && limits.charge(variable.name.len()) {
                vars_seen.insert(variable.name.clone());
                evidence.variables_used.push(variable.name.clone());
            }
            if let Some(modifier) = &variable.modifier {
                for inner in modifier.parts() {
                    collect_trap_part_evidence(inner, evidence, limits, vars_seen);
                }
            }
        }
        IrWordPart::Arithmetic(expr) => {
            for name in abalone_syntax::ir::arithmetic_expression_variables(expr) {
                evidence.has_variable = true;
                if !vars_seen.contains(&name) && limits.charge(name.len()) {
                    vars_seen.insert(name.clone());
                    evidence.variables_used.push(name);
                }
            }
        }
        IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => {
            evidence.has_command_sub = true;
        }
        IrWordPart::DoubleQuoted(parts) => {
            for inner in parts {
                collect_trap_part_evidence(inner, evidence, limits, vars_seen);
            }
        }
        IrWordPart::Literal(_) | IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) => {}
    }
}

// Append values to `target` in first-seen order using a hash-backed membership
// set, avoiding the quadratic scan of input-sized evidence lists.
fn merge_unique_strings(target: &mut Vec<String>, additions: &[String]) {
    if additions.is_empty() {
        return;
    }
    if target.is_empty() {
        target.extend(additions.iter().cloned());
        return;
    }
    let mut seen: HashSet<&str> = target.iter().map(String::as_str).collect();
    let mut missing: Vec<&String> = Vec::new();
    for value in additions {
        if seen.insert(value.as_str()) {
            missing.push(value);
        }
    }
    drop(seen);
    target.extend(missing.into_iter().cloned());
}

// Probe whether an all-metadata redirect list would exceed the per-bucket
// local target or variable limits without touching the shared synthesis
// budget. This lets metadata-only compounds that are discarded skip aggregate
// charges entirely, while overflowing metadata still emits a bounded
// fail-closed intent.
fn redirect_metadata_exceeds_local_limits(redirects: &[IrRedirect]) -> bool {
    let mut target_limits = RedirectEvidenceLimits::new();
    let mut variable_limits = RedirectEvidenceLimits::new();
    let mut variables_seen: HashSet<String> = HashSet::new();
    for redirect in redirects {
        let target_len = display_text_len(&redirect.target);
        if target_len > REDIRECT_TARGET_MAX_BYTES {
            return true;
        }
        let Some(copy_bytes) = target_limits.reserve_local(target_len) else {
            return true;
        };
        target_limits.commit_local(copy_bytes);
        if word_variables_exceed_local_limits(
            &redirect.target,
            &mut variables_seen,
            &mut variable_limits,
        ) {
            return true;
        }
    }
    false
}

// Traverse a redirect word the same way `collect_word_effects` does, charging
// deduplicated variable names against only the local variable limits.
fn word_variables_exceed_local_limits(
    word: &IrWord,
    variables_seen: &mut HashSet<String>,
    limits: &mut RedirectEvidenceLimits,
) -> bool {
    word.parts
        .iter()
        .any(|part| part_variables_exceed_local_limits(part, variables_seen, limits))
}

fn part_variables_exceed_local_limits(
    part: &IrWordPart,
    variables_seen: &mut HashSet<String>,
    limits: &mut RedirectEvidenceLimits,
) -> bool {
    match part {
        IrWordPart::Variable(variable) => {
            let name = variable.name.as_str();
            if !variables_seen.contains(name) {
                let Some(copy_bytes) = limits.reserve_local(name.len()) else {
                    return true;
                };
                limits.commit_local(copy_bytes);
                variables_seen.insert(variable.name.clone());
            }
            variable.modifier.as_ref().is_some_and(|modifier| {
                modifier
                    .parts()
                    .iter()
                    .any(|inner| part_variables_exceed_local_limits(inner, variables_seen, limits))
            })
        }
        IrWordPart::Arithmetic(expr) => {
            for name in abalone_syntax::ir::arithmetic_expression_variables(expr) {
                if !variables_seen.contains(&name) {
                    let Some(copy_bytes) = limits.reserve_local(name.len()) else {
                        return true;
                    };
                    limits.commit_local(copy_bytes);
                    variables_seen.insert(name);
                }
            }
            false
        }
        IrWordPart::DoubleQuoted(parts) => parts
            .iter()
            .any(|inner| part_variables_exceed_local_limits(inner, variables_seen, limits)),
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::CommandSub(_)
        | IrWordPart::ProcessSub { .. } => false,
    }
}

// Render a redirect target within the evidence budget. An oversized target is
// reduced to a small classification prefix (enough for `/dev/tcp`/`/dev/udp`
// detection) and marked truncated so evidence storage can replace it with a
// bounded unresolved marker instead of retaining the full string.
fn bounded_redirect_target(word: &IrWord) -> (String, bool) {
    if display_text_len(word) > REDIRECT_TARGET_MAX_BYTES {
        let (prefix, _) = display_text_bounded(word, REDIRECT_TARGET_CLASSIFY_PREFIX_BYTES);
        (prefix, true)
    } else {
        display_text_bounded(word, REDIRECT_TARGET_MAX_BYTES)
    }
}

// Second redirect-evidence phase: effectful targets have already claimed their
// local/aggregate budget, so deferred metadata (variable names and effect-free
// targets) is selected in source order against both local caps and the shared
// aggregate budget. Failed entries consume neither, allowing later entries
// that fit to be reconsidered.
fn finish_redirect_evidence(
    redirects: &[IrRedirect],
    dialect: ShellDialect,
    split_effect_free: bool,
    primary: &mut RedirectGroup,
    effectful: &mut RedirectGroup,
) {
    for (index, r) in redirects.iter().enumerate() {
        let is_effect_free = redirect_is_effect_free_ir(r, dialect);
        let group: &mut RedirectGroup = if split_effect_free {
            if is_effect_free {
                primary
            } else {
                effectful
            }
        } else {
            primary
        };
        group.collect_word_effects(&r.target);
        if is_effect_free {
            let (target, target_truncated) = bounded_redirect_target(&r.target);
            let lowered = lower_redirect_with_target(r, dialect, target);
            group.record_metadata(index, lowered, target_truncated);
        }
    }
}

pub fn lower_to_intent(program: &IrProgram, dialect: ShellDialect) -> IntentProgram {
    lower_to_intent_with_hints(program, dialect, IntentHints::default())
}

/// Lower a Layer 1 syntax [`IrProgram`] into a Layer 2 [`IntentProgram`] using
/// explicit environment flavor hints.
pub fn lower_to_intent_with_hints(
    program: &IrProgram,
    dialect: ShellDialect,
    hints: IntentHints,
) -> IntentProgram {
    let complexity = super::complexity::collect_shell_complexity(program);
    let _docker_port_budget = crate::network::docker_port_budget_guard();
    let _synthesis_budget = crate::budget::synthesis_budget_guard();
    let mut ctx = LowerCtx::new(dialect, hints);
    ctx.lower_program(program, false, false, false, false);
    let canonical = ctx.canonical.into_graph();
    IntentProgram {
        dialect: ctx.dialect,
        hints: ctx.hints,
        complexity,
        intents: ctx.intents,
        delegated_paths: ctx.delegated_paths,
        has_pipes: ctx.has_pipes,
        has_conditionals: ctx.has_conditionals,
        has_subshells: ctx.has_subshells,
        has_background: ctx.has_background,
        canonical,
        network_requests: ctx.network_requests,
        history: None,
    }
}

pub(super) struct LowerCtx {
    dialect: ShellDialect,
    hints: IntentHints,
    intents: Vec<CommandIntent>,
    // Parallel to `intents`: the nested-substitution lowering depth at which
    // each intent was produced. Handler-program commands are lowered at the
    // trap's depth while substitution commands are lowered one level deeper.
    intent_substitution_depths: Vec<usize>,
    delegated_paths: Vec<Option<String>>,
    substitution_depth: usize,
    // Pre-reserved effectful redirect targets (keyed by IR address) collected
    // across sibling nested substitutions of an enclosing redirect target.
    reserved_effectful_targets: HashMap<usize, EffectfulReservation>,
    redirect_target_prescan_active: bool,
    has_pipes: bool,
    has_conditionals: bool,
    has_subshells: bool,
    has_background: bool,
    ssh_remote_depth: usize,
    shell_exec_depth: usize,
    canonical: CanonicalBuilder,
    canonical_parent: Option<OccurrenceId>,
    canonical_streams: HashMap<OccurrenceId, CanonicalStreams>,
    canonical_command_indices: HashSet<usize>,
    pending_command_occurrences: Vec<OccurrenceId>,
    pending_descriptor_unknown: HashSet<OccurrenceId>,
    pending_pipeline_fds: HashSet<u32>,
    pre_recorded_trap_redirects: HashMap<OccurrenceId, bool>,
    network_requests: Vec<NetworkRequestOccurrence>,
    redirect_process_endpoints: HashMap<usize, (EndpointId, bool)>,
    redirect_target_process_redirect: Option<usize>,
    redirect_target_substitution_depth: usize,
    redirect_process_placeholders: HashMap<usize, EndpointId>,
}

impl LowerCtx {
    fn new(dialect: ShellDialect, hints: IntentHints) -> Self {
        Self {
            dialect,
            hints,
            intents: Vec::new(),
            intent_substitution_depths: Vec::new(),
            delegated_paths: Vec::new(),
            substitution_depth: 0,
            reserved_effectful_targets: HashMap::new(),
            redirect_target_prescan_active: false,
            has_pipes: false,
            has_conditionals: false,
            has_subshells: false,
            has_background: false,
            ssh_remote_depth: 0,
            shell_exec_depth: 0,
            canonical: CanonicalBuilder::new(),
            canonical_parent: None,
            canonical_streams: HashMap::new(),
            canonical_command_indices: HashSet::new(),
            pending_command_occurrences: Vec::new(),
            pending_descriptor_unknown: HashSet::new(),
            pending_pipeline_fds: HashSet::new(),
            pre_recorded_trap_redirects: HashMap::new(),
            network_requests: Vec::new(),
            redirect_process_endpoints: HashMap::new(),
            redirect_target_process_redirect: None,
            redirect_target_substitution_depth: 0,
            redirect_process_placeholders: HashMap::new(),
        }
    }

    fn push_intent(&mut self, intent: CommandIntent) {
        self.push_intent_with_path(intent, None);
    }

    fn push_intent_with_path(&mut self, intent: CommandIntent, delegated_path: Option<String>) {
        self.intent_substitution_depths
            .push(self.substitution_depth);
        self.delegated_paths.push(delegated_path);
        self.intents.push(intent);
    }

    fn canonical_begin_occurrence(
        &mut self,
        kind: CanonicalOccurrenceKind,
    ) -> Option<OccurrenceId> {
        let remote = self.ssh_remote_depth > 0;
        let parent = self.canonical_parent;
        let occurrence = self.canonical.add_occurrence(parent, kind, remote)?;
        let stdin = self.canonical.add_endpoint(
            CanonicalEndpointKind::Stream,
            Some(occurrence),
            "0",
            false,
        )?;
        let stdout = self.canonical.add_endpoint(
            CanonicalEndpointKind::Stream,
            Some(occurrence),
            "1",
            false,
        )?;
        let stderr = self.canonical.add_endpoint(
            CanonicalEndpointKind::Stream,
            Some(occurrence),
            "2",
            false,
        )?;
        let mut fds = HashMap::new();
        fds.insert(0, stdin);
        fds.insert(1, stdout);
        fds.insert(2, stderr);
        let mut bindings = HashMap::new();
        bindings.insert(0, Some(stdin));
        bindings.insert(1, Some(stdout));
        bindings.insert(2, Some(stderr));
        let explicit_bindings = std::mem::take(&mut self.pending_pipeline_fds);
        let mut input_bindings = HashSet::new();
        let mut output_bindings = HashSet::new();
        let mut readwrite_bindings = HashSet::new();
        for fd in 0..=2 {
            match self.canonical_inherited_standard_direction(parent, fd) {
                Some(true) => {
                    input_bindings.insert(fd);
                }
                Some(false) if fd == 0 => {
                    output_bindings.insert(fd);
                }
                _ => {}
            }
            if self.canonical_inherited_standard_readwrite(parent, fd) {
                readwrite_bindings.insert(fd);
            }
        }
        if explicit_bindings.contains(&0) {
            input_bindings.insert(0);
            output_bindings.remove(&0);
            readwrite_bindings.remove(&0);
        }
        if explicit_bindings.contains(&1) {
            input_bindings.remove(&1);
            output_bindings.remove(&1);
            readwrite_bindings.remove(&1);
        }
        self.canonical_streams.insert(
            occurrence,
            CanonicalStreams {
                stdin,
                stdout,
                stderr,
                fds,
                bindings,
                explicit_bindings,
                rebound_slots: HashMap::new(),
                input_bindings,
                output_bindings,
                readwrite_bindings,
                pipeline_stderr_overridden: None,
                stream_routes: HashMap::new(),
                deferred_descriptor_sources: HashMap::new(),
                active_redirect_edges: HashMap::new(),
                command_fds: HashMap::new(),
                pipeline_first: true,
                pipeline_last: true,
            },
        );
        Some(occurrence)
    }

    fn canonical_ensure_command_endpoint(
        &mut self,
        occurrence: OccurrenceId,
        streams: &mut CanonicalStreams,
        fd: u32,
    ) -> Option<EndpointId> {
        if let Some(&endpoint) = streams.command_fds.get(&fd) {
            return Some(endpoint);
        }
        let value = fd.to_string();
        let endpoint = self.canonical.add_endpoint(
            CanonicalEndpointKind::Stream,
            Some(occurrence),
            &value,
            false,
        )?;
        streams.command_fds.insert(fd, endpoint);
        Some(endpoint)
    }

    fn canonical_ensure_fd_endpoint(
        &mut self,
        occurrence: OccurrenceId,
        streams: &mut CanonicalStreams,
        fd: u32,
    ) -> Option<EndpointId> {
        if let Some(&endpoint) = streams.fds.get(&fd) {
            return Some(endpoint);
        }
        let value = fd.to_string();
        let endpoint = self.canonical.add_endpoint(
            CanonicalEndpointKind::Stream,
            Some(occurrence),
            &value,
            false,
        )?;
        streams.fds.insert(fd, endpoint);
        streams.bindings.entry(fd).or_insert(Some(endpoint));
        Some(endpoint)
    }

    #[allow(clippy::too_many_arguments)]
    fn canonical_add_edge(
        &mut self,
        _occurrence: OccurrenceId,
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
        self.canonical.add_edge(
            operation, source, target, provenance, mode, append, certainty, unresolved, remote,
        )
    }

    fn canonical_weaken_active_redirect_edges(
        &mut self,
        streams: &mut CanonicalStreams,
        fds: &[u32],
    ) {
        let mut edge_ids = Vec::new();
        for fd in fds {
            if let Some(edges) = streams.active_redirect_edges.get(fd) {
                edge_ids.extend(edges.iter().copied());
            }
        }
        if !edge_ids.is_empty() {
            self.canonical.weaken_edges(&edge_ids);
        }
    }

    fn canonical_set_active_redirect_edges(
        streams: &mut CanonicalStreams,
        fds: &[u32],
        edge_ids: &[Option<usize>],
    ) {
        let ids: Vec<usize> = edge_ids.iter().flatten().copied().collect();
        for fd in fds {
            streams.active_redirect_edges.insert(*fd, ids.clone());
        }
    }

    fn canonical_set_pipeline_exposure(
        &mut self,
        occurrence: OccurrenceId,
        first: bool,
        last: bool,
    ) {
        if let Some(streams) = self.canonical_streams.get_mut(&occurrence) {
            streams.pipeline_first = first;
            streams.pipeline_last = last;
        }
    }

    fn canonical_apply_pipeline_both(
        &mut self,
        occurrence: OccurrenceId,
        stored: &mut CanonicalStreams,
    ) {
        if stored.pipeline_stderr_overridden.is_none() {
            stored.pipeline_stderr_overridden =
                Some(stored.bindings.get(&2).copied().flatten() != Some(stored.stderr));
        }
        let stdout_binding = stored.bindings.get(&1).copied().flatten();
        let stdout_route = stored.stream_routes.get(&1).copied();
        let external_stdout = stdout_binding.is_some_and(|endpoint| {
            self.canonical
                .graph()
                .endpoints()
                .get(endpoint)
                .and_then(|endpoint| endpoint.owner)
                != Some(occurrence)
        });
        stored.bindings.insert(2, stdout_binding);
        stored.explicit_bindings.insert(2);
        stored.input_bindings.remove(&2);
        stored.output_bindings.remove(&2);
        stored.readwrite_bindings.remove(&2);
        stored.rebound_slots.remove(&2);
        stored.deferred_descriptor_sources.remove(&2);
        if let Some(route) = stdout_route {
            stored.stream_routes.insert(2, route);
        } else {
            stored.stream_routes.remove(&2);
        }
        if external_stdout {
            if let std::collections::hash_map::Entry::Vacant(entry) = stored.rebound_slots.entry(2)
            {
                if let Some(slot) = self.canonical.add_endpoint(
                    CanonicalEndpointKind::Stream,
                    Some(occurrence),
                    "2",
                    false,
                ) {
                    entry.insert(slot);
                }
            }
        } else {
            stored.rebound_slots.remove(&2);
        }
    }

    fn canonical_scope_blocks_inheritance(kind: CanonicalOccurrenceKind) -> bool {
        matches!(
            kind,
            CanonicalOccurrenceKind::Trap
                | CanonicalOccurrenceKind::Function
                | CanonicalOccurrenceKind::Substitution
        )
    }

    fn canonical_ancestor_nonstandard_inputs(
        &self,
        occurrence: OccurrenceId,
    ) -> Vec<(u32, EndpointId, bool)> {
        let mut current = self
            .canonical
            .graph()
            .occurrences()
            .get(occurrence)
            .and_then(|occurrence| occurrence.parent);
        let mut seen = HashSet::new();
        let mut inputs = Vec::new();
        let mut depth = 0usize;
        while let Some(id) = current {
            let Some(scope) = self.canonical.graph().occurrences().get(id) else {
                break;
            };
            if Self::canonical_scope_blocks_inheritance(scope.kind) {
                break;
            }
            if let Some(streams) = self.canonical_streams.get(&id) {
                // Walk a fixed descriptor range instead of collecting and
                // sorting every ancestor descriptor per child group.
                for fd in 3..=MAX_INHERITED_FD {
                    if seen.contains(&fd) {
                        continue;
                    }
                    if streams.explicit_bindings.contains(&fd)
                        || streams.input_bindings.contains(&fd)
                        || streams.output_bindings.contains(&fd)
                    {
                        seen.insert(fd);
                        if streams.input_bindings.contains(&fd) {
                            if let Some(Some(binding)) = streams.bindings.get(&fd).copied() {
                                inputs.push((
                                    fd,
                                    binding,
                                    streams.readwrite_bindings.contains(&fd),
                                ));
                            }
                        }
                    }
                }
            }
            current = scope.parent;
            depth += 1;
            if depth > self.canonical.graph().occurrences().len() {
                break;
            }
        }
        inputs
    }

    fn canonical_inherited_standard_readwrite(
        &self,
        occurrence: Option<OccurrenceId>,
        fd: u32,
    ) -> bool {
        let mut current = occurrence;
        let mut depth = 0usize;
        while let Some(id) = current {
            let Some(scope) = self.canonical.graph().occurrences().get(id) else {
                break;
            };
            if Self::canonical_scope_blocks_inheritance(scope.kind) {
                break;
            }
            if let Some(streams) = self.canonical_streams.get(&id) {
                if streams.input_bindings.contains(&fd)
                    || streams.output_bindings.contains(&fd)
                    || streams.explicit_bindings.contains(&fd)
                {
                    return streams.readwrite_bindings.contains(&fd);
                }
            }
            current = scope.parent;
            depth += 1;
            if depth > self.canonical.graph().occurrences().len() {
                break;
            }
        }
        false
    }

    fn canonical_inherited_fd_readwrite(&self, occurrence: Option<OccurrenceId>, fd: u32) -> bool {
        let mut current = occurrence;
        let mut depth = 0usize;
        while let Some(id) = current {
            let Some(scope) = self.canonical.graph().occurrences().get(id) else {
                break;
            };
            if Self::canonical_scope_blocks_inheritance(scope.kind) {
                break;
            }
            if let Some(streams) = self.canonical_streams.get(&id) {
                if streams.input_bindings.contains(&fd)
                    || streams.output_bindings.contains(&fd)
                    || streams.readwrite_bindings.contains(&fd)
                    || streams.explicit_bindings.contains(&fd)
                {
                    return streams.readwrite_bindings.contains(&fd);
                }
            }
            current = scope.parent;
            depth += 1;
            if depth > self.canonical.graph().occurrences().len() {
                break;
            }
        }
        false
    }

    fn canonical_inherited_standard_direction(
        &self,
        occurrence: Option<OccurrenceId>,
        fd: u32,
    ) -> Option<bool> {
        let mut current = occurrence;
        let mut depth = 0usize;
        while let Some(id) = current {
            let Some(scope) = self.canonical.graph().occurrences().get(id) else {
                break;
            };
            if Self::canonical_scope_blocks_inheritance(scope.kind) {
                break;
            }
            if let Some(streams) = self.canonical_streams.get(&id) {
                if streams.input_bindings.contains(&fd) {
                    return Some(true);
                }
                if streams.output_bindings.contains(&fd) {
                    return Some(false);
                }
                if streams.explicit_bindings.contains(&fd) {
                    return Some(Self::canonical_stream_fd_input(streams, fd));
                }
            }
            current = scope.parent;
            depth += 1;
            if depth > self.canonical.graph().occurrences().len() {
                break;
            }
        }
        None
    }

    fn canonical_enclosing_binding(
        &self,
        occurrence: OccurrenceId,
        source_fd: u32,
    ) -> Option<Option<EndpointId>> {
        let mut current = self
            .canonical
            .graph()
            .occurrences()
            .get(occurrence)
            .and_then(|occurrence| occurrence.parent);
        let mut depth = 0usize;
        while let Some(id) = current {
            if let Some(scope) = self.canonical.graph().occurrences().get(id) {
                if Self::canonical_scope_blocks_inheritance(scope.kind) {
                    break;
                }
                if let Some(streams) = self.canonical_streams.get(&id) {
                    if streams.explicit_bindings.contains(&source_fd) {
                        return Some(streams.bindings.get(&source_fd).copied().unwrap_or(None));
                    }
                }
            }
            current = self
                .canonical
                .graph()
                .occurrences()
                .get(id)
                .and_then(|occurrence| occurrence.parent);
            depth += 1;
            if depth > self.canonical.graph().occurrences().len() {
                break;
            }
        }
        None
    }

    fn canonical_enclosing_stream_route(
        &self,
        occurrence: OccurrenceId,
        source_fd: u32,
    ) -> Option<EndpointId> {
        let mut current = self
            .canonical
            .graph()
            .occurrences()
            .get(occurrence)
            .and_then(|occurrence| occurrence.parent);
        let mut depth = 0usize;
        while let Some(id) = current {
            if let Some(scope) = self.canonical.graph().occurrences().get(id) {
                if Self::canonical_scope_blocks_inheritance(scope.kind) {
                    break;
                }
                if let Some(streams) = self.canonical_streams.get(&id) {
                    if let Some(route) = streams.stream_routes.get(&source_fd) {
                        return Some(*route);
                    }
                    if streams.explicit_bindings.contains(&source_fd) {
                        return None;
                    }
                }
            }
            current = self
                .canonical
                .graph()
                .occurrences()
                .get(id)
                .and_then(|occurrence| occurrence.parent);
            depth += 1;
            if depth > self.canonical.graph().occurrences().len() {
                break;
            }
        }
        None
    }

    fn canonical_record_redirects(
        &mut self,
        occurrence: OccurrenceId,
        redirects: &[IrRedirect],
        dialect: ShellDialect,
        remote: bool,
    ) -> bool {
        let Some(mut streams) = self.canonical_streams.get(&occurrence).cloned() else {
            return false;
        };
        let group_boundary = self
            .canonical
            .graph()
            .occurrences()
            .get(occurrence)
            .is_some_and(|occurrence| occurrence.kind != CanonicalOccurrenceKind::Command);
        let mut unresolved_descriptor = false;
        for redirect in redirects {
            let target_dynamic = !redirect.target.is_fully_static();
            let (bounded_target, bounded_truncated) = bounded_redirect_target(&redirect.target);
            let effective = lower_redirect_with_target(redirect, dialect, bounded_target.clone());
            let target_truncated =
                bounded_truncated || bounded_target.len() > CANONICAL_REDIRECT_TARGET_MAX_BYTES;
            let raw_target = if target_truncated {
                TRUNCATED_REDIRECT_TARGET.to_string()
            } else {
                bounded_target
            };
            let is_network = !effective.network_operations.is_empty();
            let redirect_key = redirect as *const IrRedirect as usize;
            let process_substitution =
                redirect_process_substitution(redirect).and_then(|is_output| {
                    if let Some(endpoint) = self.redirect_process_endpoints.remove(&redirect_key) {
                        return Some(endpoint);
                    }
                    let kind = if is_output {
                        CanonicalEndpointKind::ProcessSubstitutionOutput
                    } else {
                        CanonicalEndpointKind::ProcessSubstitutionInput
                    };
                    let endpoint =
                        self.canonical
                            .add_endpoint(kind, Some(occurrence), &raw_target, false)?;
                    self.redirect_process_placeholders
                        .insert(redirect_key, endpoint);
                    Some((endpoint, is_output))
                });
            let file_target_unresolved = canonical_file_target_unresolved(&raw_target);
            let network_target_unresolved = canonical_network_target_unresolved(&raw_target)
                || dev_network_target_unresolved(&raw_target, &effective.network_operations);
            let operator = canonical_redirect_operator(redirect, &raw_target);
            let Some(provenance) =
                self.canonical
                    .add_provenance(occurrence, &operator, &raw_target, remote)
            else {
                continue;
            };
            let target_unresolved = if is_network {
                target_truncated || network_target_unresolved
            } else {
                target_truncated || file_target_unresolved
            };
            let target_certainty = if target_unresolved {
                CanonicalCertainty::Unresolved
            } else {
                CanonicalCertainty::Known
            };
            match effective.kind {
                RedirectKind::Stdin => {
                    let target_fd = redirect.fd.unwrap_or(0);
                    let Some(mut stream_ep) =
                        self.canonical_ensure_fd_endpoint(occurrence, &mut streams, target_fd)
                    else {
                        continue;
                    };
                    self.canonical_weaken_active_redirect_edges(&mut streams, &[target_fd]);
                    streams.stream_routes.remove(&target_fd);
                    let mut route_binding = None;
                    if group_boundary {
                        let value = target_fd.to_string();
                        let Some(route) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::Stream,
                            Some(occurrence),
                            &value,
                            false,
                        ) else {
                            continue;
                        };
                        streams.stream_routes.insert(target_fd, route);
                        stream_ep = route;
                        route_binding = Some(route);
                        if target_fd <= 2 {
                            if let Some(slot) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Stream,
                                Some(occurrence),
                                &value,
                                false,
                            ) {
                                streams.rebound_slots.insert(target_fd, slot);
                            }
                        }
                    }
                    let process_input = process_substitution
                        .filter(|(_, is_output)| !*is_output)
                        .map(|(endpoint, _)| endpoint);
                    let (source_ep, operation, mode, edge_certainty, edge_unresolved) =
                        if let Some(source_ep) = process_input {
                            (
                                source_ep,
                                CanonicalOperation::StreamTransfer,
                                CanonicalAccessMode::Transfer,
                                CanonicalCertainty::Known,
                                false,
                            )
                        } else {
                            let Some(source_ep) = self.canonical.add_endpoint(
                                if is_network {
                                    CanonicalEndpointKind::Network
                                } else {
                                    CanonicalEndpointKind::File
                                },
                                Some(occurrence),
                                &raw_target,
                                target_unresolved,
                            ) else {
                                continue;
                            };
                            let (operation, mode) = if is_network {
                                (
                                    CanonicalOperation::StreamTransfer,
                                    CanonicalAccessMode::Transfer,
                                )
                            } else {
                                (CanonicalOperation::Read, CanonicalAccessMode::Read)
                            };
                            (
                                source_ep,
                                operation,
                                mode,
                                target_certainty,
                                target_unresolved,
                            )
                        };
                    let edge = self.canonical_add_edge(
                        occurrence,
                        operation,
                        source_ep,
                        stream_ep,
                        provenance,
                        mode,
                        false,
                        edge_certainty,
                        edge_unresolved,
                        remote,
                    );
                    Self::canonical_set_active_redirect_edges(&mut streams, &[target_fd], &[edge]);
                    streams.deferred_descriptor_sources.remove(&target_fd);
                    streams.rebound_slots.remove(&target_fd);
                    streams.input_bindings.remove(&target_fd);
                    streams.readwrite_bindings.remove(&target_fd);
                    streams.explicit_bindings.insert(target_fd);
                    streams.input_bindings.insert(target_fd);
                    streams
                        .bindings
                        .insert(target_fd, Some(route_binding.unwrap_or(source_ep)));
                }
                RedirectKind::StdoutTruncate
                | RedirectKind::StdoutAppend
                | RedirectKind::StdoutClobber => {
                    let target_fd = redirect.fd.unwrap_or(1);
                    let append = effective.kind == RedirectKind::StdoutAppend;
                    let mode = match effective.kind {
                        RedirectKind::StdoutAppend => CanonicalAccessMode::Append,
                        RedirectKind::StdoutClobber => CanonicalAccessMode::Clobber,
                        _ => CanonicalAccessMode::Write,
                    };
                    let Some(mut stream_ep) =
                        self.canonical_ensure_fd_endpoint(occurrence, &mut streams, target_fd)
                    else {
                        continue;
                    };
                    self.canonical_weaken_active_redirect_edges(&mut streams, &[target_fd]);
                    streams.stream_routes.remove(&target_fd);
                    let mut route_binding = None;
                    if group_boundary {
                        let value = target_fd.to_string();
                        let Some(route) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::Stream,
                            Some(occurrence),
                            &value,
                            false,
                        ) else {
                            continue;
                        };
                        streams.stream_routes.insert(target_fd, route);
                        stream_ep = route;
                        route_binding = Some(route);
                        if target_fd <= 2 {
                            if let Some(slot) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Stream,
                                Some(occurrence),
                                &value,
                                false,
                            ) {
                                streams.rebound_slots.insert(target_fd, slot);
                            }
                        }
                    }
                    let process_output = process_substitution
                        .filter(|(_, is_output)| *is_output)
                        .map(|(endpoint, _)| endpoint);
                    let (
                        target_ep,
                        operation,
                        edge_mode,
                        edge_append,
                        edge_certainty,
                        edge_unresolved,
                    ) = if let Some(target_ep) = process_output {
                        (
                            target_ep,
                            CanonicalOperation::StreamTransfer,
                            CanonicalAccessMode::Transfer,
                            false,
                            CanonicalCertainty::Known,
                            false,
                        )
                    } else {
                        let Some(target_ep) = self.canonical.add_endpoint(
                            if is_network {
                                CanonicalEndpointKind::Network
                            } else {
                                CanonicalEndpointKind::File
                            },
                            Some(occurrence),
                            &raw_target,
                            target_unresolved,
                        ) else {
                            continue;
                        };
                        let (operation, edge_mode) = if is_network {
                            (
                                CanonicalOperation::StreamTransfer,
                                CanonicalAccessMode::Transfer,
                            )
                        } else {
                            (CanonicalOperation::Write, mode)
                        };
                        (
                            target_ep,
                            operation,
                            edge_mode,
                            if is_network { false } else { append },
                            target_certainty,
                            target_unresolved,
                        )
                    };
                    let edge = self.canonical_add_edge(
                        occurrence,
                        operation,
                        stream_ep,
                        target_ep,
                        provenance,
                        edge_mode,
                        edge_append,
                        edge_certainty,
                        edge_unresolved,
                        remote,
                    );
                    Self::canonical_set_active_redirect_edges(&mut streams, &[target_fd], &[edge]);
                    streams.deferred_descriptor_sources.remove(&target_fd);
                    streams.rebound_slots.remove(&target_fd);
                    streams.input_bindings.remove(&target_fd);
                    streams.readwrite_bindings.remove(&target_fd);
                    streams.explicit_bindings.insert(target_fd);
                    streams
                        .bindings
                        .insert(target_fd, Some(route_binding.unwrap_or(target_ep)));
                }
                RedirectKind::StdoutStderrTruncate | RedirectKind::StdoutStderrAppend => {
                    let append = effective.kind == RedirectKind::StdoutStderrAppend;
                    let mode = if append {
                        CanonicalAccessMode::Append
                    } else {
                        CanonicalAccessMode::Clobber
                    };
                    let Some(combined) = self.canonical.add_endpoint(
                        CanonicalEndpointKind::Stream,
                        Some(occurrence),
                        "1&2",
                        false,
                    ) else {
                        continue;
                    };
                    self.canonical_weaken_active_redirect_edges(&mut streams, &[1, 2]);
                    streams.stream_routes.remove(&1);
                    streams.stream_routes.remove(&2);
                    let mut route_one = None;
                    let mut route_two = None;
                    if group_boundary {
                        for (slot, fd) in [(&mut route_one, 1u32), (&mut route_two, 2u32)] {
                            let value = fd.to_string();
                            let Some(route) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Stream,
                                Some(occurrence),
                                &value,
                                false,
                            ) else {
                                continue;
                            };
                            streams.stream_routes.insert(fd, route);
                            if let Some(rebound) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Stream,
                                Some(occurrence),
                                &value,
                                false,
                            ) {
                                streams.rebound_slots.insert(fd, rebound);
                            }
                            *slot = Some(route);
                        }
                        for source in [route_one, route_two].into_iter().flatten() {
                            let _ = self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::StreamTransfer,
                                source,
                                combined,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                CanonicalCertainty::Known,
                                false,
                                remote,
                            );
                        }
                    } else {
                        for source in [streams.stdout, streams.stderr] {
                            let _ = self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::StreamTransfer,
                                source,
                                combined,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                CanonicalCertainty::Known,
                                false,
                                remote,
                            );
                        }
                    }
                    let process_output = process_substitution
                        .filter(|(_, is_output)| *is_output)
                        .map(|(endpoint, _)| endpoint);
                    let (
                        target_ep,
                        operation,
                        edge_mode,
                        edge_append,
                        edge_certainty,
                        edge_unresolved,
                    ) = if let Some(target_ep) = process_output {
                        (
                            target_ep,
                            CanonicalOperation::StreamTransfer,
                            CanonicalAccessMode::Transfer,
                            false,
                            CanonicalCertainty::Known,
                            false,
                        )
                    } else {
                        let Some(target_ep) = self.canonical.add_endpoint(
                            if is_network {
                                CanonicalEndpointKind::Network
                            } else {
                                CanonicalEndpointKind::File
                            },
                            Some(occurrence),
                            &raw_target,
                            target_unresolved,
                        ) else {
                            continue;
                        };
                        let (operation, edge_mode) = if is_network {
                            (
                                CanonicalOperation::StreamTransfer,
                                CanonicalAccessMode::Transfer,
                            )
                        } else {
                            (CanonicalOperation::Write, mode)
                        };
                        (
                            target_ep,
                            operation,
                            edge_mode,
                            if is_network { false } else { append },
                            target_certainty,
                            target_unresolved,
                        )
                    };
                    let edge = self.canonical_add_edge(
                        occurrence,
                        operation,
                        combined,
                        target_ep,
                        provenance,
                        edge_mode,
                        edge_append,
                        edge_certainty,
                        edge_unresolved,
                        remote,
                    );
                    Self::canonical_set_active_redirect_edges(&mut streams, &[1, 2], &[edge]);
                    streams.deferred_descriptor_sources.remove(&1);
                    streams.deferred_descriptor_sources.remove(&2);
                    streams.rebound_slots.remove(&1);
                    streams.rebound_slots.remove(&2);
                    streams.input_bindings.remove(&1);
                    streams.input_bindings.remove(&2);
                    streams.readwrite_bindings.remove(&1);
                    streams.readwrite_bindings.remove(&2);
                    streams.explicit_bindings.insert(1);
                    streams.explicit_bindings.insert(2);
                    streams
                        .bindings
                        .insert(1, Some(route_one.unwrap_or(target_ep)));
                    streams
                        .bindings
                        .insert(2, Some(route_two.unwrap_or(target_ep)));
                }
                RedirectKind::ReadWrite => {
                    let target_fd = redirect.fd.unwrap_or(0);
                    let Some(mut stream_ep) =
                        self.canonical_ensure_fd_endpoint(occurrence, &mut streams, target_fd)
                    else {
                        continue;
                    };
                    self.canonical_weaken_active_redirect_edges(&mut streams, &[target_fd]);
                    streams.stream_routes.remove(&target_fd);
                    let mut route_binding = None;
                    if group_boundary {
                        let value = target_fd.to_string();
                        let Some(route) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::Stream,
                            Some(occurrence),
                            &value,
                            false,
                        ) else {
                            continue;
                        };
                        streams.stream_routes.insert(target_fd, route);
                        stream_ep = route;
                        route_binding = Some(route);
                        if target_fd <= 2 {
                            if let Some(slot) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Stream,
                                Some(occurrence),
                                &value,
                                false,
                            ) {
                                streams.rebound_slots.insert(target_fd, slot);
                            }
                        }
                    }
                    let (target_ep, process_target) =
                        if let Some((endpoint, is_output)) = process_substitution {
                            (endpoint, Some(is_output))
                        } else {
                            let Some(endpoint) = self.canonical.add_endpoint(
                                if is_network {
                                    CanonicalEndpointKind::Network
                                } else {
                                    CanonicalEndpointKind::File
                                },
                                Some(occurrence),
                                &raw_target,
                                target_unresolved,
                            ) else {
                                continue;
                            };
                            (endpoint, None)
                        };
                    let (first_edge, second_edge) = if let Some(is_output) = process_target {
                        // A process-substitution descriptor is one typed pipe
                        // direction. Keep the supported route known and expose
                        // the reverse direction as possible rather than
                        // inventing a file target for `<(...)`/`>(...)`.
                        let (known_source, known_target, reverse_source, reverse_target) =
                            if is_output {
                                (stream_ep, target_ep, target_ep, stream_ep)
                            } else {
                                (target_ep, stream_ep, stream_ep, target_ep)
                            };
                        let known = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::StreamTransfer,
                            known_source,
                            known_target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            CanonicalCertainty::Known,
                            false,
                            remote,
                        );
                        let reverse = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::StreamTransfer,
                            reverse_source,
                            reverse_target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            CanonicalCertainty::Possible,
                            false,
                            remote,
                        );
                        (known, reverse)
                    } else if is_network {
                        (
                            self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::StreamTransfer,
                                target_ep,
                                stream_ep,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                target_certainty,
                                target_unresolved,
                                remote,
                            ),
                            self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::StreamTransfer,
                                stream_ep,
                                target_ep,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                target_certainty,
                                target_unresolved,
                                remote,
                            ),
                        )
                    } else {
                        (
                            self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::Read,
                                target_ep,
                                stream_ep,
                                provenance,
                                CanonicalAccessMode::ReadWrite,
                                false,
                                target_certainty,
                                target_unresolved,
                                remote,
                            ),
                            self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::Write,
                                stream_ep,
                                target_ep,
                                provenance,
                                CanonicalAccessMode::ReadWrite,
                                false,
                                target_certainty,
                                target_unresolved,
                                remote,
                            ),
                        )
                    };
                    Self::canonical_set_active_redirect_edges(
                        &mut streams,
                        &[target_fd],
                        &[first_edge, second_edge],
                    );
                    streams.deferred_descriptor_sources.remove(&target_fd);
                    streams.rebound_slots.remove(&target_fd);
                    // Read-write descriptors keep both capabilities; group
                    // connectors emit both directions for the route.
                    streams.input_bindings.insert(target_fd);
                    streams.readwrite_bindings.insert(target_fd);
                    streams.explicit_bindings.insert(target_fd);
                    streams
                        .bindings
                        .insert(target_fd, Some(route_binding.unwrap_or(target_ep)));
                }
                RedirectKind::HereString | RedirectKind::HereDoc | RedirectKind::HereDocStrip => {
                    let target_fd = redirect.fd.unwrap_or(0);
                    let Some(mut stream_ep) =
                        self.canonical_ensure_fd_endpoint(occurrence, &mut streams, target_fd)
                    else {
                        continue;
                    };
                    self.canonical_weaken_active_redirect_edges(&mut streams, &[target_fd]);
                    streams.stream_routes.remove(&target_fd);
                    let mut route_binding = None;
                    if group_boundary {
                        let value = target_fd.to_string();
                        let Some(route) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::Stream,
                            Some(occurrence),
                            &value,
                            false,
                        ) else {
                            continue;
                        };
                        streams.stream_routes.insert(target_fd, route);
                        stream_ep = route;
                        route_binding = Some(route);
                        if target_fd <= 2 {
                            if let Some(slot) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Stream,
                                Some(occurrence),
                                &value,
                                false,
                            ) {
                                streams.rebound_slots.insert(target_fd, slot);
                            }
                        }
                    }
                    let kind = match effective.kind {
                        RedirectKind::HereString => CanonicalEndpointKind::HereString,
                        _ => CanonicalEndpointKind::HereDocument,
                    };
                    let body_dynamic = redirect.here_doc_expanding
                        && redirect
                            .here_doc_body
                            .as_deref()
                            .is_some_and(|body| body.contains('$') || body.contains('`'));
                    let unresolved = target_unresolved || body_dynamic;
                    let certainty = if unresolved {
                        CanonicalCertainty::Unresolved
                    } else {
                        CanonicalCertainty::Known
                    };
                    let Some(source_ep) = self.canonical.add_endpoint(
                        kind,
                        Some(occurrence),
                        &raw_target,
                        unresolved,
                    ) else {
                        continue;
                    };
                    let edge = self.canonical_add_edge(
                        occurrence,
                        CanonicalOperation::StreamTransfer,
                        source_ep,
                        stream_ep,
                        provenance,
                        CanonicalAccessMode::Transfer,
                        false,
                        certainty,
                        unresolved,
                        remote,
                    );
                    Self::canonical_set_active_redirect_edges(&mut streams, &[target_fd], &[edge]);
                    streams.deferred_descriptor_sources.remove(&target_fd);
                    streams.rebound_slots.remove(&target_fd);
                    streams.input_bindings.remove(&target_fd);
                    streams.readwrite_bindings.remove(&target_fd);
                    streams.explicit_bindings.insert(target_fd);
                    streams.input_bindings.insert(target_fd);
                    streams
                        .bindings
                        .insert(target_fd, Some(route_binding.unwrap_or(source_ep)));
                }
                RedirectKind::DupIn | RedirectKind::DupOut => {
                    let target_fd =
                        redirect
                            .fd
                            .unwrap_or(if effective.kind == RedirectKind::DupIn {
                                0
                            } else {
                                1
                            });
                    let operand = canonical_descriptor_operand(&raw_target, dialect);
                    let source_fd_for_binding = match operand {
                        Some(CanonicalDescriptorOperand::Duplicate(fd))
                        | Some(CanonicalDescriptorOperand::Move(fd)) => Some(fd),
                        _ => None,
                    };
                    let source_readwrite = source_fd_for_binding.is_some_and(|fd| {
                        streams.readwrite_bindings.contains(&fd)
                            || self.canonical_inherited_fd_readwrite(Some(occurrence), fd)
                    });
                    // Read the source binding before creating the target stream
                    // endpoint, which inserts a default binding for an absent
                    // target fd (notably self-duplication `3>&3`).
                    let source_binding_before = source_fd_for_binding.and_then(|fd| {
                        if streams.explicit_bindings.contains(&fd) {
                            streams.bindings.get(&fd).copied()
                        } else if let Some(inherited) =
                            self.canonical_enclosing_binding(occurrence, fd)
                        {
                            Some(inherited)
                        } else {
                            streams.bindings.get(&fd).copied()
                        }
                    });
                    let self_duplicate_existing = matches!(operand, Some(CanonicalDescriptorOperand::Duplicate(fd)) if fd == target_fd)
                        && matches!(source_binding_before, Some(Some(_)));
                    let Some(target_stream) =
                        self.canonical_ensure_fd_endpoint(occurrence, &mut streams, target_fd)
                    else {
                        continue;
                    };
                    // Replacing the target descriptor supersedes its active open
                    // route; ordinary self-duplication of an existing binding keeps
                    // that binding and its active opens intact. Modification edges
                    // themselves are historical and not registered as active opens.
                    if !self_duplicate_existing {
                        self.canonical_weaken_active_redirect_edges(&mut streams, &[target_fd]);
                    }
                    match operand {
                        Some(CanonicalDescriptorOperand::Close) => {
                            let Some(closed) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Closed,
                                Some(occurrence),
                                "",
                                false,
                            ) else {
                                continue;
                            };
                            let _ = self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::Modify,
                                target_stream,
                                closed,
                                provenance,
                                CanonicalAccessMode::Close,
                                false,
                                target_certainty,
                                target_unresolved,
                                remote,
                            );
                            streams.active_redirect_edges.remove(&target_fd);
                            streams.stream_routes.remove(&target_fd);
                            streams.deferred_descriptor_sources.remove(&target_fd);
                            streams.rebound_slots.remove(&target_fd);
                            streams.input_bindings.remove(&target_fd);
                            streams.readwrite_bindings.remove(&target_fd);
                            streams.explicit_bindings.insert(target_fd);
                            streams.bindings.insert(target_fd, None);
                        }
                        Some(
                            operand @ (CanonicalDescriptorOperand::Duplicate(_)
                            | CanonicalDescriptorOperand::Move(_)),
                        ) => {
                            let (source_fd, is_move) = match operand {
                                CanonicalDescriptorOperand::Duplicate(fd) => (fd, false),
                                CanonicalDescriptorOperand::Move(fd) => (fd, true),
                                CanonicalDescriptorOperand::Close => continue,
                            };
                            let inherited_route = match source_binding_before {
                                // A locally explicit source binding shadows any
                                // enclosing route; only an absent local binding
                                // may resolve against ancestors.
                                Some(Some(_)) => streams.stream_routes.get(&source_fd).copied(),
                                None => {
                                    self.canonical_enclosing_stream_route(occurrence, source_fd)
                                }
                                Some(None) => None,
                            };
                            let (source_ep, unresolved, certainty, target_binding) =
                                match source_binding_before {
                                    Some(Some(source_ep)) => {
                                        let source_unresolved = self
                                            .canonical
                                            .graph()
                                            .endpoints()
                                            .get(source_ep)
                                            .is_some_and(|endpoint| endpoint.unresolved);
                                        let unresolved = target_unresolved || source_unresolved;
                                        let certainty = if unresolved {
                                            CanonicalCertainty::Unresolved
                                        } else {
                                            target_certainty
                                        };
                                        (source_ep, unresolved, certainty, Some(source_ep))
                                    }
                                    Some(None) => {
                                        let Some(closed) = self.canonical.add_endpoint(
                                            CanonicalEndpointKind::Closed,
                                            Some(occurrence),
                                            "",
                                            false,
                                        ) else {
                                            continue;
                                        };
                                        (closed, true, CanonicalCertainty::Unresolved, None)
                                    }
                                    None => {
                                        let Some(source_ep) = self.canonical.add_endpoint(
                                            CanonicalEndpointKind::Stream,
                                            Some(occurrence),
                                            &source_fd.to_string(),
                                            true,
                                        ) else {
                                            continue;
                                        };
                                        (
                                            source_ep,
                                            true,
                                            CanonicalCertainty::Unresolved,
                                            Some(source_ep),
                                        )
                                    }
                                };
                            let rebound_slot = match source_binding_before {
                                Some(Some(source_ep))
                                    if target_fd <= 2
                                        && (target_fd != source_fd
                                            || self
                                                .canonical
                                                .graph()
                                                .endpoints()
                                                .get(source_ep)
                                                .and_then(|endpoint| endpoint.owner)
                                                != Some(occurrence)) =>
                                {
                                    self.canonical.add_endpoint(
                                        CanonicalEndpointKind::Stream,
                                        Some(occurrence),
                                        &target_fd.to_string(),
                                        false,
                                    )
                                }
                                _ => None,
                            };
                            let edge_target = rebound_slot
                                .or_else(|| {
                                    self_duplicate_existing
                                        .then(|| streams.rebound_slots.get(&target_fd).copied())
                                        .flatten()
                                })
                                .unwrap_or(target_stream);
                            let _ = self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::Modify,
                                source_ep,
                                edge_target,
                                provenance,
                                CanonicalAccessMode::Duplicate,
                                false,
                                certainty,
                                unresolved,
                                remote,
                            );
                            if !self_duplicate_existing {
                                streams.active_redirect_edges.remove(&target_fd);
                            }
                            let inherited_source = match source_binding_before {
                                Some(Some(_)) => {
                                    streams.deferred_descriptor_sources.get(&source_fd).copied()
                                }
                                _ => None,
                            };
                            if source_binding_before.is_none() {
                                streams
                                    .deferred_descriptor_sources
                                    .insert(target_fd, source_fd);
                            } else if let Some(inherited_source) = inherited_source {
                                streams
                                    .deferred_descriptor_sources
                                    .insert(target_fd, inherited_source);
                            } else if !self_duplicate_existing {
                                streams.deferred_descriptor_sources.remove(&target_fd);
                            }
                            if !self_duplicate_existing {
                                streams.stream_routes.remove(&target_fd);
                            }
                            if let Some(route) = inherited_route {
                                streams.stream_routes.insert(target_fd, route);
                            }
                            if !self_duplicate_existing {
                                streams.rebound_slots.remove(&target_fd);
                            }
                            if source_readwrite {
                                // Duplicating a read-write descriptor keeps both
                                // capabilities on the destination, independent of
                                // whether the operator is `>&` or `<&` and of
                                // self-duplication.
                                streams.input_bindings.insert(target_fd);
                                streams.readwrite_bindings.insert(target_fd);
                            } else {
                                streams.input_bindings.remove(&target_fd);
                                if !self_duplicate_existing {
                                    streams.readwrite_bindings.remove(&target_fd);
                                }
                                if effective.kind == RedirectKind::DupIn {
                                    streams.input_bindings.insert(target_fd);
                                }
                            }
                            streams.explicit_bindings.insert(target_fd);
                            if let Some(slot) = rebound_slot {
                                streams.rebound_slots.insert(target_fd, slot);
                            }
                            streams.bindings.insert(target_fd, target_binding);
                            if is_move {
                                self.canonical_weaken_active_redirect_edges(
                                    &mut streams,
                                    &[source_fd],
                                );
                                streams.active_redirect_edges.remove(&source_fd);
                                streams.stream_routes.remove(&source_fd);
                                streams.deferred_descriptor_sources.remove(&source_fd);
                                streams.rebound_slots.remove(&source_fd);
                                streams.readwrite_bindings.remove(&source_fd);
                                streams.bindings.insert(source_fd, None);
                                streams.explicit_bindings.insert(source_fd);
                            }
                        }
                        None => {
                            let Some(unknown) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Unknown,
                                Some(occurrence),
                                &raw_target,
                                true,
                            ) else {
                                continue;
                            };
                            let _ = self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::Modify,
                                target_stream,
                                unknown,
                                provenance,
                                CanonicalAccessMode::Duplicate,
                                false,
                                CanonicalCertainty::Unresolved,
                                true,
                                remote,
                            );
                            if target_dynamic {
                                unresolved_descriptor = true;
                            }
                            streams.active_redirect_edges.remove(&target_fd);
                            streams.stream_routes.remove(&target_fd);
                            streams.deferred_descriptor_sources.remove(&target_fd);
                            streams.rebound_slots.remove(&target_fd);
                            streams.input_bindings.remove(&target_fd);
                            streams.readwrite_bindings.remove(&target_fd);
                            streams.explicit_bindings.insert(target_fd);
                            streams.bindings.insert(target_fd, None);
                        }
                    }
                }
            }
        }
        self.canonical_streams.insert(occurrence, streams);
        unresolved_descriptor
    }

    #[allow(clippy::too_many_arguments)]
    fn canonical_record_command_edges(
        &mut self,
        occurrence: OccurrenceId,
        command_intents: &[IntentKind],
        raw_args: &[String],
        flags: &[String],
        positional: &[String],
        program: &str,
        effective_program: &str,
        delegated_program: &str,
        remote: bool,
    ) {
        let Some(mut streams) = self.canonical_streams.get(&occurrence).cloned() else {
            return;
        };
        for intent in command_intents {
            match intent {
                IntentKind::ReadFiles { targets } => {
                    if targets.is_empty() {
                        continue;
                    }
                    let Some(command_stdin) =
                        self.canonical_ensure_command_endpoint(occurrence, &mut streams, 0)
                    else {
                        continue;
                    };
                    for target in targets {
                        if target.is_empty() {
                            continue;
                        }
                        let unresolved = canonical_file_target_unresolved(target);
                        let Some(file_ep) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::File,
                            Some(occurrence),
                            target,
                            unresolved,
                        ) else {
                            continue;
                        };
                        let Some(provenance) = self
                            .canonical
                            .add_provenance(occurrence, "command", target, remote)
                        else {
                            continue;
                        };
                        let certainty = if unresolved {
                            CanonicalCertainty::Unresolved
                        } else {
                            CanonicalCertainty::Known
                        };
                        let _ = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::Read,
                            file_ep,
                            command_stdin,
                            provenance,
                            CanonicalAccessMode::Read,
                            false,
                            certainty,
                            unresolved,
                            remote,
                        );
                    }
                }
                IntentKind::WriteFiles { targets, append } => {
                    let Some(command_stdout) =
                        self.canonical_ensure_command_endpoint(occurrence, &mut streams, 1)
                    else {
                        continue;
                    };
                    for target in canonical_implicit_targets(targets) {
                        let (target, unresolved) = match target {
                            Some(target) => (target, canonical_file_target_unresolved(target)),
                            None => (CANONICAL_IMPLICIT_TARGET, true),
                        };
                        let Some(file_ep) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::File,
                            Some(occurrence),
                            target,
                            unresolved,
                        ) else {
                            continue;
                        };
                        let Some(provenance) = self
                            .canonical
                            .add_provenance(occurrence, "command", target, remote)
                        else {
                            continue;
                        };
                        let certainty = if unresolved {
                            CanonicalCertainty::Unresolved
                        } else {
                            CanonicalCertainty::Known
                        };
                        let mode = if *append {
                            CanonicalAccessMode::Append
                        } else {
                            CanonicalAccessMode::Write
                        };
                        let _ = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::Write,
                            command_stdout,
                            file_ep,
                            provenance,
                            mode,
                            *append,
                            certainty,
                            unresolved,
                            remote,
                        );
                    }
                }
                IntentKind::ModifyFiles { targets, .. } => {
                    for target in targets {
                        if target.is_empty() {
                            continue;
                        }
                        let unresolved = canonical_file_target_unresolved(target);
                        let Some(file_ep) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::File,
                            Some(occurrence),
                            target,
                            unresolved,
                        ) else {
                            continue;
                        };
                        let Some(provenance) = self
                            .canonical
                            .add_provenance(occurrence, "command", target, remote)
                        else {
                            continue;
                        };
                        let certainty = if unresolved {
                            CanonicalCertainty::Unresolved
                        } else {
                            CanonicalCertainty::Known
                        };
                        let _ = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::Modify,
                            file_ep,
                            file_ep,
                            provenance,
                            CanonicalAccessMode::Write,
                            false,
                            certainty,
                            unresolved,
                            remote,
                        );
                    }
                }
                IntentKind::DeleteFiles { targets, .. } => {
                    for target in canonical_implicit_targets(targets) {
                        let (target, unresolved) = match target {
                            Some(target) => (target, canonical_file_target_unresolved(target)),
                            None => (CANONICAL_IMPLICIT_TARGET, true),
                        };
                        let Some(file_ep) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::File,
                            Some(occurrence),
                            target,
                            unresolved,
                        ) else {
                            continue;
                        };
                        let Some(closed) = self.canonical.add_endpoint(
                            CanonicalEndpointKind::Closed,
                            Some(occurrence),
                            "",
                            false,
                        ) else {
                            continue;
                        };
                        let Some(provenance) = self
                            .canonical
                            .add_provenance(occurrence, "command", target, remote)
                        else {
                            continue;
                        };
                        let certainty = if unresolved {
                            CanonicalCertainty::Unresolved
                        } else {
                            CanonicalCertainty::Known
                        };
                        let _ = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::Delete,
                            file_ep,
                            closed,
                            provenance,
                            CanonicalAccessMode::Close,
                            false,
                            certainty,
                            unresolved,
                            remote,
                        );
                    }
                }
                _ => {}
            }
        }
        self.canonical_record_semantic_edges(
            occurrence,
            program,
            effective_program,
            delegated_program,
            flags,
            positional,
            raw_args,
            &mut streams,
            remote,
        );
        self.canonical_streams.insert(occurrence, streams);
    }

    #[allow(clippy::too_many_arguments)]
    fn canonical_add_fact_edge(
        &mut self,
        occurrence: OccurrenceId,
        operation: CanonicalOperation,
        source: EndpointId,
        target: EndpointId,
        operator: &str,
        raw_target: &str,
        mode: CanonicalAccessMode,
        unresolved: bool,
        remote: bool,
    ) -> Option<usize> {
        let provenance = self
            .canonical
            .add_provenance(occurrence, operator, raw_target, remote)?;
        let certainty = if unresolved {
            CanonicalCertainty::Unresolved
        } else {
            CanonicalCertainty::Known
        };
        self.canonical_add_edge(
            occurrence, operation, source, target, provenance, mode, false, certainty, unresolved,
            remote,
        )
    }

    fn canonical_shared_file_endpoint(
        &mut self,
        occurrence: OccurrenceId,
        path: &str,
        unresolved: bool,
        remote: bool,
    ) -> Option<EndpointId> {
        let graph = self.canonical.graph();
        if let Some((id, _)) = graph
            .endpoints()
            .iter()
            .enumerate()
            .rev()
            .find(|(_, endpoint)| {
                endpoint.kind == CanonicalEndpointKind::File
                    && endpoint.value == path
                    && endpoint.unresolved == unresolved
                    && endpoint.owner.is_none_or(|owner| {
                        graph
                            .occurrences()
                            .get(owner)
                            .is_some_and(|candidate| candidate.remote == remote)
                    })
            })
        {
            return Some(id);
        }
        self.canonical.add_endpoint(
            CanonicalEndpointKind::File,
            Some(occurrence),
            path,
            unresolved,
        )
    }

    fn canonical_substitution_capture_endpoints(
        &self,
        occurrence: OccurrenceId,
    ) -> Vec<EndpointId> {
        let graph = self.canonical.graph();
        let subst: HashSet<OccurrenceId> = graph
            .occurrences()
            .iter()
            .filter(|candidate| {
                candidate.parent == Some(occurrence)
                    && candidate.kind == CanonicalOccurrenceKind::Substitution
            })
            .map(|candidate| candidate.id)
            .collect();
        graph
            .endpoints()
            .iter()
            .enumerate()
            .filter(|(_, endpoint)| {
                endpoint.owner.is_some_and(|owner| subst.contains(&owner))
                    && matches!(
                        endpoint.kind,
                        CanonicalEndpointKind::CommandSubstitution
                            | CanonicalEndpointKind::ProcessSubstitutionInput
                    )
            })
            .map(|(id, _)| id)
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn canonical_record_semantic_edges(
        &mut self,
        occurrence: OccurrenceId,
        program: &str,
        effective_program: &str,
        delegated_program: &str,
        flags: &[String],
        positional: &[String],
        raw_args: &[String],
        streams: &mut CanonicalStreams,
        remote: bool,
    ) {
        let args_dynamic = positional
            .iter()
            .chain(raw_args.iter())
            .any(|arg| arg.contains('$') || arg.contains('`'));
        let command_stdin = self.canonical_ensure_command_endpoint(occurrence, streams, 0);
        let command_stdout = self.canonical_ensure_command_endpoint(occurrence, streams, 1);
        let stream_stdin = streams.stdin;
        let stream_stdout = streams.stdout;
        let effective = effective_program;
        // Output-producing builtins: literal or captured substitution data
        // flows to stdout (used by redirects and pipelines).
        if matches!(effective, "echo" | "printf") {
            let captures = self.canonical_substitution_capture_endpoints(occurrence);
            if captures.is_empty() {
                if let Some(literal) = self.canonical.add_endpoint(
                    CanonicalEndpointKind::Literal,
                    Some(occurrence),
                    &truncated_label(positional.first().map(String::as_str).unwrap_or("")),
                    args_dynamic,
                ) {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::StreamTransfer,
                        literal,
                        stream_stdout,
                        "builtin",
                        "",
                        CanonicalAccessMode::Transfer,
                        args_dynamic,
                        remote,
                    );
                }
            } else {
                for capture in captures {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::StreamTransfer,
                        capture,
                        stream_stdout,
                        "builtin",
                        "",
                        CanonicalAccessMode::Transfer,
                        false,
                        remote,
                    );
                }
            }
        }
        // Input-binding builtins.
        if matches!(effective, "read" | "mapfile" | "readarray") {
            let variable = positional
                .last()
                .filter(|value| !value.is_empty())
                .cloned()
                .unwrap_or_else(|| {
                    if effective == "read" {
                        "REPLY".to_string()
                    } else {
                        "MAPFILE".to_string()
                    }
                });
            let unresolved = variable.contains('$') || variable.contains('`');
            if let Some(variable_ep) = self.canonical.add_endpoint(
                CanonicalEndpointKind::Variable,
                Some(occurrence),
                &variable,
                unresolved,
            ) {
                let mut read_fd = 0u32;
                let mut arg_index = 0usize;
                while arg_index < raw_args.len() {
                    let arg = &raw_args[arg_index];
                    if arg == "-u" || arg == "--fd" {
                        if let Some(value) = raw_args.get(arg_index + 1) {
                            if let Ok(fd) = value.parse::<u32>() {
                                read_fd = fd;
                            }
                        }
                        arg_index += 2;
                        continue;
                    }
                    if let Some(value) = arg.strip_prefix("--fd=") {
                        if let Ok(fd) = value.parse::<u32>() {
                            read_fd = fd;
                        }
                    } else if let Some(value) = arg.strip_prefix("-u") {
                        if let Ok(fd) = value.parse::<u32>() {
                            read_fd = fd;
                        }
                    }
                    arg_index += 1;
                }
                let read_source = if read_fd == 0 {
                    stream_stdin
                } else {
                    self.canonical_ensure_command_endpoint(occurrence, streams, read_fd)
                        .unwrap_or(stream_stdin)
                };
                let _ = self.canonical_add_fact_edge(
                    occurrence,
                    CanonicalOperation::Read,
                    read_source,
                    variable_ep,
                    "builtin",
                    &variable,
                    CanonicalAccessMode::Read,
                    unresolved,
                    remote,
                );
            }
        }
        // Stream/file commands and their dataflow projections.
        let stream_programs = ["cat", "tee", "cp", "install", "mv", "dd"];
        if stream_programs.contains(&effective) {
            if let Some(stdin_ep) = command_stdin {
                if let Some(stdout_ep) = command_stdout {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::StreamTransfer,
                        stdin_ep,
                        stdout_ep,
                        "command",
                        "",
                        CanonicalAccessMode::Transfer,
                        false,
                        remote,
                    );
                }
            }
        }
        if effective == "dd" {
            let has_if = raw_args.iter().any(|arg| arg.starts_with("if="));
            let has_of = raw_args.iter().any(|arg| arg.starts_with("of="));
            if !has_if {
                if let Some(command_input) = command_stdin {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::StreamTransfer,
                        stream_stdin,
                        command_input,
                        "command",
                        "",
                        CanonicalAccessMode::Transfer,
                        false,
                        remote,
                    );
                }
            }
            if !has_of {
                if let Some(command_output) = command_stdout {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::StreamTransfer,
                        command_output,
                        stream_stdout,
                        "command",
                        "",
                        CanonicalAccessMode::Transfer,
                        false,
                        remote,
                    );
                }
            }
        }
        if effective == "cat" {
            if let Some(stdin_ep) = command_stdin {
                let _ = self.canonical_add_fact_edge(
                    occurrence,
                    CanonicalOperation::StreamTransfer,
                    stdin_ep,
                    stream_stdout,
                    "command",
                    "",
                    CanonicalAccessMode::Transfer,
                    false,
                    remote,
                );
            }
            let _ = self.canonical_add_fact_edge(
                occurrence,
                CanonicalOperation::StreamTransfer,
                stream_stdin,
                stream_stdout,
                "command",
                "",
                CanonicalAccessMode::Transfer,
                false,
                remote,
            );
        }
        if effective == "tee" {
            if let Some(stdout_ep) = command_stdout {
                let _ = self.canonical_add_fact_edge(
                    occurrence,
                    CanonicalOperation::StreamTransfer,
                    stream_stdin,
                    stdout_ep,
                    "command",
                    "",
                    CanonicalAccessMode::Transfer,
                    false,
                    remote,
                );
            }
            let _ = self.canonical_add_fact_edge(
                occurrence,
                CanonicalOperation::StreamTransfer,
                stream_stdin,
                stream_stdout,
                "command",
                "",
                CanonicalAccessMode::Transfer,
                false,
                remote,
            );
        }
        if matches!(effective, "base64" | "base32" | "basenc") {
            let decode = raw_args.iter().any(|arg| {
                matches!(arg.as_str(), "-d" | "--decode" | "-D")
                    || (arg.starts_with('-') && arg.len() > 1 && arg[1..].contains('d'))
            }) || flags
                .iter()
                .any(|flag| matches!(flag.as_str(), "-d" | "--decode" | "-D"));
            let (operation, operator) = if decode {
                (CanonicalOperation::Decode, "decode")
            } else {
                (CanonicalOperation::Encode, "encode")
            };
            for source in [command_stdin, Some(stream_stdin)].into_iter().flatten() {
                let _ = self.canonical_add_fact_edge(
                    occurrence,
                    operation,
                    source,
                    stream_stdout,
                    operator,
                    "",
                    CanonicalAccessMode::Transfer,
                    args_dynamic,
                    remote,
                );
            }
        }
        // Execution sinks owned by builtins and shell interpreters.
        let shell_text = if effective == "eval" {
            Some(ShellInvocation::Command(raw_args.join(" ")))
        } else if is_shell_interpreter(effective) {
            Some(shell_invocation(raw_args))
        } else {
            None
        };
        if effective == "eval" || is_shell_interpreter(effective) {
            let exec_target = |ctx: &mut Self, label: &str| {
                ctx.canonical.add_endpoint(
                    CanonicalEndpointKind::Execution,
                    Some(occurrence),
                    label,
                    false,
                )
            };
            let captures = self.canonical_substitution_capture_endpoints(occurrence);
            match shell_text {
                Some(ShellInvocation::Command(text)) => {
                    let unresolved = text.contains('$') || text.contains('`');
                    if let Some(target) = exec_target(self, effective) {
                        if captures.is_empty() {
                            if let Some(literal) = self.canonical.add_endpoint(
                                CanonicalEndpointKind::Literal,
                                Some(occurrence),
                                &truncated_label(&text),
                                unresolved,
                            ) {
                                let _ = self.canonical_add_fact_edge(
                                    occurrence,
                                    CanonicalOperation::Execute,
                                    literal,
                                    target,
                                    if effective == "eval" {
                                        "eval"
                                    } else {
                                        "shell -c"
                                    },
                                    &truncated_label(&text),
                                    CanonicalAccessMode::Transfer,
                                    unresolved,
                                    remote,
                                );
                            }
                        } else {
                            for capture in captures {
                                let _ = self.canonical_add_fact_edge(
                                    occurrence,
                                    CanonicalOperation::Execute,
                                    capture,
                                    target,
                                    if effective == "eval" {
                                        "eval"
                                    } else {
                                        "shell -c"
                                    },
                                    "",
                                    CanonicalAccessMode::Transfer,
                                    false,
                                    remote,
                                );
                            }
                        }
                    }
                }
                Some(ShellInvocation::Script(path)) => {
                    let unresolved = path.contains('$') || path.contains('`');
                    let path_value = if path.is_empty() {
                        UNRESOLVED_FILE_TARGET
                    } else {
                        path.as_str()
                    };
                    if let Some(file_ep) = self
                        .canonical_shared_file_endpoint(occurrence, path_value, unresolved, remote)
                    {
                        if let Some(target) = exec_target(self, effective) {
                            let _ = self.canonical_add_fact_edge(
                                occurrence,
                                CanonicalOperation::Read,
                                file_ep,
                                stream_stdin,
                                "shell-script",
                                path_value,
                                CanonicalAccessMode::Read,
                                unresolved,
                                remote,
                            );
                            let _ = self.canonical_add_fact_edge(
                                occurrence,
                                CanonicalOperation::Execute,
                                stream_stdin,
                                target,
                                "execute",
                                path_value,
                                CanonicalAccessMode::Transfer,
                                unresolved,
                                remote,
                            );
                        }
                    }
                }
                Some(ShellInvocation::Stdin) => {
                    if let Some(target) = exec_target(self, effective) {
                        let _ = self.canonical_add_fact_edge(
                            occurrence,
                            CanonicalOperation::Execute,
                            stream_stdin,
                            target,
                            "execute",
                            "",
                            CanonicalAccessMode::Transfer,
                            false,
                            remote,
                        );
                    }
                }
                None => {}
            }
        }
        if effective == "source" || effective == "." {
            let path = raw_args
                .first()
                .cloned()
                .unwrap_or_else(|| UNRESOLVED_FILE_TARGET.to_string());
            let unresolved = path.is_empty()
                || path == UNRESOLVED_FILE_TARGET
                || path.contains('$')
                || path.contains('`');
            let path_value = if path.is_empty() {
                UNRESOLVED_FILE_TARGET
            } else {
                path.as_str()
            };
            if let Some(file_ep) = self.canonical_shared_file_endpoint(
                occurrence,
                path_value,
                unresolved,
                self.ssh_remote_depth > 0,
            ) {
                if let Some(target) = self.canonical.add_endpoint(
                    CanonicalEndpointKind::Execution,
                    Some(occurrence),
                    effective,
                    false,
                ) {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::Read,
                        file_ep,
                        stream_stdin,
                        "source",
                        path_value,
                        CanonicalAccessMode::Read,
                        unresolved,
                        remote,
                    );
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::Execute,
                        stream_stdin,
                        target,
                        "source",
                        path_value,
                        CanonicalAccessMode::Transfer,
                        unresolved,
                        remote,
                    );
                }
            }
        }
        if program == "exec"
            && (!positional.is_empty() || !raw_args.is_empty() || !delegated_program.is_empty())
        {
            let text = raw_args.join(" ");
            let unresolved = text.contains('$') || text.contains('`');
            if let Some(target) = self.canonical.add_endpoint(
                CanonicalEndpointKind::Execution,
                Some(occurrence),
                "exec",
                false,
            ) {
                if let Some(literal) = self.canonical.add_endpoint(
                    CanonicalEndpointKind::Literal,
                    Some(occurrence),
                    &truncated_label(&text),
                    unresolved,
                ) {
                    let _ = self.canonical_add_fact_edge(
                        occurrence,
                        CanonicalOperation::Execute,
                        literal,
                        target,
                        "exec",
                        &truncated_label(&text),
                        CanonicalAccessMode::Transfer,
                        unresolved,
                        remote,
                    );
                }
            }
        }
        let _ = delegated_program;
    }

    fn canonical_record_implicit_read(&mut self, occurrence: OccurrenceId) {
        let Some(mut streams) = self.canonical_streams.get(&occurrence).cloned() else {
            return;
        };
        if let Some(command_stdin) =
            self.canonical_ensure_command_endpoint(occurrence, &mut streams, 0)
        {
            let remote = self.ssh_remote_depth > 0;
            if let Some(file_ep) = self.canonical.add_endpoint(
                CanonicalEndpointKind::File,
                Some(occurrence),
                CANONICAL_IMPLICIT_TARGET,
                true,
            ) {
                if let Some(provenance) = self.canonical.add_provenance(
                    occurrence,
                    "command",
                    CANONICAL_IMPLICIT_TARGET,
                    remote,
                ) {
                    let _ = self.canonical_add_edge(
                        occurrence,
                        CanonicalOperation::Read,
                        file_ep,
                        command_stdin,
                        provenance,
                        CanonicalAccessMode::Read,
                        false,
                        CanonicalCertainty::Unresolved,
                        true,
                        remote,
                    );
                }
            }
        }
        self.canonical_streams.insert(occurrence, streams);
    }

    fn canonical_stream_fd_input(streams: &CanonicalStreams, fd: u32) -> bool {
        if streams.input_bindings.contains(&fd) {
            return true;
        }
        if streams.output_bindings.contains(&fd) {
            return false;
        }
        !streams.explicit_bindings.contains(&fd) && fd == 0
    }

    fn canonical_endpoint_is_stream(&self, endpoint: EndpointId) -> bool {
        self.canonical
            .graph()
            .endpoints()
            .get(endpoint)
            .is_some_and(|endpoint| {
                endpoint.kind == CanonicalEndpointKind::Stream && !endpoint.unresolved
            })
    }

    fn canonical_final_stream_endpoint(
        &self,
        streams: &CanonicalStreams,
        fd: u32,
        fallback: EndpointId,
    ) -> Option<EndpointId> {
        match streams.bindings.get(&fd).copied() {
            Some(None) => None,
            Some(Some(endpoint)) if self.canonical_endpoint_is_stream(endpoint) => Some(endpoint),
            // A non-stream binding is a typed file/network/process/unknown
            // route. Never fall back to the original captured stream: that
            // would fabricate connectivity when the route is unresolved.
            Some(Some(_)) => streams.stream_routes.get(&fd).copied(),
            None => Some(fallback),
        }
    }

    fn canonical_connect_group_body(&mut self, group: OccurrenceId, conservative: bool) {
        let children: Vec<OccurrenceId> = self
            .canonical
            .graph()
            .occurrences()
            .iter()
            .skip(group.saturating_add(1))
            .filter(|occurrence| {
                occurrence.parent == Some(group)
                    && matches!(
                        occurrence.kind,
                        CanonicalOccurrenceKind::Command
                            | CanonicalOccurrenceKind::Compound
                            | CanonicalOccurrenceKind::Subshell
                            | CanonicalOccurrenceKind::BraceGroup
                            | CanonicalOccurrenceKind::Trap
                    )
            })
            .map(|occurrence| occurrence.id)
            .collect();
        if children.is_empty() {
            return;
        }
        let Some(group_streams) = self.canonical_streams.get(&group).cloned() else {
            return;
        };
        let group_stdin_target =
            self.canonical_final_stream_endpoint(&group_streams, 0, group_streams.stdin);
        let group_stdout_target =
            self.canonical_final_stream_endpoint(&group_streams, 1, group_streams.stdout);
        let group_stderr_target =
            self.canonical_final_stream_endpoint(&group_streams, 2, group_streams.stderr);
        let resolved_group_bindings: HashMap<u32, EndpointId> = group_streams
            .bindings
            .iter()
            .filter_map(|(&fd, &binding)| {
                let binding = binding?;
                self.canonical_endpoint_is_stream(binding)
                    .then_some((fd, binding))
            })
            .collect();
        let certainty = if conservative || children.len() > 1 {
            CanonicalCertainty::Possible
        } else {
            CanonicalCertainty::Known
        };
        if group_streams
            .bindings
            .keys()
            .any(|fd| *fd > MAX_INHERITED_FD)
            || group_streams
                .explicit_bindings
                .iter()
                .any(|fd| *fd > MAX_INHERITED_FD)
        {
            self.canonical.note_overflow();
        }
        let mut inherited_inputs: Vec<(u32, EndpointId, bool)> = Vec::new();
        let mut inherited_seen = HashSet::new();
        let mut group_fds: Vec<u32> = group_streams
            .explicit_bindings
            .iter()
            .chain(group_streams.bindings.keys())
            .chain(group_streams.output_bindings.iter())
            .copied()
            .filter(|fd| *fd > 2)
            .collect();
        group_fds.sort_unstable();
        group_fds.dedup();
        for fd in group_fds {
            if inherited_seen.insert(fd) && group_streams.input_bindings.contains(&fd) {
                if let Some(Some(binding)) = group_streams.bindings.get(&fd).copied() {
                    inherited_inputs.push((
                        fd,
                        binding,
                        group_streams.readwrite_bindings.contains(&fd),
                    ));
                }
            }
        }
        for (fd, binding, readwrite) in self.canonical_ancestor_nonstandard_inputs(group) {
            if inherited_seen.insert(fd) {
                inherited_inputs.push((fd, binding, readwrite));
            }
        }
        if inherited_inputs.len() > MAX_INHERITED_DESCRIPTORS {
            inherited_inputs.truncate(MAX_INHERITED_DESCRIPTORS);
            self.canonical.note_overflow();
        }
        let single_child = children.len() == 1;
        for child in children {
            let Some(child_streams) = self.canonical_streams.get(&child).cloned() else {
                continue;
            };
            let remote = self
                .canonical
                .graph()
                .occurrences()
                .get(child)
                .is_some_and(|occurrence| occurrence.remote);
            let Some(provenance) = self.canonical.add_provenance(child, "compound", "", remote)
            else {
                continue;
            };
            let binding_alias = |endpoint| {
                child_streams
                    .bindings
                    .values()
                    .any(|binding| *binding == Some(endpoint))
            };
            let stdin_unoverridden = binding_alias(child_streams.stdin);
            let stdout_unoverridden = binding_alias(child_streams.stdout);
            let stderr_unoverridden = binding_alias(child_streams.stderr);
            let stdin_input = Self::canonical_stream_fd_input(&group_streams, 0);
            let stdout_input = Self::canonical_stream_fd_input(&group_streams, 1);
            let stderr_input = Self::canonical_stream_fd_input(&group_streams, 2);
            let stdin_readwrite = group_streams.readwrite_bindings.contains(&0);
            let stdout_readwrite = group_streams.readwrite_bindings.contains(&1);
            let stderr_readwrite = group_streams.readwrite_bindings.contains(&2);
            let readwrite_certainty = if single_child {
                certainty
            } else {
                CanonicalCertainty::Possible
            };
            if child_streams.pipeline_first && stdin_unoverridden {
                if let Some(target) = group_stdin_target {
                    if stdin_readwrite {
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            target,
                            child_streams.stdin,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            readwrite_certainty,
                            false,
                            remote,
                        );
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            child_streams.stdin,
                            target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            readwrite_certainty,
                            false,
                            remote,
                        );
                        self.canonical
                            .mark_endpoint_direction(child_streams.stdin, true);
                    } else {
                        let (source, target) = if stdin_input {
                            (target, child_streams.stdin)
                        } else {
                            (child_streams.stdin, target)
                        };
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            source,
                            target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            certainty,
                            false,
                            remote,
                        );
                        self.canonical
                            .mark_endpoint_direction(child_streams.stdin, stdin_input);
                    }
                }
            }
            if child_streams.pipeline_last && stdout_unoverridden {
                if let Some(target) = group_stdout_target {
                    if stdout_readwrite {
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            target,
                            child_streams.stdout,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            readwrite_certainty,
                            false,
                            remote,
                        );
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            child_streams.stdout,
                            target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            readwrite_certainty,
                            false,
                            remote,
                        );
                        self.canonical
                            .mark_endpoint_direction(child_streams.stdout, false);
                    } else {
                        let (source, target) = if stdout_input {
                            (target, child_streams.stdout)
                        } else {
                            (child_streams.stdout, target)
                        };
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            source,
                            target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            certainty,
                            false,
                            remote,
                        );
                        self.canonical
                            .mark_endpoint_direction(child_streams.stdout, stdout_input);
                    }
                }
            }
            if stderr_unoverridden {
                if let Some(target) = group_stderr_target {
                    if stderr_readwrite {
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            target,
                            child_streams.stderr,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            readwrite_certainty,
                            false,
                            remote,
                        );
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            child_streams.stderr,
                            target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            readwrite_certainty,
                            false,
                            remote,
                        );
                        self.canonical
                            .mark_endpoint_direction(child_streams.stderr, false);
                    } else {
                        let (source, target) = if stderr_input {
                            (target, child_streams.stderr)
                        } else {
                            (child_streams.stderr, target)
                        };
                        let _ = self.canonical_add_edge(
                            group,
                            CanonicalOperation::StreamTransfer,
                            source,
                            target,
                            provenance,
                            CanonicalAccessMode::Transfer,
                            false,
                            certainty,
                            false,
                            remote,
                        );
                        self.canonical
                            .mark_endpoint_direction(child_streams.stderr, stderr_input);
                    }
                }
            }
            let local_child_endpoints: HashSet<EndpointId> = child_streams
                .fds
                .values()
                .copied()
                .chain([
                    child_streams.stdin,
                    child_streams.stdout,
                    child_streams.stderr,
                ])
                .collect();
            let mut binding_fds: Vec<u32> = child_streams.bindings.keys().copied().collect();
            binding_fds.sort_unstable();
            for target_fd in binding_fds {
                let Some(binding) = child_streams.bindings.get(&target_fd).copied().flatten()
                else {
                    continue;
                };
                let input_direction = child_streams.input_bindings.contains(&target_fd);
                let child_endpoint = child_streams
                    .rebound_slots
                    .get(&target_fd)
                    .copied()
                    .or_else(|| match target_fd {
                        0 => Some(child_streams.stdin),
                        1 => Some(child_streams.stdout),
                        2 => Some(child_streams.stderr),
                        _ => child_streams.fds.get(&target_fd).copied(),
                    });
                let Some(mut child_endpoint) = child_endpoint else {
                    continue;
                };
                let binding_is_stream = self
                    .canonical
                    .graph()
                    .endpoints()
                    .get(binding)
                    .is_some_and(|endpoint| endpoint.kind == CanonicalEndpointKind::Stream);
                if !binding_is_stream {
                    continue;
                }
                let local_child_stream = local_child_endpoints.contains(&binding);
                if local_child_stream {
                    if input_direction
                        && child_streams.pipeline_first
                        && target_fd != 0
                        && binding == child_streams.stdin
                    {
                        if let Some(target) = group_stdin_target {
                            let _ = self.canonical_add_edge(
                                group,
                                CanonicalOperation::StreamTransfer,
                                target,
                                child_endpoint,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                certainty,
                                false,
                                remote,
                            );
                        }
                    } else if !input_direction
                        && child_streams.pipeline_last
                        && target_fd != 1
                        && binding == child_streams.stdout
                    {
                        if let Some(target) = group_stdout_target {
                            let _ = self.canonical_add_edge(
                                group,
                                CanonicalOperation::StreamTransfer,
                                child_endpoint,
                                target,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                certainty,
                                false,
                                remote,
                            );
                        }
                    } else if !input_direction && target_fd != 2 && binding == child_streams.stderr
                    {
                        if let Some(target) = group_stderr_target {
                            let _ = self.canonical_add_edge(
                                group,
                                CanonicalOperation::StreamTransfer,
                                child_endpoint,
                                target,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                certainty,
                                false,
                                remote,
                            );
                        }
                    }
                    continue;
                }
                if target_fd <= 2 && !child_streams.rebound_slots.contains_key(&target_fd) {
                    if let Some(slot) = self.canonical.add_endpoint(
                        CanonicalEndpointKind::Stream,
                        Some(child),
                        &target_fd.to_string(),
                        false,
                    ) {
                        child_endpoint = slot;
                    }
                }
                let inherited_group_binding =
                    group_streams.bindings.get(&target_fd).copied().flatten() == Some(binding);
                let connector_input = if inherited_group_binding && target_fd <= 2 {
                    Self::canonical_stream_fd_input(&group_streams, target_fd)
                } else {
                    input_direction
                };
                let connector_readwrite = child_streams.readwrite_bindings.contains(&target_fd)
                    || (inherited_group_binding
                        && group_streams.readwrite_bindings.contains(&target_fd));
                if connector_readwrite {
                    let _ = self.canonical_add_edge(
                        group,
                        CanonicalOperation::StreamTransfer,
                        binding,
                        child_endpoint,
                        provenance,
                        CanonicalAccessMode::Transfer,
                        false,
                        certainty,
                        false,
                        remote,
                    );
                    let _ = self.canonical_add_edge(
                        group,
                        CanonicalOperation::StreamTransfer,
                        child_endpoint,
                        binding,
                        provenance,
                        CanonicalAccessMode::Transfer,
                        false,
                        certainty,
                        false,
                        remote,
                    );
                    continue;
                }
                if target_fd <= 2 {
                    self.canonical
                        .mark_endpoint_direction(child_endpoint, connector_input);
                }
                let (source, target) = if connector_input {
                    (binding, child_endpoint)
                } else {
                    (child_endpoint, binding)
                };
                let _ = self.canonical_add_edge(
                    group,
                    CanonicalOperation::StreamTransfer,
                    source,
                    target,
                    provenance,
                    CanonicalAccessMode::Transfer,
                    false,
                    certainty,
                    false,
                    remote,
                );
            }
            for (target_fd, child_endpoint) in [
                (0, child_streams.stdin),
                (1, child_streams.stdout),
                (2, child_streams.stderr),
            ] {
                let Some(source_fd) = child_streams
                    .deferred_descriptor_sources
                    .get(&target_fd)
                    .copied()
                else {
                    continue;
                };
                let Some(resolved) = resolved_group_bindings.get(&source_fd).copied() else {
                    continue;
                };
                let allowed = if target_fd == 0 {
                    child_streams.pipeline_first
                } else {
                    child_streams.pipeline_last
                };
                if !allowed {
                    continue;
                }
                let (source, target) = if target_fd == 0 {
                    (resolved, child_endpoint)
                } else {
                    (child_endpoint, resolved)
                };
                let _ = self.canonical_add_edge(
                    group,
                    CanonicalOperation::StreamTransfer,
                    source,
                    target,
                    provenance,
                    CanonicalAccessMode::Transfer,
                    false,
                    certainty,
                    false,
                    remote,
                );
            }
            for &(fd, binding, inherited_readwrite) in &inherited_inputs {
                if child_streams.bindings.contains_key(&fd)
                    || child_streams.explicit_bindings.contains(&fd)
                {
                    continue;
                }
                let Some(child_endpoint) = self.canonical.add_endpoint(
                    CanonicalEndpointKind::Stream,
                    Some(child),
                    &fd.to_string(),
                    false,
                ) else {
                    continue;
                };
                let _ = self.canonical_add_edge(
                    group,
                    CanonicalOperation::StreamTransfer,
                    binding,
                    child_endpoint,
                    provenance,
                    CanonicalAccessMode::Transfer,
                    false,
                    certainty,
                    false,
                    remote,
                );
                if inherited_readwrite {
                    let _ = self.canonical_add_edge(
                        group,
                        CanonicalOperation::StreamTransfer,
                        child_endpoint,
                        binding,
                        provenance,
                        CanonicalAccessMode::Transfer,
                        false,
                        readwrite_certainty,
                        false,
                        remote,
                    );
                } else {
                    self.canonical.mark_endpoint_direction(child_endpoint, true);
                }
            }
        }
    }

    fn canonical_connect_pipeline(
        &mut self,
        pipes: &[IrPipelineOp],
        element_streams: &[Option<(OccurrenceId, CanonicalStreams)>],
        remote: bool,
    ) {
        let expected = element_streams.len().saturating_sub(1);
        if pipes.len() != expected {
            self.canonical.force_incomplete();
        }
        for index in 0..expected {
            let Some((left_occ, left_streams)) =
                element_streams.get(index).and_then(Option::as_ref)
            else {
                continue;
            };
            let Some((right_occ, right_streams)) =
                element_streams.get(index + 1).and_then(Option::as_ref)
            else {
                continue;
            };
            let pipe = pipes.get(index).copied().unwrap_or(IrPipelineOp::Pipe);
            let operator = match pipe {
                IrPipelineOp::Pipe => "|",
                IrPipelineOp::PipeBoth => "|&",
            };
            let edge_remote = remote
                || self
                    .canonical
                    .graph()
                    .occurrences()
                    .get(*left_occ)
                    .is_some_and(|occurrence| occurrence.remote)
                || self
                    .canonical
                    .graph()
                    .occurrences()
                    .get(*right_occ)
                    .is_some_and(|occurrence| occurrence.remote);
            let Some(provenance) =
                self.canonical
                    .add_provenance(*left_occ, operator, "", edge_remote)
            else {
                continue;
            };
            let consumer_overridden =
                right_streams.bindings.get(&0).copied().flatten() != Some(right_streams.stdin);
            let producer_overridden =
                left_streams.bindings.get(&1).copied().flatten() != Some(left_streams.stdout);
            let stderr_overridden = left_streams.pipeline_stderr_overridden.unwrap_or_else(|| {
                left_streams.bindings.get(&2).copied().flatten() != Some(left_streams.stderr)
            });
            let stdout_certainty = if consumer_overridden || producer_overridden {
                CanonicalCertainty::Possible
            } else {
                CanonicalCertainty::Known
            };
            let _ = self.canonical_add_edge(
                *left_occ,
                CanonicalOperation::StreamTransfer,
                left_streams.stdout,
                right_streams.stdin,
                provenance,
                CanonicalAccessMode::Transfer,
                false,
                stdout_certainty,
                false,
                edge_remote,
            );
            if pipe == IrPipelineOp::PipeBoth {
                // Bash's implicit stderr route follows the redirected stdout
                // binding, so an explicit stdout override makes both `|&`
                // routes only possible connectivity.
                let stderr_certainty =
                    if consumer_overridden || producer_overridden || stderr_overridden {
                        CanonicalCertainty::Possible
                    } else {
                        CanonicalCertainty::Known
                    };
                let _ = self.canonical_add_edge(
                    *left_occ,
                    CanonicalOperation::StreamTransfer,
                    left_streams.stderr,
                    right_streams.stdin,
                    provenance,
                    CanonicalAccessMode::Transfer,
                    false,
                    stderr_certainty,
                    false,
                    edge_remote,
                );
            }
        }
    }

    fn first_intent_at_depth(&self, start: usize, end: usize, depth: usize) -> Option<usize> {
        let mut synthetic_fallback = None;
        for index in start..end {
            if self.intent_substitution_depths[index] != depth {
                continue;
            }
            if self.intents[index].is_synthetic_pipeline_marker() {
                if synthetic_fallback.is_none() {
                    synthetic_fallback = Some(index);
                }
                continue;
            }
            return Some(index);
        }
        synthetic_fallback
    }

    #[allow(clippy::too_many_arguments)]
    fn append_dynamic_structural_unknown(
        &mut self,
        start: usize,
        end: usize,
        depth: usize,
        label: &str,
        reason: &str,
        in_pipeline: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        if let Some(carrier) = self.first_intent_at_depth(start, end, depth) {
            if let Some(intent) = self.intents.get_mut(carrier) {
                append_unknown_reason(&mut intent.effects, reason);
            }
            return;
        }
        let intents = vec![IntentKind::ControlFlowCheck];
        let mut effects = effects_from_intents(
            label,
            None,
            false,
            EffectInputs {
                intents: &intents,
                positional: &[],
                env_keys: &[],
                raw_args: &[],
                unresolved_network_targets: &[],
            },
        );
        effects.push(Effect::Unknown {
            reason: reason.to_string(),
        });
        let entry = catalog::lookup_catalog_entry_with_flavor(label, self.hints.flavor);
        let family = entry
            .as_ref()
            .map(|e| e.family)
            .unwrap_or(CoreutilFamily::ShellBuiltin);
        let flavor = entry
            .as_ref()
            .map(|e| e.flavor)
            .unwrap_or(EnvironmentFlavor::Auto);
        let tags = entry
            .as_ref()
            .map(|e| e.tags)
            .unwrap_or(CommandTagSet::EMPTY);
        let carrier_index = self.intents.len();
        self.push_intent(CommandIntent {
            program: label.to_string(),
            family,
            intents,
            flavor,
            delegated_program: None,
            remote_hosts: Vec::new(),
            tags,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys: Vec::new(),
            redirects: Vec::new(),
            variables_used: Vec::new(),
            has_variable: false,
            has_command_sub: false,
            in_pipeline,
            in_conditional: in_cond,
            in_subshell: in_sub,
            in_background: in_bg,
        });
        if let Some(occurrence) = self.canonical_begin_occurrence(CanonicalOccurrenceKind::Compound)
        {
            self.canonical
                .set_occurrence_metadata(occurrence, label, label, "", &[], &[], false);
            self.canonical
                .set_occurrence_command_index(occurrence, carrier_index);
            self.canonical_command_indices.insert(carrier_index);
        }
    }

    // Lower all statements in an `IrProgram` into `CommandIntent`s.
    fn lower_program(
        &mut self,
        prog: &IrProgram,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) {
        for stmt in &prog.statements {
            self.lower_statement(stmt, in_cond, in_sub, in_bg, in_pipeline);
        }
    }

    // Lower a single `IrStatement` and update structural context flags.
    fn lower_statement(
        &mut self,
        stmt: &IrStatement,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) {
        match stmt {
            IrStatement::List(list) => self.lower_list(list, in_cond, in_sub, in_bg, in_pipeline),
            IrStatement::If(ir_if) => {
                self.has_conditionals = true;
                for (cond, body) in &ir_if.branches {
                    self.lower_program(cond, true, in_sub, in_bg, in_pipeline);
                    self.lower_program(body, true, in_sub, in_bg, in_pipeline);
                }
                if let Some(else_b) = &ir_if.else_branch {
                    self.lower_program(else_b, true, in_sub, in_bg, in_pipeline);
                }
            }
            IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                self.has_conditionals = true;
                let loop_start = self.intents.len();
                let dynamic_loop_word = ir_for.items.as_ref().is_some_and(|items| {
                    items.iter().any(|item| {
                        lower_word_has_dynamic_arithmetic(item)
                            || lower_word_has_dynamic_parameter_suffix(item)
                    })
                });
                if let Some(items) = &ir_for.items {
                    if !self.redirect_target_prescan_active {
                        for item in items {
                            self.pre_reserve_word_subs(item);
                        }
                    }
                    for item in items {
                        self.lower_nested_subs(item, true, in_sub, in_bg);
                    }
                }
                self.lower_program(&ir_for.body, true, in_sub, in_bg, in_pipeline);
                if dynamic_loop_word {
                    let end = self.intents.len();
                    let depth = self.substitution_depth;
                    self.append_dynamic_structural_unknown(
                        loop_start,
                        end,
                        depth,
                        "for",
                        "dynamic loop word is not resolvable",
                        in_pipeline,
                        true,
                        in_sub,
                        in_bg,
                    );
                }
            }
            IrStatement::ArithmeticFor {
                init,
                cond,
                step,
                body,
            } => {
                self.has_conditionals = true;
                let mut loop_variables = Vec::new();
                let mut loop_variables_seen = HashSet::new();
                let mut loop_variable_limits = RedirectEvidenceLimits::new();
                let mut header_has_variable = false;
                for expr in [init, cond, step] {
                    for name in abalone_syntax::ir::arithmetic_expression_variables(expr) {
                        header_has_variable = true;
                        if loop_variables_seen.contains(name.as_str()) {
                            continue;
                        }
                        // Charge two copies per retained name: the collected
                        // header evidence and the copy attached to its carrier
                        // intent. Failed charges keep the presence flag and
                        // fail closed below.
                        let Some(copy_bytes) = loop_variable_limits.reserve_local(name.len())
                        else {
                            continue;
                        };
                        loop_variable_limits.commit_local(copy_bytes);
                        loop_variables_seen.insert(name.clone());
                        loop_variables.push(name);
                    }
                }
                let body_start = self.intents.len();
                self.lower_program(body, true, in_sub, in_bg, in_pipeline);
                if header_has_variable {
                    let body_end = self.intents.len();
                    let depth = self.substitution_depth;
                    let mut overflow = loop_variable_limits.overflow;
                    if !loop_variables.is_empty()
                        && !crate::budget::try_consume_synthesis_budget(loop_variable_limits.bytes)
                    {
                        overflow = true;
                        loop_variables.clear();
                    }
                    let carrier = self.first_intent_at_depth(body_start, body_end, depth);
                    if let Some(carrier) = carrier {
                        let intent = &mut self.intents[carrier];
                        merge_unique_strings(&mut intent.variables_used, &loop_variables);
                        intent.has_variable = true;
                        if overflow
                            && !intent.effects.iter().any(|effect| {
                                matches!(
                                    effect,
                                    Effect::Unknown { reason }
                                        if reason == ARITHMETIC_LOOP_EVIDENCE_OVERFLOW_REASON
                                )
                            })
                        {
                            intent.effects.push(Effect::Unknown {
                                reason: ARITHMETIC_LOOP_EVIDENCE_OVERFLOW_REASON.to_string(),
                            });
                        }
                    } else {
                        // An arithmetic loop body (for example `((1))`) can
                        // lower to no command intent at the loop depth. Emit a
                        // bounded synthetic carrier so loop header variables
                        // and overflow fail-closed evidence stay policy-visible
                        // instead of being silently discarded.
                        let intents = vec![IntentKind::ControlFlowCheck];
                        let mut effects = effects_from_intents(
                            "for",
                            None,
                            false,
                            EffectInputs {
                                intents: &intents,
                                positional: &[],
                                env_keys: &[],
                                raw_args: &[],
                                unresolved_network_targets: &[],
                            },
                        );
                        if overflow {
                            effects.push(Effect::Unknown {
                                reason: ARITHMETIC_LOOP_EVIDENCE_OVERFLOW_REASON.to_string(),
                            });
                        }
                        let entry =
                            catalog::lookup_catalog_entry_with_flavor("for", self.hints.flavor);
                        let family = entry
                            .as_ref()
                            .map(|e| e.family)
                            .unwrap_or(CoreutilFamily::ShellBuiltin);
                        let flavor = entry
                            .as_ref()
                            .map(|e| e.flavor)
                            .unwrap_or(EnvironmentFlavor::Auto);
                        let tags = entry
                            .as_ref()
                            .map(|e| e.tags)
                            .unwrap_or(CommandTagSet::EMPTY);
                        let carrier_index = self.intents.len();
                        self.push_intent(CommandIntent {
                            program: "for".to_string(),
                            family,
                            intents,
                            flavor,
                            delegated_program: None,
                            remote_hosts: Vec::new(),
                            tags,
                            effects,
                            flags: Vec::new(),
                            positional_args: Vec::new(),
                            env_keys: Vec::new(),
                            redirects: Vec::new(),
                            variables_used: loop_variables,
                            has_variable: true,
                            has_command_sub: false,
                            in_pipeline,
                            in_conditional: true,
                            in_subshell: in_sub,
                            in_background: in_bg,
                        });
                        if let Some(occurrence) =
                            self.canonical_begin_occurrence(CanonicalOccurrenceKind::Compound)
                        {
                            self.canonical.set_occurrence_metadata(
                                occurrence,
                                "for",
                                "for",
                                "",
                                &[],
                                &[],
                                false,
                            );
                            self.canonical
                                .set_occurrence_command_index(occurrence, carrier_index);
                            self.canonical_command_indices.insert(carrier_index);
                        }
                    }
                    for index in body_start..body_end {
                        if self.intent_substitution_depths[index] != depth {
                            continue;
                        }
                        self.intents[index].has_variable = true;
                    }
                }
            }
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                self.has_conditionals = true;
                self.lower_program(&lp.condition, true, in_sub, in_bg, in_pipeline);
                self.lower_program(&lp.body, true, in_sub, in_bg, in_pipeline);
            }
            IrStatement::Repeat(rep) => {
                self.has_conditionals = true;
                if !self.redirect_target_prescan_active {
                    self.pre_reserve_word_subs(&rep.count);
                }
                self.lower_nested_subs(&rep.count, true, in_sub, in_bg);
                self.lower_program(&rep.body, true, in_sub, in_bg, in_pipeline);
            }
            IrStatement::Case(ir_case) => {
                self.has_conditionals = true;
                let case_start = self.intents.len();
                let dynamic_case_word = lower_word_has_dynamic_arithmetic(&ir_case.word)
                    || lower_word_has_dynamic_parameter_suffix(&ir_case.word)
                    || ir_case.arms.iter().any(|arm| {
                        arm.patterns.iter().any(|pattern| {
                            lower_word_has_dynamic_arithmetic(pattern)
                                || lower_word_has_dynamic_parameter_suffix(pattern)
                        })
                    });
                if !self.redirect_target_prescan_active {
                    self.pre_reserve_word_subs(&ir_case.word);
                    for arm in &ir_case.arms {
                        for pattern in &arm.patterns {
                            self.pre_reserve_word_subs(pattern);
                        }
                    }
                }
                self.lower_nested_subs(&ir_case.word, true, in_sub, in_bg);
                for arm in &ir_case.arms {
                    for pattern in &arm.patterns {
                        self.lower_nested_subs(pattern, true, in_sub, in_bg);
                    }
                    self.lower_program(&arm.body, true, in_sub, in_bg, in_pipeline);
                }
                if dynamic_case_word {
                    let end = self.intents.len();
                    let depth = self.substitution_depth;
                    self.append_dynamic_structural_unknown(
                        case_start,
                        end,
                        depth,
                        "case",
                        "dynamic case word is not resolvable",
                        in_pipeline,
                        true,
                        in_sub,
                        in_bg,
                    );
                }
            }
            IrStatement::Function(func) => {
                self.lower_statement(&func.body, in_cond, in_sub, in_bg, in_pipeline);
            }
            IrStatement::Coproc { body, .. } => {
                self.has_background = true;
                self.lower_statement(body, in_cond, true, true, in_pipeline);
            }
            IrStatement::Trap(trap) => {
                self.has_conditionals = true;
                let trap_has_redirects = !trap.redirects.is_empty();
                let trap_overflow_before = self.canonical.overflow_count();
                // The parser wraps a trap in a pipeline Compound element, whose
                // outer Trap boundary occurrence and streams are used by the
                // surrounding pipeline stage. Reuse that boundary so trap
                // redirects update the actual stage bindings and even
                // non-redirect listing boundaries carry `"trap"` provenance.
                let existing_trap_boundary = self.canonical_parent.filter(|&id| {
                    self.canonical
                        .graph()
                        .occurrences()
                        .get(id)
                        .is_some_and(|occurrence| occurrence.kind == CanonicalOccurrenceKind::Trap)
                });
                let trap_occurrence = if trap_has_redirects {
                    let occurrence = existing_trap_boundary
                        .or_else(|| self.canonical_begin_occurrence(CanonicalOccurrenceKind::Trap));
                    if let Some(occurrence) = occurrence {
                        self.canonical.set_occurrence_metadata(
                            occurrence,
                            "trap",
                            "trap",
                            "",
                            &[],
                            &[],
                            false,
                        );
                    }
                    occurrence
                } else {
                    if let Some(occurrence) = existing_trap_boundary {
                        self.canonical.set_occurrence_metadata(
                            occurrence,
                            "trap",
                            "trap",
                            "",
                            &[],
                            &[],
                            false,
                        );
                    }
                    None
                };
                let reserved_redirects = self.reserve_redirect_evidence(&trap.redirects, true);
                // Prefix assignment substitutions and the trap action lower in
                // source order, but their metadata and effectful targets share
                // one synthesis budget. Reserve effectful targets across all
                // prefix assignment values and the action together before
                // lowering either, so prefix substitution metadata cannot
                // starve a later action write/read/network target. Enclosing
                // pre-scans already reserved these targets and skip here.
                if !self.redirect_target_prescan_active {
                    for assignment in &trap.env_assignments {
                        self.pre_reserve_word_subs(&assignment.value);
                    }
                    match &trap.action {
                        abalone_syntax::ir::TrapAction::Handler(prog) => {
                            self.pre_reserve_program_effectful(prog);
                        }
                        abalone_syntax::ir::TrapAction::Dynamic(word) => {
                            self.pre_reserve_word_subs(word);
                        }
                        abalone_syntax::ir::TrapAction::Reset
                        | abalone_syntax::ir::TrapAction::Ignore
                        | abalone_syntax::ir::TrapAction::List => {}
                    }
                }
                for assignment in &trap.env_assignments {
                    self.lower_nested_subs(&assignment.value, true, in_sub, in_bg);
                }
                let action_start = self.intents.len();
                let mut handler_without_carrier = false;
                let mut handler_prefix_carrier = None;
                let mut deferred_trap_prefix = None;
                let redirect_carrier = match &trap.action {
                    abalone_syntax::ir::TrapAction::Handler(prog) => {
                        let handler_depth = self.substitution_depth;
                        let before = self.intents.len();
                        self.lower_program(prog, true, in_sub, in_bg, in_pipeline);
                        let handler_end = self.intents.len();
                        match self.first_intent_at_depth(before, handler_end, handler_depth) {
                            Some(carrier) => {
                                if !trap.env_assignments.is_empty() {
                                    handler_prefix_carrier =
                                        Some((carrier, handler_end, handler_depth));
                                }
                            }
                            None => {
                                handler_without_carrier = true;
                            }
                        }
                        RedirectCarrier {
                            start: before,
                            end: handler_end,
                            depth: Some(handler_depth),
                        }
                    }
                    abalone_syntax::ir::TrapAction::Dynamic(w) => {
                        // Nested substitutions lower before the dynamic trap
                        // intent; attach redirect evidence to the trap intent
                        // itself, not to a nested substitution command.
                        let trap_index = self.lower_dynamic_trap_handler(
                            w,
                            !trap.env_assignments.is_empty(),
                            in_sub,
                            in_bg,
                            in_pipeline,
                        );
                        if !trap.env_assignments.is_empty() {
                            deferred_trap_prefix = Some(trap_index);
                        }
                        RedirectCarrier {
                            start: trap_index,
                            end: trap_index + 1,
                            depth: None,
                        }
                    }
                    abalone_syntax::ir::TrapAction::Reset
                    | abalone_syntax::ir::TrapAction::Ignore
                    | abalone_syntax::ir::TrapAction::List => {
                        self.lower_trap_env_assignment_intent(
                            &trap.env_assignments,
                            in_pipeline,
                            in_sub,
                            in_bg,
                        );
                        if !trap.env_assignments.is_empty() {
                            deferred_trap_prefix = Some(action_start);
                        }
                        RedirectCarrier {
                            start: action_start,
                            end: self.intents.len(),
                            depth: None,
                        }
                    }
                };
                let action_carrier = match redirect_carrier.depth {
                    Some(depth) => self.first_intent_at_depth(
                        redirect_carrier.start,
                        redirect_carrier.end,
                        depth,
                    ),
                    None => (redirect_carrier.start < redirect_carrier.end)
                        .then_some(redirect_carrier.start),
                };
                let intents_before_trap_redirects = self.intents.len();
                let trailing = self.lower_trailing_redirect_intents(
                    &trap.redirects,
                    in_pipeline,
                    true,
                    in_sub,
                    in_bg,
                    reserved_redirects,
                );
                // Prefix evidence is charged only after nested substitutions in
                // the action and traps redirect targets have lowered and
                // reserved their budget, so a prefix key cannot starve a known
                // nested write/read/network target. Carrier intents were
                // already emitted in source order, so attaching evidence now
                // preserves intent emission order without double-charging.
                let mut deferred_trap_env = None;
                if !trap.env_assignments.is_empty() {
                    if handler_without_carrier {
                        deferred_trap_env =
                            Some(Self::trap_env_assignment_evidence(&trap.env_assignments));
                    } else if let Some((carrier, handler_end, handler_depth)) =
                        handler_prefix_carrier
                    {
                        self.attach_trap_env_assignment_evidence(
                            carrier,
                            handler_end,
                            handler_depth,
                            &trap.env_assignments,
                        );
                    } else if let Some(index) = deferred_trap_prefix {
                        let evidence = Self::trap_env_assignment_evidence(&trap.env_assignments);
                        if index < self.intents.len() {
                            Self::merge_trap_env_evidence(&mut self.intents[index], evidence, true);
                        }
                    }
                }
                let redirect_carrier_snapshot = RedirectCarrier {
                    start: redirect_carrier.start,
                    end: redirect_carrier.end,
                    depth: redirect_carrier.depth,
                };
                let redirect_snapshot_start = redirect_carrier_snapshot.start;
                let redirect_snapshot_end = redirect_carrier_snapshot.end;
                let redirect_snapshot_depth = redirect_carrier_snapshot.depth;
                match trailing.evidence {
                    Some(evidence) if handler_without_carrier => {
                        self.push_trap_synthetic_evidence_intent(
                            deferred_trap_env,
                            Some(evidence),
                            in_pipeline,
                            in_sub,
                            in_bg,
                        );
                    }
                    Some(evidence) => {
                        self.attach_trap_redirect_evidence(
                            redirect_carrier_snapshot,
                            evidence,
                            in_pipeline,
                            in_sub,
                            in_bg,
                        );
                    }
                    None if handler_without_carrier => {
                        if let Some(env) = deferred_trap_env {
                            self.push_trap_synthetic_evidence_intent(
                                Some(env),
                                None,
                                in_pipeline,
                                in_sub,
                                in_bg,
                            );
                        }
                    }
                    None => {}
                }
                let trap_unresolved_descriptor = if let Some(occurrence) = trap_occurrence {
                    if let Some(unresolved) = self.pre_recorded_trap_redirects.remove(&occurrence) {
                        unresolved
                    } else {
                        self.canonical_record_redirects(
                            occurrence,
                            &trap.redirects,
                            self.dialect,
                            self.ssh_remote_depth > 0,
                        )
                    }
                } else {
                    false
                };
                let intents_after_trap_redirects = self.intents.len();
                let mut trap_carriers = Vec::new();
                let mut add_trap_carrier = |carrier: usize| {
                    if !trap_carriers.contains(&carrier) {
                        trap_carriers.push(carrier);
                    }
                };
                if let Some(carrier) = trailing.synthetic_carrier {
                    add_trap_carrier(carrier);
                }
                if !matches!(trap.action, abalone_syntax::ir::TrapAction::Handler(_)) {
                    if let Some(carrier) = action_carrier {
                        add_trap_carrier(carrier);
                    }
                }
                for index in intents_before_trap_redirects..intents_after_trap_redirects {
                    if self.intent_substitution_depths[index] == self.substitution_depth {
                        add_trap_carrier(index);
                    }
                }
                if trap_unresolved_descriptor {
                    for &carrier in &trap_carriers {
                        if let Some(intent) = self.intents.get_mut(carrier) {
                            append_unknown_reason(
                                &mut intent.effects,
                                DYNAMIC_DESCRIPTOR_UNKNOWN_REASON,
                            );
                        }
                    }
                    if let Some(depth) = redirect_snapshot_depth {
                        let redirect_end = redirect_snapshot_end.min(self.intents.len());
                        if let Some(carrier) =
                            self.first_intent_at_depth(redirect_snapshot_start, redirect_end, depth)
                        {
                            if let Some(intent) = self.intents.get_mut(carrier) {
                                append_unknown_reason(
                                    &mut intent.effects,
                                    DYNAMIC_DESCRIPTOR_UNKNOWN_REASON,
                                );
                            }
                        }
                    }
                }
                let carrier_anchor = trap_occurrence.or(existing_trap_boundary);
                if let Some(occurrence) = carrier_anchor {
                    for &carrier in &trap_carriers {
                        if self.canonical_command_indices.contains(&carrier) {
                            continue;
                        }
                        // The trap boundary stays unindexed so handler commands
                        // under it do not inherit a sibling's command index. Add
                        // a leaf carrier occurrence for synthetic trap carriers
                        // (no existing handler occurrence) so shared boundary
                        // facts reach that policy-visible intent without
                        // contaminating handler command views.
                        let remote = self.ssh_remote_depth > 0;
                        if let Some(carrier_occurrence) = self.canonical.add_occurrence(
                            Some(occurrence),
                            CanonicalOccurrenceKind::Compound,
                            remote,
                        ) {
                            self.canonical
                                .set_occurrence_command_index(carrier_occurrence, carrier);
                            self.canonical_command_indices.insert(carrier);
                        }
                    }
                }
                let trap_overflow_after = self.canonical.overflow_count();
                for carrier in trap_carriers {
                    if let Some(intent) = self.intents.get_mut(carrier) {
                        append_canonical_overflow(
                            trap_overflow_before,
                            trap_overflow_after,
                            &mut intent.effects,
                        );
                    }
                }
            }
            IrStatement::Arithmetic(_) => {
                self.has_conditionals = true;
            }
            IrStatement::ExtendedTest(words) => {
                self.has_conditionals = true;
                if !self.redirect_target_prescan_active {
                    for word in words {
                        self.pre_reserve_word_subs(word);
                    }
                }
                for w in words {
                    self.lower_nested_subs(w, true, in_sub, in_bg);
                }
            }
            IrStatement::Subshell(prog) => {
                self.has_subshells = true;
                self.lower_program(prog, in_cond, true, in_bg, in_pipeline);
            }
            IrStatement::BraceGroup(prog) => {
                self.lower_program(prog, in_cond, in_sub, in_bg, in_pipeline);
            }
        }
    }

    // Lower a list of pipelines joined by `&&`, `||`, `;`, or `&`.
    fn lower_list(
        &mut self,
        list: &IrList,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) {
        let list_has_cond = list.rest.iter().any(|(op, _)| {
            matches!(
                op,
                abalone_syntax::ir::IrListOp::And | abalone_syntax::ir::IrListOp::Or
            )
        });
        let list_has_bg = list
            .rest
            .iter()
            .any(|(op, _)| matches!(op, abalone_syntax::ir::IrListOp::Background));
        if list_has_cond {
            self.has_conditionals = true;
        }
        if list_has_bg {
            self.has_background = true;
        }

        let cond = in_cond || list_has_cond;
        let bg = in_bg || list_has_bg;
        self.lower_pipeline(&list.first, cond, in_sub, bg, in_pipeline);
        for (_, pl) in &list.rest {
            self.lower_pipeline(pl, cond, in_sub, bg, in_pipeline);
        }
    }

    // Lower a pipeline of commands and compound statements.
    #[allow(clippy::too_many_arguments)]
    fn push_pipeline_carrier(
        &mut self,
        anchors: &[OccurrenceId],
        truncated: bool,
        overflow: bool,
        descriptor_unknown: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) {
        let intents = vec![IntentKind::ControlFlowCheck];
        let mut effects = effects_from_intents(
            ":pipeline",
            None,
            false,
            EffectInputs {
                intents: &intents,
                positional: &[],
                env_keys: &[],
                raw_args: &[],
                unresolved_network_targets: &[],
            },
        );
        if overflow || truncated {
            effects.push(Effect::Unknown {
                reason: CANONICAL_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }
        if descriptor_unknown {
            effects.push(Effect::Unknown {
                reason: DYNAMIC_DESCRIPTOR_UNKNOWN_REASON.to_string(),
            });
        }
        let carrier_index = self.intents.len();
        self.push_intent(CommandIntent {
            program: ":pipeline".to_string(),
            family: CoreutilFamily::ShellBuiltin,
            intents,
            flavor: EnvironmentFlavor::Auto,
            delegated_program: None,
            remote_hosts: Vec::new(),
            tags: CommandTagSet::EMPTY,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys: Vec::new(),
            redirects: Vec::new(),
            variables_used: Vec::new(),
            has_variable: false,
            has_command_sub: false,
            in_pipeline,
            in_conditional: in_cond,
            in_subshell: in_sub,
            in_background: in_bg,
        });
        if truncated {
            self.canonical.force_incomplete();
        }
        let overflow_before = self.canonical.overflow_count();
        for &anchor in anchors.iter().take(CANONICAL_CARRIER_ANCHOR_LIMIT) {
            let remote = self.ssh_remote_depth > 0;
            if let Some(occurrence) = self.canonical.add_occurrence(
                Some(anchor),
                CanonicalOccurrenceKind::Compound,
                remote,
            ) {
                self.canonical.set_occurrence_metadata(
                    occurrence,
                    ":pipeline",
                    ":pipeline",
                    "",
                    &[],
                    &[],
                    false,
                );
                self.canonical
                    .set_occurrence_command_index(occurrence, carrier_index);
                self.canonical_command_indices.insert(carrier_index);
            }
        }
        if self.canonical.overflow_count() > overflow_before {
            if let Some(intent) = self.intents.get_mut(carrier_index) {
                if !intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason } if reason == CANONICAL_EVIDENCE_OVERFLOW_REASON
                    )
                }) {
                    intent.effects.push(Effect::Unknown {
                        reason: CANONICAL_EVIDENCE_OVERFLOW_REASON.to_string(),
                    });
                }
            }
        }
    }

    fn lower_pipeline(
        &mut self,
        pl: &IrPipeline,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) {
        let is_pipe = in_pipeline || pl.elements.len() > 1;
        if is_pipe {
            self.has_pipes = true;
        }
        let pipeline_intents_start = self.intents.len();
        let mut pipeline_descriptor_owners: HashSet<OccurrenceId> = HashSet::new();
        let mut pipeline_descriptor_unrepresented: Vec<OccurrenceId> = Vec::new();
        let pipeline_occurrences_before = self.canonical.graph().occurrences().len();
        let pipeline_endpoints_before = self.canonical.graph().endpoints().len();
        let pipeline_edges_before = self.canonical.graph().edges().len();
        let pipeline_overflow_before = self.canonical.overflow_count();
        let mut element_streams: Vec<Option<(OccurrenceId, CanonicalStreams)>> =
            Vec::with_capacity(pl.elements.len());
        for (element_index, elem) in pl.elements.iter().enumerate() {
            self.pending_pipeline_fds.clear();
            if element_index > 0 {
                self.pending_pipeline_fds.insert(0);
            }
            if element_index + 1 < pl.elements.len() {
                self.pending_pipeline_fds.insert(1);
            }
            match elem {
                IrPipelineElement::Command(cmd) => {
                    let (mut intent, occurrence, pending_requests, delegated_path) =
                        self.lower_command(cmd, is_pipe, in_cond, in_sub, in_bg);
                    if let Some(occurrence) = occurrence {
                        if self.pending_descriptor_unknown.remove(&occurrence) {
                            append_unknown_reason(
                                &mut intent.effects,
                                DYNAMIC_DESCRIPTOR_UNKNOWN_REASON,
                            );
                        }
                    }
                    let mut pending_requests = pending_requests;
                    if element_index > 0 {
                        let mut handled_static_pipe = false;
                        if let Some(IrPipelineElement::Command(left_cmd)) =
                            pl.elements.get(element_index - 1)
                        {
                            if let Some((script, printf_route)) =
                                shell_pipe_literal_input(left_cmd, cmd)
                            {
                                handled_static_pipe = true;
                                let nested = self.attach_shell_text(
                                    &mut intent,
                                    &script,
                                    occurrence,
                                    "shell pipe",
                                    self.ssh_remote_depth > 0,
                                );
                                pending_requests.extend(nested);
                                if printf_route {
                                    // `printf` formatting is conservatively
                                    // treated as unresolved shell-pipe input
                                    // even when its literal format decodes.
                                    mark_unresolved_shell_route(
                                        &mut intent.effects,
                                        "printf shell pipe route is conservatively unresolved",
                                    );
                                }
                            }
                        }
                        if !handled_static_pipe && command_is_shell_stdin(cmd) {
                            mark_unresolved_shell_route(
                                &mut intent.effects,
                                "shell stdin pipeline input is conservatively unresolved",
                            );
                        }
                    }
                    let command_index = self.intents.len();
                    self.push_intent_with_path(intent, delegated_path);
                    for (request_offset, mut request) in pending_requests.into_iter().enumerate() {
                        request.command_index = command_index;
                        request.occurrence_index = request_offset;
                        self.network_requests.push(request);
                    }
                    if let Some(occurrence) = occurrence {
                        self.canonical
                            .set_occurrence_command_index(occurrence, command_index);
                        self.canonical_command_indices.insert(command_index);
                    }
                    let streams = occurrence
                        .and_then(|occurrence| self.canonical_streams.get(&occurrence).cloned());
                    element_streams.push(occurrence.zip(streams));
                }
                IrPipelineElement::Compound { stmt, redirects } => {
                    let overflow_before = self.canonical.overflow_count();
                    let reserved_redirects = self.reserve_redirect_evidence(redirects, false);
                    let group_occurrence = self
                        .canonical_begin_occurrence(canonical_occurrence_kind_for_statement(stmt));
                    let previous_parent = self.canonical_parent;
                    if let Some(occurrence) = group_occurrence {
                        self.canonical_parent = Some(occurrence);
                    }
                    let intents_before = self.intents.len();
                    let mut compound_unresolved_descriptor = false;
                    if let Some(occurrence) = group_occurrence {
                        compound_unresolved_descriptor = self.canonical_record_redirects(
                            occurrence,
                            redirects,
                            self.dialect,
                            self.ssh_remote_depth > 0,
                        );
                        if let IrStatement::Trap(trap) = stmt.as_ref() {
                            if !trap.redirects.is_empty() {
                                let unresolved = self.canonical_record_redirects(
                                    occurrence,
                                    &trap.redirects,
                                    self.dialect,
                                    self.ssh_remote_depth > 0,
                                );
                                self.pre_recorded_trap_redirects
                                    .insert(occurrence, unresolved);
                            }
                        }
                        if pl.pipes.get(element_index) == Some(&IrPipelineOp::PipeBoth) {
                            if let Some(mut stored) =
                                self.canonical_streams.get(&occurrence).cloned()
                            {
                                self.canonical_apply_pipeline_both(occurrence, &mut stored);
                                self.canonical_streams.insert(occurrence, stored);
                            }
                        }
                    }
                    self.lower_statement(stmt, in_cond, in_sub, in_bg, is_pipe);
                    let trailing = self.lower_trailing_redirect_intents(
                        redirects,
                        is_pipe,
                        in_cond,
                        in_sub,
                        in_bg,
                        reserved_redirects,
                    );
                    let intents_after = self.intents.len();
                    let compound_dynamic_heredoc = redirects.iter().any(|redirect| {
                        redirect.here_doc_expanding
                            && redirect
                                .here_doc_body
                                .as_deref()
                                .is_some_and(dynamic_heredoc_body)
                    });
                    if compound_dynamic_heredoc {
                        let depth = self.substitution_depth;
                        self.append_dynamic_structural_unknown(
                            intents_before,
                            intents_after,
                            depth,
                            ":redirect",
                            "dynamic here-document content is not resolvable",
                            is_pipe,
                            in_cond,
                            in_sub,
                            in_bg,
                        );
                    }
                    if let Some(occurrence) = group_occurrence {
                        if compound_unresolved_descriptor {
                            pipeline_descriptor_owners.insert(occurrence);
                            let has_immediate_recipient = trailing.synthetic_carrier.is_some()
                                || (intents_before..intents_after).any(|index| {
                                    self.intent_substitution_depths[index]
                                        == self.substitution_depth
                                });
                            if !has_immediate_recipient {
                                pipeline_descriptor_unrepresented.push(occurrence);
                            }
                        }
                        if let Some(index) = trailing.synthetic_carrier {
                            self.canonical
                                .set_occurrence_command_index(occurrence, index);
                            self.canonical_command_indices.insert(index);
                            self.canonical.set_occurrence_metadata(
                                occurrence,
                                ":redirect",
                                ":redirect",
                                "",
                                &[],
                                &[],
                                false,
                            );
                        } else if !matches!(stmt.as_ref(), IrStatement::Trap(_)) {
                            self.canonical.set_occurrence_metadata(
                                occurrence,
                                "",
                                "",
                                "",
                                &[],
                                &[],
                                false,
                            );
                        }
                        if canonical_group_connects_body(stmt) {
                            let conservative = !matches!(
                                stmt.as_ref(),
                                IrStatement::Subshell(_) | IrStatement::BraceGroup(_)
                            );
                            self.canonical_connect_group_body(occurrence, conservative);
                        }
                    }
                    let overflow_after = self.canonical.overflow_count();
                    for index in intents_before..intents_after {
                        append_canonical_overflow(
                            overflow_before,
                            overflow_after,
                            &mut self.intents[index].effects,
                        );
                        if compound_unresolved_descriptor {
                            let is_carrier = match trailing.synthetic_carrier {
                                Some(carrier) => carrier == index,
                                None => {
                                    self.intent_substitution_depths[index]
                                        == self.substitution_depth
                                }
                            };
                            if is_carrier {
                                append_unknown_reason(
                                    &mut self.intents[index].effects,
                                    DYNAMIC_DESCRIPTOR_UNKNOWN_REASON,
                                );
                            }
                        }
                    }
                    self.canonical_parent = previous_parent;
                    let streams = group_occurrence
                        .and_then(|occurrence| self.canonical_streams.get(&occurrence).cloned());
                    element_streams.push(group_occurrence.zip(streams));
                }
            }
            self.pending_pipeline_fds.clear();
        }
        let element_count = element_streams.len();
        for (index, entry) in element_streams.iter_mut().enumerate() {
            if let Some((occurrence, streams)) = entry.as_mut() {
                let first = index == 0;
                let last = index + 1 == element_count;
                let stderr_consumed_by_pipe = pl.pipes.get(index) == Some(&IrPipelineOp::PipeBoth);
                if stderr_consumed_by_pipe {
                    // `|&` implies `2>&1` after explicit redirects, so its
                    // active stderr open is superseded just like an explicit
                    // descriptor duplication.
                    self.canonical_weaken_active_redirect_edges(streams, &[2]);
                    streams.active_redirect_edges.remove(&2);
                    let occurrence = *occurrence;
                    if let Some(stored) = self.canonical_streams.get_mut(&occurrence) {
                        stored.active_redirect_edges.remove(&2);
                    }
                }
                let occurrence = *occurrence;
                self.canonical_set_pipeline_exposure(occurrence, first, last);
            }
        }
        let remote = self.ssh_remote_depth > 0;
        self.canonical_connect_pipeline(&pl.pipes, &element_streams, remote);
        for (index, entry) in element_streams.iter_mut().enumerate() {
            if pl.pipes.get(index) != Some(&IrPipelineOp::PipeBoth) {
                continue;
            }
            if let Some((occurrence, streams)) = entry.as_mut() {
                let stdout_binding = streams.bindings.get(&1).copied().flatten();
                let occurrence = *occurrence;
                if let Some(target) = stdout_binding {
                    if target != streams.stdout {
                        let edge_remote = remote
                            || self
                                .canonical
                                .graph()
                                .occurrences()
                                .get(occurrence)
                                .is_some_and(|occurrence| occurrence.remote);
                        let target_label = self
                            .canonical
                            .graph()
                            .endpoints()
                            .get(target)
                            .map(|endpoint| endpoint.value.clone())
                            .unwrap_or_default();
                        if let Some(provenance) = self.canonical.add_provenance(
                            occurrence,
                            "2>&",
                            &target_label,
                            edge_remote,
                        ) {
                            let _ = self.canonical_add_edge(
                                occurrence,
                                CanonicalOperation::StreamTransfer,
                                streams.stderr,
                                target,
                                provenance,
                                CanonicalAccessMode::Transfer,
                                false,
                                CanonicalCertainty::Possible,
                                false,
                                edge_remote,
                            );
                        }
                    }
                } else if let Some(unknown) = self.canonical.add_endpoint(
                    CanonicalEndpointKind::Unknown,
                    Some(occurrence),
                    "1",
                    true,
                ) {
                    let edge_remote = remote
                        || self
                            .canonical
                            .graph()
                            .occurrences()
                            .get(occurrence)
                            .is_some_and(|occurrence| occurrence.remote);
                    if let Some(provenance) =
                        self.canonical
                            .add_provenance(occurrence, "2>&", "1", edge_remote)
                    {
                        let _ = self.canonical_add_edge(
                            occurrence,
                            CanonicalOperation::Modify,
                            streams.stderr,
                            unknown,
                            provenance,
                            CanonicalAccessMode::Duplicate,
                            false,
                            CanonicalCertainty::Unresolved,
                            true,
                            edge_remote,
                        );
                    }
                }
                streams.bindings.insert(2, stdout_binding);
                if let Some(mut stored) = self.canonical_streams.get(&occurrence).cloned() {
                    let _ = stdout_binding;
                    self.canonical_apply_pipeline_both(occurrence, &mut stored);
                    self.canonical_streams.insert(occurrence, stored);
                }
            }
        }
        let pipeline_edges_after = self.canonical.graph().edges().len();
        let pipeline_overflow_after = self.canonical.overflow_count();
        let pipeline_overflow = pipeline_overflow_after > pipeline_overflow_before;
        let pipeline_intents_end = self.intents.len();
        let mut orphan_anchors = Vec::new();
        let mut anchors_truncated = false;
        let mut descriptor_orphan_omitted = false;
        if pipeline_edges_after > pipeline_edges_before {
            let graph = self.canonical.graph();
            let pending_commands = &self.pending_command_occurrences;
            let intent_range = pipeline_intents_start..pipeline_intents_end;
            let mut represented = HashSet::new();
            for occurrence in &graph.occurrences()[pipeline_occurrences_before..] {
                if occurrence
                    .command_index
                    .is_some_and(|index| intent_range.contains(&index))
                {
                    let mut current = Some(occurrence.id);
                    let mut depth = 0usize;
                    while let Some(id) = current {
                        if !represented.insert(id) {
                            break;
                        }
                        let Some(node) = graph.occurrences().get(id) else {
                            break;
                        };
                        current = node.parent;
                        depth += 1;
                        if depth > graph.occurrences().len() {
                            break;
                        }
                    }
                }
            }
            let is_capture = |operator: &str| matches!(operator, "$(...)" | "<(...)" | ">(...)");
            let needs_exposure = graph.edges()[pipeline_edges_before..].iter().any(|edge| {
                let Some(provenance) = graph.provenance().get(edge.provenance) else {
                    return false;
                };
                is_capture(&provenance.operator)
                    && graph
                        .occurrences()
                        .get(provenance.occurrence)
                        .is_some_and(|occurrence| occurrence.command_index.is_none())
            });
            let (exposed_output, exposed_input) = if needs_exposure {
                let mut owners_with_endpoints = HashSet::new();
                for endpoint in &graph.endpoints()[pipeline_endpoints_before..] {
                    if let Some(owner) = endpoint.owner {
                        owners_with_endpoints.insert(owner);
                    }
                }
                let mut exposure_owners = HashSet::new();
                for occurrence in &graph.occurrences()[pipeline_occurrences_before..] {
                    if occurrence
                        .command_index
                        .is_some_and(|index| intent_range.contains(&index))
                    {
                        exposure_owners.insert(occurrence.id);
                        if !owners_with_endpoints.contains(&occurrence.id) {
                            if let Some(parent) = occurrence.parent {
                                exposure_owners.insert(parent);
                            }
                        }
                    }
                }
                let mut outgoing: HashMap<EndpointId, Vec<EndpointId>> = HashMap::new();
                let mut incoming: HashMap<EndpointId, Vec<EndpointId>> = HashMap::new();
                for edge in &graph.edges()[pipeline_edges_before..] {
                    if graph
                        .provenance()
                        .get(edge.provenance)
                        .is_some_and(|provenance| provenance.operator == "compound")
                    {
                        outgoing.entry(edge.source).or_default().push(edge.target);
                        incoming.entry(edge.target).or_default().push(edge.source);
                    }
                }
                let mut stdout_starts = Vec::new();
                let mut stdin_starts = Vec::new();
                let mut directions = explicit_directions_for(
                    &graph.edges()[pipeline_edges_before..],
                    graph.provenance(),
                );
                for id in pipeline_endpoints_before..graph.endpoints().len() {
                    if let Some(&input) = graph.direction_overrides().get(&id) {
                        directions.set(id, input);
                    }
                }
                for (id, endpoint) in graph.endpoints()[pipeline_endpoints_before..]
                    .iter()
                    .enumerate()
                {
                    let id = pipeline_endpoints_before + id;
                    if endpoint.kind == CanonicalEndpointKind::Stream
                        && endpoint
                            .owner
                            .is_some_and(|owner| exposure_owners.contains(&owner))
                    {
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
                let mut exposed_output = HashSet::new();
                let mut seen = HashSet::new();
                let mut stack = stdout_starts;
                while let Some(endpoint) = stack.pop() {
                    if !seen.insert(endpoint) {
                        continue;
                    }
                    exposed_output.insert(endpoint);
                    if let Some(next) = outgoing.get(&endpoint) {
                        stack.extend(next.iter().copied());
                    }
                }
                let mut exposed_input = HashSet::new();
                let mut seen = HashSet::new();
                let mut stack = stdin_starts;
                while let Some(endpoint) = stack.pop() {
                    if !seen.insert(endpoint) {
                        continue;
                    }
                    exposed_input.insert(endpoint);
                    if let Some(previous) = incoming.get(&endpoint) {
                        stack.extend(previous.iter().copied());
                    }
                }
                (exposed_output, exposed_input)
            } else {
                (HashSet::new(), HashSet::new())
            };
            for edge in &graph.edges()[pipeline_edges_before..] {
                let Some(provenance) = graph.provenance().get(edge.provenance) else {
                    continue;
                };
                if provenance.operator == "compound" {
                    continue;
                }
                let owner = provenance.occurrence;
                let is_represented = match graph.occurrences().get(owner) {
                    Some(occurrence) if occurrence.command_index.is_some() => true,
                    Some(_) if is_capture(&provenance.operator) => {
                        let mut current = Some(owner);
                        let mut depth = 0usize;
                        let mut indexed_ancestor = false;
                        while let Some(id) = current {
                            let Some(node) = graph.occurrences().get(id) else {
                                break;
                            };
                            if node.command_index.is_some() || pending_commands.contains(&id) {
                                indexed_ancestor = true;
                                break;
                            }
                            current = node.parent;
                            depth += 1;
                            if depth > graph.occurrences().len() {
                                break;
                            }
                        }
                        indexed_ancestor || {
                            let source_owner = graph
                                .endpoints()
                                .get(edge.source)
                                .and_then(|endpoint| endpoint.owner);
                            let target_owner = graph
                                .endpoints()
                                .get(edge.target)
                                .and_then(|endpoint| endpoint.owner);
                            (source_owner == Some(owner) && exposed_output.contains(&edge.source))
                                || (target_owner == Some(owner)
                                    && exposed_input.contains(&edge.target))
                        }
                    }
                    Some(occurrence) => {
                        if represented.contains(&owner) {
                            true
                        } else {
                            let mut current = Some(occurrence.id);
                            let mut depth = 0usize;
                            let mut found = false;
                            while let Some(id) = current {
                                let Some(node) = graph.occurrences().get(id) else {
                                    break;
                                };
                                if node
                                    .command_index
                                    .is_some_and(|index| intent_range.contains(&index))
                                    || pending_commands.contains(&id)
                                {
                                    found = true;
                                    break;
                                }
                                current = node.parent;
                                depth += 1;
                                if depth > graph.occurrences().len() {
                                    break;
                                }
                            }
                            found
                        }
                    }
                    None => true,
                };
                if !is_represented && !orphan_anchors.contains(&owner) {
                    if orphan_anchors.len() >= CANONICAL_CARRIER_ANCHOR_LIMIT {
                        anchors_truncated = true;
                        if pipeline_descriptor_owners.contains(&owner) {
                            descriptor_orphan_omitted = true;
                        }
                    } else {
                        orphan_anchors.push(owner);
                    }
                }
            }
        }
        if pipeline_overflow && pipeline_intents_end > pipeline_intents_start {
            for index in pipeline_intents_start..pipeline_intents_end {
                append_canonical_overflow(
                    pipeline_overflow_before,
                    pipeline_overflow_after,
                    &mut self.intents[index].effects,
                );
            }
        }
        if !pipeline_descriptor_owners.is_empty() {
            if !self.pending_command_occurrences.is_empty() {
                for &pending in &self.pending_command_occurrences {
                    self.pending_descriptor_unknown.insert(pending);
                }
            } else {
                for &owner in &pipeline_descriptor_unrepresented {
                    if !orphan_anchors.contains(&owner) {
                        if orphan_anchors.len() >= CANONICAL_CARRIER_ANCHOR_LIMIT {
                            anchors_truncated = true;
                            if pipeline_descriptor_owners.contains(&owner) {
                                descriptor_orphan_omitted = true;
                            }
                        } else {
                            orphan_anchors.push(owner);
                        }
                    }
                }
            }
        }
        let descriptor_unknown_anchor = !pipeline_descriptor_owners.is_empty()
            && (orphan_anchors
                .iter()
                .any(|owner| pipeline_descriptor_owners.contains(owner))
                || descriptor_orphan_omitted);
        if !orphan_anchors.is_empty()
            || anchors_truncated
            || (pipeline_intents_end == pipeline_intents_start
                && (pipeline_overflow || descriptor_unknown_anchor))
        {
            self.push_pipeline_carrier(
                &orphan_anchors,
                anchors_truncated,
                pipeline_overflow,
                descriptor_unknown_anchor,
                in_cond,
                in_sub,
                in_bg,
                is_pipe,
            );
        }
    }

    // First redirect-evidence phase: reserve effectful targets in source order
    // before recursively lowering nested substitutions or descending into
    // enclosing handler/compound bodies, so nested metadata charging cannot
    // starve an enclosing write/read/network target. Nested substitutions still
    // lower once each, in source order, before deferred metadata targets and
    // variable names are charged in the second phase.
    fn reserve_redirect_evidence(
        &mut self,
        redirects: &[IrRedirect],
        split_effect_free: bool,
    ) -> RedirectReservation {
        let mut primary = RedirectGroup::new();
        let mut effectful = RedirectGroup::new();
        for (index, r) in redirects.iter().enumerate() {
            let is_effect_free = redirect_is_effect_free_ir(r, self.dialect);
            let group: &mut RedirectGroup = if split_effect_free && !is_effect_free {
                &mut effectful
            } else {
                &mut primary
            };
            group.observe_index(index);
            if !is_effect_free {
                let reservation = self
                    .reserved_effectful_targets
                    .remove(&Self::redirect_reservation_key(r));
                let (target, target_truncated) = bounded_redirect_target(&r.target);
                let lowered = lower_redirect_with_target(r, self.dialect, target);
                group.record_effectful(index, lowered, target_truncated, reservation);
            }
        }
        // Enclosing redirect targets may contain nested substitutions with
        // their own effectful redirects. Pre-reserve those targets before the
        // caller descends into a compound/trap body so body metadata charging
        // cannot starve a known nested write/read/network target. Target
        // substitutions are still lowered later in source order, and the
        // reservations are consumed without charging the shared budget twice.
        if !self.redirect_target_prescan_active {
            for r in redirects {
                self.pre_reserve_word_subs(&r.target);
            }
        }
        RedirectReservation {
            primary,
            effectful,
            split_effect_free,
        }
    }

    fn redirect_reservation_key(r: &IrRedirect) -> usize {
        std::ptr::from_ref(r) as usize
    }

    // Reserve effectful redirect targets reachable through nested substitutions
    // of an enclosing redirect target, before any sibling substitution commits
    // metadata budget. The real redirect-evidence phase consumes these
    // reservations instead of charging the shared budget again.
    fn pre_reserve_redirects_effectful(&mut self, redirects: &[IrRedirect]) {
        let mut limits = RedirectEvidenceLimits::new();
        for r in redirects {
            if redirect_is_effect_free_ir(r, self.dialect) {
                continue;
            }
            let key = Self::redirect_reservation_key(r);
            let existing = self.reserved_effectful_targets.get(&key).copied();
            let target_len = display_text_len(&r.target);
            let outcome = if target_len > REDIRECT_TARGET_MAX_BYTES {
                limits.overflow = true;
                EffectfulReservation::LocalOverflow
            } else {
                match limits.reserve_local(target_len) {
                    Some(copy_bytes) => match existing {
                        Some(existing @ EffectfulReservation::Reserved { .. }) => {
                            limits.commit_local(copy_bytes);
                            existing
                        }
                        Some(existing @ EffectfulReservation::BudgetExhausted)
                        | Some(existing @ EffectfulReservation::LocalOverflow) => {
                            limits.overflow = true;
                            existing
                        }
                        None => {
                            if crate::budget::try_consume_synthesis_budget(copy_bytes) {
                                limits.commit_local(copy_bytes);
                                EffectfulReservation::Reserved { copy_bytes }
                            } else {
                                limits.overflow = true;
                                EffectfulReservation::BudgetExhausted
                            }
                        }
                    },
                    None => EffectfulReservation::LocalOverflow,
                }
            };
            if existing.is_none() {
                self.reserved_effectful_targets.insert(key, outcome);
            }
        }
    }

    fn pre_reserve_word_subs(&mut self, word: &IrWord) {
        for part in &word.parts {
            self.pre_reserve_part_subs(part);
        }
    }

    fn pre_reserve_part_subs(&mut self, part: &IrWordPart) {
        use abalone_syntax::ir::VarModifier;
        match part {
            IrWordPart::CommandSub(prog) | IrWordPart::ProcessSub { program: prog, .. } => {
                self.pre_reserve_program_effectful(prog);
            }
            IrWordPart::DoubleQuoted(parts) => {
                for inner in parts {
                    self.pre_reserve_part_subs(inner);
                }
            }
            IrWordPart::Variable(variable) => {
                if let Some(modifier) = &variable.modifier {
                    let parts = match modifier {
                        VarModifier::Default(parts)
                        | VarModifier::Assign(parts)
                        | VarModifier::Error(parts)
                        | VarModifier::Alt(parts) => parts,
                    };
                    for inner in parts {
                        self.pre_reserve_part_subs(inner);
                    }
                }
            }
            IrWordPart::Literal(_)
            | IrWordPart::SingleQuoted(_)
            | IrWordPart::AnsiCQuoted(_)
            | IrWordPart::Arithmetic(_) => {}
        }
    }

    // Mirror lowering's source-order traversal, reserving only effectful
    // redirect targets so later sibling metadata cannot starve them.
    fn pre_reserve_program_effectful(&mut self, prog: &IrProgram) {
        for stmt in &prog.statements {
            self.pre_reserve_statement_effectful(stmt);
        }
    }

    fn pre_reserve_statement_effectful(&mut self, stmt: &IrStatement) {
        match stmt {
            IrStatement::List(list) => self.pre_reserve_list_effectful(list),
            IrStatement::If(ir_if) => {
                for (cond, body) in &ir_if.branches {
                    self.pre_reserve_program_effectful(cond);
                    self.pre_reserve_program_effectful(body);
                }
                if let Some(else_b) = &ir_if.else_branch {
                    self.pre_reserve_program_effectful(else_b);
                }
            }
            IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                if let Some(items) = &ir_for.items {
                    for item in items {
                        self.pre_reserve_word_subs(item);
                    }
                }
                self.pre_reserve_program_effectful(&ir_for.body);
            }
            IrStatement::ArithmeticFor { body, .. } => self.pre_reserve_program_effectful(body),
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                self.pre_reserve_program_effectful(&lp.condition);
                self.pre_reserve_program_effectful(&lp.body);
            }
            IrStatement::Repeat(rep) => {
                self.pre_reserve_word_subs(&rep.count);
                self.pre_reserve_program_effectful(&rep.body);
            }
            IrStatement::Case(ir_case) => {
                self.pre_reserve_word_subs(&ir_case.word);
                for arm in &ir_case.arms {
                    for pattern in &arm.patterns {
                        self.pre_reserve_word_subs(pattern);
                    }
                    self.pre_reserve_program_effectful(&arm.body);
                }
            }
            IrStatement::Function(func) => self.pre_reserve_statement_effectful(&func.body),
            IrStatement::Coproc { body, .. } => self.pre_reserve_statement_effectful(body),
            IrStatement::Trap(trap) => {
                self.pre_reserve_redirects_effectful(&trap.redirects);
                for assignment in &trap.env_assignments {
                    self.pre_reserve_word_subs(&assignment.value);
                }
                match &trap.action {
                    abalone_syntax::ir::TrapAction::Handler(prog) => {
                        self.pre_reserve_program_effectful(prog);
                    }
                    abalone_syntax::ir::TrapAction::Dynamic(word) => {
                        self.pre_reserve_word_subs(word);
                    }
                    abalone_syntax::ir::TrapAction::Reset
                    | abalone_syntax::ir::TrapAction::Ignore
                    | abalone_syntax::ir::TrapAction::List => {}
                }
                for r in &trap.redirects {
                    self.pre_reserve_word_subs(&r.target);
                }
            }
            IrStatement::Arithmetic(_) => {}
            IrStatement::ExtendedTest(words) => {
                for word in words {
                    self.pre_reserve_word_subs(word);
                }
            }
            IrStatement::Subshell(prog) | IrStatement::BraceGroup(prog) => {
                self.pre_reserve_program_effectful(prog);
            }
        }
    }

    fn pre_reserve_list_effectful(&mut self, list: &IrList) {
        self.pre_reserve_pipeline_effectful(&list.first);
        for (_, pipeline) in &list.rest {
            self.pre_reserve_pipeline_effectful(pipeline);
        }
    }

    fn pre_reserve_pipeline_effectful(&mut self, pipeline: &IrPipeline) {
        for elem in &pipeline.elements {
            match elem {
                IrPipelineElement::Command(cmd) => self.pre_reserve_command_effectful(cmd),
                IrPipelineElement::Compound { stmt, redirects } => {
                    self.pre_reserve_redirects_effectful(redirects);
                    self.pre_reserve_statement_effectful(stmt);
                    for r in redirects {
                        self.pre_reserve_word_subs(&r.target);
                    }
                }
            }
        }
    }

    fn pre_reserve_command_effectful(&mut self, cmd: &IrCommand) {
        let redirect_only =
            cmd.program.is_none() && cmd.env_assignments.is_empty() && !cmd.redirects.is_empty();
        if redirect_only {
            self.pre_reserve_redirects_effectful(&cmd.redirects);
            for r in &cmd.redirects {
                self.pre_reserve_word_subs(&r.target);
            }
            return;
        }
        if let Some(prog) = &cmd.program {
            self.pre_reserve_word_subs(prog);
        }
        for env in &cmd.env_assignments {
            self.pre_reserve_word_subs(&env.value);
        }
        for arg in &cmd.args {
            self.pre_reserve_word_subs(arg);
        }
        for r in &cmd.redirects {
            self.pre_reserve_word_subs(&r.target);
        }
    }

    // Callers pre-reserve nested effectful redirect targets reachable through
    // these target substitutions (`reserve_redirect_evidence` for
    // compound/trap/redirect-only redirects and `lower_command` for ordinary
    // commands) before lowering any sibling metadata; this helper only lowers
    // the substitutions once in emission order while suppressing redundant
    // nested pre-scans.
    fn lower_redirect_target_substitutions(
        &mut self,
        redirects: &[IrRedirect],
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        let previous_prescan = self.redirect_target_prescan_active;
        let previous_redirect_process = self.redirect_target_process_redirect;
        let previous_substitution_depth = self.redirect_target_substitution_depth;
        self.redirect_target_prescan_active = true;
        for r in redirects {
            let key = r as *const IrRedirect as usize;
            self.redirect_target_process_redirect = Some(key);
            self.redirect_target_substitution_depth = 0;
            self.lower_nested_subs(&r.target, in_cond, in_sub, in_bg);
            self.redirect_target_process_redirect = previous_redirect_process;
            self.redirect_target_substitution_depth = previous_substitution_depth;
        }
        self.redirect_target_prescan_active = previous_prescan;
    }

    fn begin_redirect_evidence(
        &mut self,
        redirects: &[IrRedirect],
        split_effect_free: bool,
        nested_subs: Option<(bool, bool, bool)>,
    ) -> (RedirectGroup, RedirectGroup) {
        let RedirectReservation {
            primary, effectful, ..
        } = self.reserve_redirect_evidence(redirects, split_effect_free);
        if let Some((in_cond, in_sub, in_bg)) = nested_subs {
            self.lower_redirect_target_substitutions(redirects, in_cond, in_sub, in_bg);
        }
        (primary, effectful)
    }

    // Lower redirects attached to a compound statement or trap builtin.
    // Effectful redirects produce one synthetic `:redirect` intent. For traps
    // (`split_effect_free`), effect-free descriptor/here-string/here-document
    // redirects are returned separately so their records and dynamic evidence
    // stay on action carriers even when a write redirect also emits a synthetic
    // intent; compounds keep all redirected records on the synthetic intent.
    // Effectful targets were already reserved by the caller before descending
    // into the handler or compound body.
    fn lower_trailing_redirect_intents(
        &mut self,
        redirects: &[IrRedirect],
        in_pipeline: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        reserved: RedirectReservation,
    ) -> TrailingRedirectResult {
        if redirects.is_empty() {
            return TrailingRedirectResult {
                synthetic_carrier: None,
                evidence: None,
            };
        }
        let RedirectReservation {
            mut primary,
            mut effectful,
            split_effect_free,
        } = reserved;
        self.lower_redirect_target_substitutions(redirects, in_cond, in_sub, in_bg);
        if split_effect_free {
            finish_redirect_evidence(redirects, self.dialect, true, &mut primary, &mut effectful);
            effectful.finalize();
            primary.finalize();
            let effectful = effectful.into_evidence();
            let mut synthetic_carrier = None;
            if !effectful.redirects.is_empty() || effectful.overflow {
                let mut intents = redirect_intents_only(&effectful.redirects);
                if intents.is_empty() && effectful.overflow {
                    intents.push(IntentKind::ControlFlowCheck);
                }
                if !intents.is_empty() {
                    synthetic_carrier = Some(self.push_synthetic_redirect_intent(
                        intents,
                        effectful,
                        in_pipeline,
                        in_cond,
                        in_sub,
                        in_bg,
                    ));
                }
            }
            let effect_free = primary.into_evidence();
            let evidence = if effect_free.redirects.is_empty() && !effect_free.overflow {
                None
            } else {
                Some(effect_free)
            };
            return TrailingRedirectResult {
                synthetic_carrier,
                evidence,
            };
        }
        // Metadata-only compounds are discarded unless they would exceed the
        // local caps or contain truncated targets; probe those bounds before
        // spending aggregate metadata budget.
        let has_effectful = primary.has_effectful_records() || primary.has_overflow();
        if !has_effectful && !redirect_metadata_exceeds_local_limits(redirects) {
            return TrailingRedirectResult {
                synthetic_carrier: None,
                evidence: None,
            };
        }
        finish_redirect_evidence(redirects, self.dialect, false, &mut primary, &mut effectful);
        primary.finalize();
        let mut intents = redirect_intents_only(&primary.redirects);
        if !intents.is_empty() || primary.has_overflow() {
            if intents.is_empty() {
                intents.push(IntentKind::ControlFlowCheck);
            }
            let combined = primary.into_evidence();
            let carrier = self.push_synthetic_redirect_intent(
                intents,
                combined,
                in_pipeline,
                in_cond,
                in_sub,
                in_bg,
            );
            return TrailingRedirectResult {
                synthetic_carrier: Some(carrier),
                evidence: None,
            };
        }
        TrailingRedirectResult {
            synthetic_carrier: None,
            evidence: Some(primary.into_evidence()),
        }
    }

    fn push_synthetic_redirect_intent(
        &mut self,
        intents: Vec<IntentKind>,
        evidence: RedirectEvidence,
        in_pipeline: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
    ) -> usize {
        let RedirectEvidence {
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = evidence;
        let has_variable = has_variable || !variables_used.is_empty();
        let intents = if intents.is_empty() {
            vec![IntentKind::ControlFlowCheck]
        } else {
            intents
        };
        let mut effects = effects_from_intents(
            ":redirect",
            None,
            false,
            EffectInputs {
                intents: &intents,
                positional: &[],
                env_keys: &[],
                raw_args: &[],
                unresolved_network_targets: &[],
            },
        );
        if overflow {
            effects.push(Effect::Unknown {
                reason: TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }
        let index = self.intents.len();
        self.push_intent(CommandIntent {
            program: ":redirect".to_string(),
            family: CoreutilFamily::ShellBuiltin,
            intents,
            flavor: EnvironmentFlavor::Auto,
            delegated_program: None,
            remote_hosts: Vec::new(),
            tags: CommandTagSet::EMPTY,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys: Vec::new(),
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            in_pipeline,
            in_conditional: in_cond,
            in_subshell: in_sub,
            in_background: in_bg,
        });
        index
    }

    // Collect policy-visible evidence for leading trap prefix assignments:
    // assignment keys, variables referenced by their values, and command
    // substitution presence. Scalar values themselves are not synthesized.
    fn trap_env_assignment_evidence(
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
    ) -> TrapEnvEvidence {
        let mut evidence = TrapEnvEvidence::empty();
        let mut key_limits = TrapEvidenceLimits::new();
        let mut var_limits = TrapEvidenceLimits::new();
        let mut keys_seen: HashSet<&str> = HashSet::new();
        let mut vars_seen: HashSet<String> = HashSet::new();
        for assignment in env_assignments {
            if !keys_seen.contains(assignment.key.as_str())
                && key_limits.charge(assignment.key.len())
            {
                keys_seen.insert(assignment.key.as_str());
                evidence.env_keys.push(assignment.key.clone());
            }
            collect_trap_word_evidence(
                &assignment.value,
                &mut evidence,
                &mut var_limits,
                &mut vars_seen,
            );
        }
        evidence.overflow = key_limits.overflow || var_limits.overflow;
        evidence
    }

    fn merge_trap_env_evidence(
        intent: &mut CommandIntent,
        evidence: TrapEnvEvidence,
        prepend_variables: bool,
    ) {
        let TrapEnvEvidence {
            env_keys,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = evidence;
        let has_variable = has_variable || !variables_used.is_empty();
        merge_unique_strings(&mut intent.env_keys, &env_keys);
        if prepend_variables && !intent.variables_used.is_empty() {
            let existing = std::mem::take(&mut intent.variables_used);
            merge_unique_strings(&mut intent.variables_used, &variables_used);
            merge_unique_strings(&mut intent.variables_used, &existing);
        } else {
            merge_unique_strings(&mut intent.variables_used, &variables_used);
        }
        if let Some(Effect::EnvMutation { keys }) = intent
            .effects
            .iter_mut()
            .find(|effect| matches!(effect, Effect::EnvMutation { .. }))
        {
            merge_unique_strings(keys, &env_keys);
        } else {
            intent.effects.push(Effect::EnvMutation {
                keys: env_keys.clone(),
            });
        }
        if overflow {
            intent.effects.push(Effect::Unknown {
                reason: TRAP_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }
        intent.has_variable |= has_variable;
        intent.has_command_sub |= has_command_sub;
    }

    // Attach leading trap prefix assignments once, to the first handler-depth
    // command intent, merging input-sized key lists through hash-backed
    // membership. Other handler-depth intents in the handler range receive only
    // a key-free env_mutation marker so Cedar env_mutation policies still see
    // the inherited mutation without multiplying prefix keys across every
    // command. Nested substitution intents are lowered at a deeper substitution
    // depth and never inherit handler prefix evidence. `end` bounds the range
    // so synthetic redirect intents emitted for the trap's own redirects are
    // not treated as handler commands.
    fn attach_trap_env_assignment_evidence(
        &mut self,
        start: usize,
        end: usize,
        handler_depth: usize,
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
    ) {
        if start >= self.intents.len() {
            return;
        }
        let evidence = Self::trap_env_assignment_evidence(env_assignments);
        let has_variable = evidence.has_variable || !evidence.variables_used.is_empty();
        let has_command_sub = evidence.has_command_sub;
        Self::merge_trap_env_evidence(&mut self.intents[start], evidence, false);
        let end = end.min(self.intents.len());
        for index in start + 1..end {
            if self.intent_substitution_depths[index] != handler_depth {
                continue;
            }
            let intent = &mut self.intents[index];
            if !intent
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. }))
            {
                intent
                    .effects
                    .push(Effect::EnvMutation { keys: Vec::new() });
            }
            intent.has_variable |= has_variable;
            intent.has_command_sub |= has_command_sub;
        }
    }

    // Attach redirect records and dynamic evidence from effect-free redirects
    // (for example here-strings, here-documents, or descriptor-only redirects)
    // to the trap statement's action intents. For static handlers the carrier
    // is the first command intent produced by the handler program itself, not a
    // nested substitution lowered while preparing its arguments; dynamic
    // handlers attach to the `trap` intent. Variable names and redirect records
    // attach once, while only constant-size presence flags reach later handler
    // command intents so handler size cannot multiply owned redirect target
    // strings and nested substitution intents stay unaffected. Overflow fails
    // closed with a static `Effect::Unknown` reason.
    fn attach_trap_redirect_evidence(
        &mut self,
        carrier_range: RedirectCarrier,
        evidence: RedirectEvidence,
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        let RedirectCarrier {
            start,
            end,
            depth: carrier_depth,
        } = carrier_range;
        let RedirectEvidence {
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = evidence;
        let has_variable = has_variable || !variables_used.is_empty();
        let carrier = match carrier_depth {
            Some(depth) => self.first_intent_at_depth(start, end, depth),
            None => (start < end).then_some(start),
        };
        let Some(carrier) = carrier else {
            let intents = vec![IntentKind::ControlFlowCheck];
            let mut effects = effects_from_intents(
                "trap",
                None,
                false,
                EffectInputs {
                    intents: &intents,
                    positional: &[],
                    env_keys: &[],
                    raw_args: &[],
                    unresolved_network_targets: &[],
                },
            );
            if overflow {
                effects.push(Effect::Unknown {
                    reason: TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string(),
                });
            }
            let entry = catalog::lookup_catalog_entry_with_flavor("trap", self.hints.flavor);
            let family = entry
                .as_ref()
                .map(|e| e.family)
                .unwrap_or(CoreutilFamily::ShellBuiltin);
            let flavor = entry
                .as_ref()
                .map(|e| e.flavor)
                .unwrap_or(EnvironmentFlavor::Auto);
            let tags = entry
                .as_ref()
                .map(|e| e.tags)
                .unwrap_or(CommandTagSet::EMPTY);
            self.push_intent(CommandIntent {
                program: "trap".to_string(),
                family,
                intents,
                flavor,
                delegated_program: None,
                remote_hosts: Vec::new(),
                tags,
                effects,
                flags: Vec::new(),
                positional_args: Vec::new(),
                env_keys: Vec::new(),
                redirects,
                variables_used,
                has_variable,
                has_command_sub,
                in_pipeline,
                in_conditional: true,
                in_subshell: in_sub,
                in_background: in_bg,
            });
            return;
        };
        {
            let first = &mut self.intents[carrier];
            merge_unique_strings(&mut first.variables_used, &variables_used);
            first.has_variable |= has_variable;
            first.has_command_sub |= has_command_sub;
            first.redirects.extend(redirects);
            if overflow {
                first.effects.push(Effect::Unknown {
                    reason: TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string(),
                });
            }
        }
        for index in start..end {
            if index == carrier {
                continue;
            }
            let matches_depth =
                carrier_depth.is_none_or(|depth| self.intent_substitution_depths[index] == depth);
            if !matches_depth {
                continue;
            }
            let intent = &mut self.intents[index];
            intent.has_variable |= has_variable;
            intent.has_command_sub |= has_command_sub;
        }
    }

    // Emit a policy-visible `trap` intent slot for actions that have no
    // command intent to carry leading prefix assignments. The placeholder
    // reserves the intent position and reports assignment intent kind without
    // charging prefix evidence yet; `merge_trap_env_evidence` fills in keys,
    // variable evidence, and overflow after nested writes reserve budget.
    fn lower_trap_env_assignment_intent(
        &mut self,
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        if env_assignments.is_empty() {
            return;
        }
        self.push_trap_synthetic_evidence_intent(
            Some(TrapEnvEvidence::empty()),
            None,
            in_pipeline,
            in_sub,
            in_bg,
        );
    }

    // Emit one policy-visible `trap` intent carrying prefix environment
    // assignment evidence and/or effect-free redirect metadata for trap
    // actions that have no handler-depth command intent to carry them. Both
    // kinds of evidence stay on the same intent so Cedar sees the inherited
    // env mutation together with the redirect metadata, with unknown and
    // presence flags merged coherently.
    fn push_trap_synthetic_evidence_intent(
        &mut self,
        env_evidence: Option<TrapEnvEvidence>,
        redirect_evidence: Option<RedirectEvidence>,
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        if env_evidence.is_none() && redirect_evidence.is_none() {
            return;
        }
        let has_env = env_evidence.is_some();
        let mut env_keys = Vec::new();
        let mut variables_used = Vec::new();
        let mut has_variable = false;
        let mut has_command_sub = false;
        let mut redirects = Vec::new();
        let mut unknown_reasons = Vec::new();
        if let Some(env) = env_evidence {
            env_keys = env.env_keys;
            merge_unique_strings(&mut variables_used, &env.variables_used);
            has_variable |= env.has_variable;
            has_command_sub |= env.has_command_sub;
            if env.overflow {
                unknown_reasons.push(TRAP_EVIDENCE_OVERFLOW_REASON.to_string());
            }
        }
        if let Some(redirect) = redirect_evidence {
            merge_unique_strings(&mut variables_used, &redirect.variables_used);
            has_variable |= redirect.has_variable;
            has_command_sub |= redirect.has_command_sub;
            redirects = redirect.redirects;
            if redirect.overflow {
                unknown_reasons.push(TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string());
            }
        }
        let has_variable = has_variable || !variables_used.is_empty();
        let intents = if has_env {
            vec![IntentKind::VariableAssignment]
        } else {
            vec![IntentKind::ControlFlowCheck]
        };
        let mut effects = effects_from_intents(
            "trap",
            None,
            false,
            EffectInputs {
                intents: &intents,
                positional: &[],
                env_keys: &env_keys,
                raw_args: &[],
                unresolved_network_targets: &[],
            },
        );
        if has_env
            && !effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. }))
        {
            effects.push(Effect::EnvMutation { keys: Vec::new() });
        }
        for reason in unknown_reasons {
            effects.push(Effect::Unknown { reason });
        }
        let entry = catalog::lookup_catalog_entry_with_flavor("trap", self.hints.flavor);
        let family = entry
            .as_ref()
            .map(|e| e.family)
            .unwrap_or(CoreutilFamily::ShellBuiltin);
        let flavor = entry
            .as_ref()
            .map(|e| e.flavor)
            .unwrap_or(EnvironmentFlavor::Auto);
        let tags = entry
            .as_ref()
            .map(|e| e.tags)
            .unwrap_or(CommandTagSet::EMPTY);
        self.push_intent(CommandIntent {
            program: "trap".to_string(),
            family,
            intents,
            flavor,
            delegated_program: None,
            remote_hosts: Vec::new(),
            tags,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys,
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            in_pipeline,
            in_conditional: true,
            in_subshell: in_sub,
            in_background: in_bg,
        });
    }

    // Lower a dynamic trap handler conservatively: preserve nested substitutions
    // and emit a policy-visible arbitrary-exec + unknown-effect intent. Prefix
    // env evidence is attached after nested action/redirect substitutions lower
    // so prefix keys cannot starve a known nested write target.
    fn lower_dynamic_trap_handler(
        &mut self,
        word: &IrWord,
        has_env_assignments: bool,
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) -> usize {
        let mut variables_used = Vec::new();
        let mut variables_seen = HashSet::new();
        let mut has_command_sub = false;
        collect_word_effects(
            word,
            &mut variables_used,
            &mut variables_seen,
            &mut has_command_sub,
        );
        let has_variable = !variables_used.is_empty();
        // Effectful targets across the trap prefix assignment values and this
        // action word were pre-reserved together before either lowered, so
        // lowering the action word starts without a second prescan or charge.
        self.lower_nested_subs(word, true, in_sub, in_bg);

        let intents = vec![IntentKind::ArbitraryExec {
            runner: "dynamic trap handler".to_string(),
        }];
        let mut effects = effects_from_intents(
            "trap",
            None,
            false,
            EffectInputs {
                intents: &intents,
                positional: &[],
                env_keys: &[],
                raw_args: &[],
                unresolved_network_targets: &[],
            },
        );
        if has_env_assignments
            && !effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. }))
        {
            effects.push(Effect::EnvMutation { keys: Vec::new() });
        }
        effects.push(Effect::Unknown {
            reason: "dynamic trap handler is not statically resolvable".to_string(),
        });
        let entry = catalog::lookup_catalog_entry_with_flavor("trap", self.hints.flavor);
        let family = entry
            .as_ref()
            .map(|e| e.family)
            .unwrap_or(CoreutilFamily::ShellBuiltin);
        let flavor = entry
            .as_ref()
            .map(|e| e.flavor)
            .unwrap_or(EnvironmentFlavor::Auto);
        let tags = entry
            .as_ref()
            .map(|e| e.tags)
            .unwrap_or(CommandTagSet::EMPTY);
        let trap_index = self.intents.len();
        self.push_intent(CommandIntent {
            program: "trap".to_string(),
            family,
            intents,
            flavor,
            delegated_program: None,
            remote_hosts: Vec::new(),
            tags,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys: Vec::new(),
            redirects: Vec::new(),
            variables_used,
            has_variable,
            has_command_sub,
            in_pipeline,
            in_conditional: true,
            in_subshell: in_sub,
            in_background: in_bg,
        });
        trap_index
    }

    // Lower a single `IrCommand` into a `CommandIntent` with standardized intents and effects.
    fn lower_command(
        &mut self,
        cmd: &IrCommand,
        in_pipeline: bool,
        in_conditional: bool,
        in_subshell: bool,
        in_background: bool,
    ) -> (
        CommandIntent,
        Option<OccurrenceId>,
        Vec<NetworkRequestOccurrence>,
        Option<String>,
    ) {
        let canonical_overflow_before = self.canonical.overflow_count();
        let canonical_occurrence =
            self.canonical_begin_occurrence(CanonicalOccurrenceKind::Command);
        let previous_canonical_parent = self.canonical_parent;
        if let Some(occurrence) = canonical_occurrence {
            self.pending_command_occurrences.push(occurrence);
            self.canonical_parent = Some(occurrence);
        }
        let redirect_only =
            cmd.program.is_none() && cmd.env_assignments.is_empty() && !cmd.redirects.is_empty();
        let program = cmd
            .program
            .as_ref()
            .map(|p| p.display_text())
            .unwrap_or_else(|| {
                if redirect_only {
                    ":redirect".to_string()
                } else {
                    ":assign".to_string()
                }
            });
        let mut flags = cmd.extract_flags();
        let mut positional_args = extract_positional_args(&cmd.args);
        let mut raw_args: Vec<String> = cmd.args.iter().map(IrWord::display_text).collect();
        let mut network_raw_args: Option<Vec<String>> = Some(
            cmd.args
                .iter()
                .map(super::support::render_network_word)
                .collect(),
        );
        let mut env_keys: Vec<String> = cmd.env_assignments.iter().map(|e| e.key.clone()).collect();
        let mut env_keys_seen: HashSet<String> = env_keys.iter().cloned().collect();
        let mut wrapper_env_assignments = false;
        let base_name = program.rsplit('/').next().unwrap_or(&program).to_string();
        if cmd.program.is_some() && base_name == "env" {
            let parsed = parse_env_raw(&raw_args);
            if !parsed.keys.is_empty() {
                wrapper_env_assignments = true;
            }
            for key in parsed.keys {
                if !env_keys_seen.contains(&key) {
                    env_keys_seen.insert(key.clone());
                    env_keys.push(key);
                }
            }
        }
        let mut delegated_program = None;
        let mut wrapper_programs = Vec::new();
        let mut wrapper_unknown_applet = false;
        let mut wrapper_installer_targets = None;
        let mut wrapper_unresolved_runner = None;
        let mut wrapper_network_segments: Vec<(String, Vec<String>)> = Vec::new();
        let mut delegated_path: Option<String> = None;
        if cmd.program.is_some()
            && matches!(
                base_name.as_str(),
                "busybox"
                    | "env"
                    | "sudo"
                    | "doas"
                    | "timeout"
                    | "nohup"
                    | "nice"
                    | "setsid"
                    | "time"
                    | "command"
                    | "watch"
                    | "flock"
                    | "systemd-run"
                    | "xargs"
                    | "docker"
                    | "podman"
                    | "stdbuf"
                    | "builtin"
                    | "taskset"
                    | "ionice"
                    | "chrt"
                    | "kubectl"
                    | "exec"
            )
        {
            if let Some(resolved) = resolve_wrappers(&base_name, &raw_args) {
                flags = resolved.flags;
                positional_args = resolved.positional;
                raw_args = resolved.raw_args;
                network_raw_args = None;
                if !resolved.env_keys.is_empty() {
                    wrapper_env_assignments = true;
                }
                for key in resolved.env_keys {
                    if !env_keys_seen.contains(&key) {
                        env_keys_seen.insert(key.clone());
                        env_keys.push(key);
                    }
                }
                delegated_program = resolved.delegated_program;
                delegated_path = resolved.delegated_path;
                wrapper_programs = resolved.programs;
                wrapper_unknown_applet = resolved.unknown_applet.is_some();
                wrapper_installer_targets = resolved.installer_targets;
                wrapper_unresolved_runner = resolved.unresolved_runner;
                wrapper_network_segments = resolved.network_segments;
            }
        }
        if matches!(
            delegated_program.as_deref().unwrap_or(base_name.as_str()),
            "mapfile" | "readarray"
        ) {
            positional_args = mapfile_operands(&raw_args);
        }

        let variables_used;
        let mut has_command_sub;
        let has_variable;
        let mut redirects;
        let mut redirect_only_overflow = false;

        if redirect_only {
            // Redirect-only commands have no program/args/env words; pre-lower
            // redirect substitutions so nested effects claim the shared budget
            // before metadata targets are charged, then collect redirect
            // targets and variable evidence through the bounded collector
            // instead of retaining unbounded strings.
            let (mut primary, mut effectful) = self.begin_redirect_evidence(
                &cmd.redirects,
                false,
                Some((in_conditional, in_subshell, in_background)),
            );
            finish_redirect_evidence(
                &cmd.redirects,
                self.dialect,
                false,
                &mut primary,
                &mut effectful,
            );
            primary.finalize();
            let evidence = primary.into_evidence();
            redirects = evidence.redirects;
            variables_used = evidence.variables_used;
            has_command_sub = evidence.has_command_sub;
            has_variable = evidence.has_variable;
            redirect_only_overflow = evidence.overflow;
        } else {
            let mut collected_variables = Vec::new();
            let mut variables_seen = HashSet::new();
            has_command_sub = false;

            if let Some(prog) = &cmd.program {
                collect_word_effects(
                    prog,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
            }
            for env in &cmd.env_assignments {
                collect_word_effects(
                    &env.value,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
            }
            for arg in &cmd.args {
                collect_word_effects(
                    arg,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
            }

            redirects = Vec::with_capacity(cmd.redirects.len());
            for r in &cmd.redirects {
                collect_word_effects(
                    &r.target,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
                redirects.push(lower_redirect(r, self.dialect));
            }
            has_variable = !collected_variables.is_empty();
            variables_used = collected_variables;
        }

        // Effectful targets reachable through nested substitutions anywhere in
        // an ordinary command (program, assignments, arguments, or redirect
        // targets) share one synthesis budget with sibling metadata. Reserve
        // command-wide targets before lowering any word substitution so an
        // early substitution's metadata cannot starve a later known
        // write/read/network target; the pre-scan reservations are reused by
        // lowering without double charging, and substitutions still lower in
        // emission order. Redirect-only commands already reserved and lowered
        // target substitutions in `begin_redirect_evidence`.
        if !redirect_only && !self.redirect_target_prescan_active {
            self.pre_reserve_command_effectful(cmd);
        }
        // Also lower any nested command substitutions so their commands are visible in intents.
        // Redirect-only commands already lowered redirect substitutions in
        // `begin_redirect_evidence` before charging redirect metadata.
        if let Some(prog) = &cmd.program {
            self.lower_nested_subs(prog, in_conditional, in_subshell, in_background);
        }
        for env in &cmd.env_assignments {
            self.lower_nested_subs(&env.value, in_conditional, in_subshell, in_background);
        }
        for arg in &cmd.args {
            self.lower_nested_subs(arg, in_conditional, in_subshell, in_background);
        }
        if !redirect_only {
            self.lower_redirect_target_substitutions(
                &cmd.redirects,
                in_conditional,
                in_subshell,
                in_background,
            );
        }

        let mut unresolved_network_targets = Vec::new();
        let (mut intents, mut command_intents, family, flavor) = if redirect_only {
            let mut intents = redirect_intents_only(&redirects);
            if intents.is_empty() {
                // Descriptor-only, here-string, or here-document redirects have
                // no file effects; keep a non-executing synthetic marker.
                intents.push(IntentKind::ControlFlowCheck);
            }
            (
                intents,
                Vec::new(),
                CoreutilFamily::ShellBuiltin,
                EnvironmentFlavor::Auto,
            )
        } else if cmd.program.is_none() {
            (
                apply_redirect_intents(vec![IntentKind::VariableAssignment], &redirects),
                vec![IntentKind::VariableAssignment],
                CoreutilFamily::ShellBuiltin,
                EnvironmentFlavor::Auto,
            )
        } else if wrapper_unknown_applet {
            let entry = catalog::lookup_catalog_entry_with_flavor(&base_name, self.hints.flavor);
            let family = entry
                .as_ref()
                .map(|e| e.family)
                .unwrap_or(CoreutilFamily::External);
            let flavor = entry
                .as_ref()
                .map(|e| e.flavor)
                .unwrap_or(EnvironmentFlavor::Auto);
            (
                apply_redirect_intents(vec![IntentKind::ExternalCommand], &redirects),
                vec![IntentKind::ExternalCommand],
                family,
                flavor,
            )
        } else {
            let name = base_name.as_str();
            let mut entry = catalog::lookup_catalog_entry_with_flavor(name, self.hints.flavor);
            if let Some(current) = entry.as_ref() {
                if current.family == CoreutilFamily::ShellBuiltin
                    && (program.contains('/') || !is_builtin_for_dialect(name, self.dialect))
                {
                    entry =
                        catalog::lookup_external_catalog_entry_with_flavor(name, self.hints.flavor);
                }
            }
            let family = entry
                .as_ref()
                .map(|e| e.family)
                .unwrap_or(CoreutilFamily::External);
            let flavor = entry
                .as_ref()
                .map(|e| e.flavor)
                .unwrap_or(EnvironmentFlavor::Auto);
            let class_name = delegated_program.as_deref().unwrap_or(name);
            let delegated_entry = if class_name != name {
                let delegated =
                    catalog::lookup_catalog_entry_with_flavor(class_name, self.hints.flavor);
                match delegated {
                    Some(current) if current.family == CoreutilFamily::ShellBuiltin => {
                        // Wrappers execute an external program, never a shell builtin.
                        catalog::lookup_external_catalog_entry_with_flavor(
                            class_name,
                            self.hints.flavor,
                        )
                    }
                    other => other,
                }
            } else {
                None
            };
            let class_entry = if class_name != name {
                delegated_entry.as_ref()
            } else {
                entry.as_ref()
            };
            let (intents, command_intents) = if let Some(targets) = wrapper_installer_targets.take()
            {
                let command_intents = vec![IntentKind::WriteFiles {
                    targets,
                    append: false,
                }];
                (
                    apply_redirect_intents(command_intents.clone(), &redirects),
                    command_intents,
                )
            } else {
                let install_parse = if class_name == "install" {
                    let parsed = parse_install_args(&raw_args);
                    flags = parsed.flags.clone();
                    positional_args = parsed.operands.clone();
                    Some(parsed)
                } else {
                    None
                };
                if matches!(class_name, "pip" | "pip3" | "pipx") {
                    flags = pip_sanitized_flags(&raw_args);
                    positional_args = pip_file_operands(&raw_args);
                } else if matches!(class_name, "npm" | "pnpm" | "cargo") {
                    positional_args =
                        strip_sensitive_operands(class_name, &raw_args, &positional_args);
                } else if matches!(class_name, "scp" | "sftp" | "rsync") {
                    positional_args = project_transfer_operands(class_name, &raw_args);
                } else if class_name == "git" {
                    if let Some(projected) = git_archive_positional_operands(&raw_args) {
                        positional_args = projected;
                    } else if let Some(projected) = git_grep_positional_operands(&raw_args) {
                        positional_args = projected;
                    }
                }
                let classified = classify_intents(
                    class_name,
                    &flags,
                    &positional_args,
                    &raw_args,
                    &redirects,
                    class_entry,
                    ClassifyOptions {
                        install: install_parse.as_ref(),
                        provenanced_network_args: network_raw_args.as_deref(),
                        unresolved_network_targets: &mut unresolved_network_targets,
                        dialect: self.dialect,
                    },
                );
                (classified.intents, classified.command_intents)
            };
            (intents, command_intents, family, flavor)
        };
        if let Some(runner) = wrapper_unresolved_runner {
            command_intents = vec![IntentKind::ArbitraryExec {
                runner: runner.clone(),
            }];
            intents =
                apply_redirect_intents(vec![IntentKind::ArbitraryExec { runner }], &redirects);
            unresolved_network_targets.clear();
        }
        if wrapper_programs.len() > 1 {
            for wrapper_name in wrapper_programs
                .iter()
                .take(wrapper_programs.len().saturating_sub(1))
            {
                if matches!(wrapper_name.as_str(), "env" | "busybox") {
                    continue;
                }
                if matches!(
                    wrapper_name.as_str(),
                    "taskset" | "ionice" | "chrt" | "ssh-agent"
                ) {
                    let runner = format!("{wrapper_name} delegated command");
                    let kind = IntentKind::ArbitraryExec {
                        runner: runner.clone(),
                    };
                    if !intents.iter().any(|intent| {
                        matches!(intent, IntentKind::ArbitraryExec { runner: existing } if existing == &runner)
                    }) && !intents
                        .iter()
                        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. }))
                    {
                        intents.insert(0, kind.clone());
                        command_intents.insert(0, kind);
                    }
                }
                let Some(entry) =
                    catalog::lookup_catalog_entry_with_flavor(wrapper_name, self.hints.flavor)
                else {
                    continue;
                };
                for catalog_intent in entry.intents {
                    let kind = match catalog_intent {
                        CatalogIntent::PrivilegeEscalation => IntentKind::PrivilegeEscalation,
                        CatalogIntent::ProcessControl => {
                            if matches!(wrapper_name.as_str(), "taskset" | "ionice" | "chrt") {
                                // CPU/IO scheduler launchers delegate execution
                                // rather than controlling an unrelated process.
                                continue;
                            }
                            IntentKind::ProcessControl {
                                targets: Vec::new(),
                                signal: None,
                            }
                        }
                        CatalogIntent::ArbitraryExec => IntentKind::ArbitraryExec {
                            runner: wrapper_name.clone(),
                        },
                        CatalogIntent::SystemInspect => IntentKind::SystemInspect,
                        CatalogIntent::ControlFlowCheck => IntentKind::ControlFlowCheck,
                        CatalogIntent::VariableAssignment => IntentKind::VariableAssignment,
                        CatalogIntent::ExternalCommand => IntentKind::ExternalCommand,
                        CatalogIntent::TextOutput => IntentKind::TextOutput,
                        CatalogIntent::ReadFiles => IntentKind::ReadFiles {
                            targets: Vec::new(),
                        },
                        CatalogIntent::WriteFiles => IntentKind::WriteFiles {
                            targets: Vec::new(),
                            append: false,
                        },
                        CatalogIntent::ModifyFiles => IntentKind::ModifyFiles {
                            targets: Vec::new(),
                            recursive: false,
                        },
                        CatalogIntent::DeleteFiles => IntentKind::DeleteFiles {
                            targets: Vec::new(),
                            recursive: false,
                            force: false,
                        },
                        CatalogIntent::NetworkSend
                        | CatalogIntent::NetworkReceive
                        | CatalogIntent::DnsResolve
                        | CatalogIntent::NetworkListen => continue,
                    };
                    push_unique(&mut intents, kind.clone());
                    push_unique(&mut command_intents, kind);
                }
            }
        }
        for (wrapper_name, wrapper_args) in &wrapper_network_segments {
            let wrapper_flags = flags_from_raw(wrapper_args);
            let wrapper_positional = positional_from_raw(wrapper_args);
            let analysis = analyze_network(
                wrapper_name,
                &wrapper_flags,
                &wrapper_positional,
                wrapper_args,
                &[
                    crate::vocab::NetworkOperation::Send,
                    crate::vocab::NetworkOperation::Receive,
                ],
                None,
            );
            let mut operations = analysis.operations.clone();
            if operations.is_empty()
                && (!analysis.targets.is_empty()
                    || !analysis.domains.is_empty()
                    || !analysis.ip_addresses.is_empty())
            {
                operations = vec![
                    crate::vocab::NetworkOperation::Send,
                    crate::vocab::NetworkOperation::Receive,
                ];
            }
            for operation in operations {
                let intent = match operation {
                    crate::vocab::NetworkOperation::Send => IntentKind::NetworkSend {
                        targets: analysis.targets.clone(),
                        domains: analysis.domains.clone(),
                        ip_addresses: analysis.ip_addresses.clone(),
                        ports: analysis.ports.clone(),
                    },
                    crate::vocab::NetworkOperation::Receive => IntentKind::NetworkReceive {
                        targets: analysis.targets.clone(),
                        domains: analysis.domains.clone(),
                        ip_addresses: analysis.ip_addresses.clone(),
                        ports: analysis.ports.clone(),
                    },
                    crate::vocab::NetworkOperation::Resolve => IntentKind::DnsResolve {
                        domains: analysis.domains.clone(),
                        ip_addresses: analysis.ip_addresses.clone(),
                        ports: analysis.ports.clone(),
                        raw_operands: analysis.raw_operands.clone(),
                    },
                    crate::vocab::NetworkOperation::Listen => IntentKind::NetworkListen {
                        ports: analysis.bind_ports.clone(),
                    },
                };
                push_unique(&mut intents, intent.clone());
                push_unique(&mut command_intents, intent);
            }
            if analysis.listen {
                let intent = IntentKind::NetworkListen {
                    ports: analysis.bind_ports.clone(),
                };
                push_unique(&mut intents, intent.clone());
                push_unique(&mut command_intents, intent);
            }
        }
        if wrapper_env_assignments
            && !env_keys.is_empty()
            && !intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::VariableAssignment))
        {
            intents.push(IntentKind::VariableAssignment);
            if !command_intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::VariableAssignment))
            {
                command_intents.push(IntentKind::VariableAssignment);
            }
        }
        let mut effects = effects_from_intents(
            &program,
            delegated_program.as_deref(),
            wrapper_env_assignments,
            EffectInputs {
                intents: &intents,
                positional: &positional_args,
                env_keys: &env_keys,
                raw_args: &raw_args,
                unresolved_network_targets: &unresolved_network_targets,
            },
        );
        let mut dynamic_arithmetic = false;
        let mut dynamic_parameter = false;
        if let Some(prog) = &cmd.program {
            dynamic_arithmetic |= lower_word_has_dynamic_arithmetic(prog);
            dynamic_parameter |= lower_word_has_dynamic_parameter_suffix(prog);
        }
        for env in &cmd.env_assignments {
            dynamic_arithmetic |= lower_word_has_dynamic_arithmetic(&env.value);
            dynamic_parameter |= lower_word_has_dynamic_parameter_suffix(&env.value);
        }
        for arg in &cmd.args {
            dynamic_arithmetic |= lower_word_has_dynamic_arithmetic(arg);
            dynamic_parameter |= lower_word_has_dynamic_parameter_suffix(arg);
        }
        for redirect in &cmd.redirects {
            dynamic_arithmetic |= lower_word_has_dynamic_arithmetic(&redirect.target);
            dynamic_parameter |= lower_word_has_dynamic_parameter_suffix(&redirect.target);
        }
        if dynamic_arithmetic {
            append_unknown_reason(
                &mut effects,
                "dynamic arithmetic expansion is not resolvable",
            );
        }
        if dynamic_parameter {
            append_unknown_reason(
                &mut effects,
                "dynamic parameter expansion is not resolvable",
            );
        }
        if cmd.redirects.iter().any(|redirect| {
            redirect.here_doc_expanding
                && redirect
                    .here_doc_body
                    .as_deref()
                    .is_some_and(dynamic_heredoc_body)
        }) {
            append_unknown_reason(
                &mut effects,
                "dynamic here-document content is not resolvable",
            );
        }
        if redirect_only_overflow {
            effects.push(Effect::Unknown {
                reason: TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }

        let mut tags = CommandTagSet::EMPTY;
        let mut cataloged = false;
        if cmd.program.is_some() {
            for tag_name in std::iter::once(base_name.as_str())
                .chain(wrapper_programs.iter().map(String::as_str))
                .chain(delegated_program.as_deref())
            {
                if let Some(entry) =
                    catalog::lookup_catalog_entry_with_flavor(tag_name, self.hints.flavor)
                {
                    cataloged = true;
                    let entry_tags =
                        if tag_name == base_name && family == CoreutilFamily::ShellBuiltin {
                            entry.tags
                        } else {
                            entry.tags.without(CommandTag::ShellBuiltins)
                        };
                    tags = tags.union(entry_tags);
                }
            }
        }
        if cataloged && tags.is_empty() {
            tags = CommandTagSet::from_tag(CommandTag::Utilities);
        }

        let ssh_remote = delegated_program
            .as_deref()
            .unwrap_or(base_name.as_str())
            .rsplit('/')
            .next()
            == Some("ssh");
        let find_program = program
            .rsplit('/')
            .next()
            .is_some_and(|name| name == "find")
            || delegated_program.as_deref() == Some("find");
        // Declaration builtins (export/declare/readonly/local/set/read/...)
        // contribute keys through `Effect::EnvMutation` inside
        // `effects_from_intents`; mirror those keys into the command's
        // policy-visible `env_keys` so Cedar context includes both syntax
        // forms (prefix/env still come from the initial env_keys seeding).
        for effect in &effects {
            if let Effect::EnvMutation { keys } = effect {
                for key in keys {
                    if !env_keys_seen.contains(key.as_str()) {
                        env_keys_seen.insert(key.clone());
                        env_keys.push(key.clone());
                    }
                }
            }
        }
        let mut intent = CommandIntent {
            program,
            family,
            intents,
            flavor,
            delegated_program,
            remote_hosts: Vec::new(),
            tags,
            effects,
            flags,
            positional_args,
            env_keys,
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            in_pipeline,
            in_conditional,
            in_subshell,
            in_background,
        };
        let mut pending_network_requests: Vec<NetworkRequestOccurrence> = Vec::new();
        if let Some(occurrence) = canonical_occurrence {
            let effective = intent.effective_program().to_string();
            let unresolved_program = canonical_program_unresolved(&intent.program)
                || intent
                    .delegated_program
                    .as_deref()
                    .is_some_and(canonical_program_unresolved);
            let program_label = intent.program.clone();
            let delegated_label = intent.delegated_program.clone().unwrap_or_default();
            let flags_label = intent.flags.clone();
            let args_label = intent.positional_args.clone();
            self.canonical.set_occurrence_metadata(
                occurrence,
                &program_label,
                &effective,
                &delegated_label,
                &flags_label,
                &args_label,
                unresolved_program,
            );
            let remote = self.ssh_remote_depth > 0;
            let effective_label = intent.effective_program().to_string();
            let program_label = intent.program.clone();
            let delegated_label = intent.delegated_program.clone().unwrap_or_default();
            let flags_label = intent.flags.clone();
            let positional_label = intent.positional_args.clone();
            self.canonical_record_command_edges(
                occurrence,
                &command_intents,
                &raw_args,
                &flags_label,
                &positional_label,
                &program_label,
                &effective_label,
                &delegated_label,
                remote,
            );
            if find_program && super::classify::find_search_roots(&raw_args).is_empty() {
                self.canonical_record_implicit_read(occurrence);
            }
            if self.canonical_record_redirects(occurrence, &cmd.redirects, self.dialect, remote) {
                append_unknown_reason(&mut intent.effects, DYNAMIC_DESCRIPTOR_UNKNOWN_REASON);
            }
            let effective_lower = intent.effective_program().to_string();
            if effective_lower == "eval" {
                let script = raw_args.join(" ");
                if !script.is_empty() {
                    let nested = self.attach_shell_text(
                        &mut intent,
                        &script,
                        canonical_occurrence,
                        "eval",
                        remote,
                    );
                    pending_network_requests.extend(nested);
                }
            } else if is_shell_interpreter(&effective_lower) {
                match shell_invocation(&raw_args) {
                    ShellInvocation::Command(script) => {
                        let nested = self.attach_shell_text(
                            &mut intent,
                            &script,
                            canonical_occurrence,
                            "shell -c",
                            remote,
                        );
                        pending_network_requests.extend(nested);
                    }
                    ShellInvocation::Stdin => {
                        if let Some(body) = literal_shell_stdin_script(&cmd.redirects) {
                            let nested = self.attach_shell_text(
                                &mut intent,
                                &body,
                                canonical_occurrence,
                                "shell stdin",
                                remote,
                            );
                            pending_network_requests.extend(nested);
                            if let Some(path) = last_stdin_file_redirect(&cmd.redirects) {
                                mark_unanalyzed_script_route(
                                    &mut intent.effects,
                                    &path,
                                    "shell stdin",
                                );
                            }
                        } else if let Some(path) = cmd.redirects.iter().rev().find_map(|redirect| {
                            (redirect.kind == RedirectKind::Stdin)
                                .then(|| redirect.target.display_text())
                        }) {
                            // `sh < script`: the shell executes the redirected
                            // file contents, so keep both its file-read path and
                            // conservative unresolved read/write evidence.
                            mark_unanalyzed_script_route(&mut intent.effects, &path, "shell stdin");
                        } else {
                            mark_unresolved_shell_route(
                                &mut intent.effects,
                                "shell stdin script source is conservatively unresolved",
                            );
                        }
                    }
                    ShellInvocation::Script(path) => {
                        mark_unanalyzed_script_route(&mut intent.effects, &path, "shell");
                    }
                }
            } else if effective_lower == "source" || effective_lower == "." {
                let path = raw_args.first().cloned().unwrap_or_default();
                let stdin_target =
                    path.is_empty() || path == "/dev/stdin" || path.starts_with("/dev/fd/");
                if stdin_target {
                    if let Some(body) = literal_shell_stdin_script(&cmd.redirects) {
                        let nested = self.attach_shell_text(
                            &mut intent,
                            &body,
                            canonical_occurrence,
                            "source stdin",
                            remote,
                        );
                        pending_network_requests.extend(nested);
                        // A sourced stdin/here-string body is still a shell
                        // script route: conservatively retain unresolved
                        // read/write evidence even after lowering static parts.
                        mark_unresolved_shell_route(
                            &mut intent.effects,
                            "source stdin script execution is conservatively unresolved",
                        );
                        if let Some(path) = last_stdin_file_redirect(&cmd.redirects) {
                            mark_unanalyzed_script_route(
                                &mut intent.effects,
                                &path,
                                "source stdin",
                            );
                        }
                    } else {
                        mark_unanalyzed_script_route(&mut intent.effects, &path, "source");
                    }
                } else {
                    mark_unanalyzed_script_route(&mut intent.effects, &path, "source");
                }
            } else if effective_lower == "su" {
                if let Some(script) = su_command_string(&raw_args) {
                    let nested = self.attach_shell_text(
                        &mut intent,
                        &script,
                        canonical_occurrence,
                        "su -c",
                        remote,
                    );
                    pending_network_requests.extend(nested);
                }
            } else if effective_lower == "find" {
                for script in find_exec_commands(&raw_args) {
                    let nested = self.attach_shell_text(
                        &mut intent,
                        &script,
                        canonical_occurrence,
                        "find -exec",
                        remote,
                    );
                    pending_network_requests.extend(nested);
                }
            }
        }
        if ssh_remote {
            self.attach_ssh_remote_command(
                &mut intent,
                &raw_args,
                canonical_occurrence,
                &mut pending_network_requests,
            );
            if let Some(remote) = crate::network::ssh_remote_invocation(&raw_args) {
                let remote_base = remote.command.split_whitespace().next().unwrap_or("");
                if is_shell_interpreter(remote_base) {
                    if let Some(body) = literal_shell_stdin_script(&cmd.redirects) {
                        let nested = self.attach_shell_text(
                            &mut intent,
                            &body,
                            canonical_occurrence,
                            "ssh shell stdin",
                            true,
                        );
                        pending_network_requests.extend(nested);
                    }
                }
            }
        }
        let overflow_after = self.canonical.overflow_count();
        append_canonical_overflow(
            canonical_overflow_before,
            overflow_after,
            &mut intent.effects,
        );
        if canonical_occurrence.is_some() {
            self.pending_command_occurrences.pop();
        }
        self.canonical_parent = previous_canonical_parent;
        let outer_program = intent.program.clone();
        let effective_program = intent.effective_program().to_string();
        let own_extraction =
            super::request::extract_network_requests(&outer_program, &effective_program, &raw_args);
        pending_network_requests.extend(own_extraction.occurrences);
        if own_extraction.incomplete {
            append_unknown_reason(
                &mut intent.effects,
                "network request evidence budget exceeded",
            );
            self.canonical.force_incomplete();
        }
        const MAX_NETWORK_REQUEST_OCCURRENCES: usize = 4096;
        if pending_network_requests.len() > MAX_NETWORK_REQUEST_OCCURRENCES {
            pending_network_requests.truncate(MAX_NETWORK_REQUEST_OCCURRENCES);
            append_unknown_reason(
                &mut intent.effects,
                "network request occurrence budget exceeded",
            );
            self.canonical.force_incomplete();
        }
        for (offset, request) in pending_network_requests.iter_mut().enumerate() {
            request.command_index = 0;
            request.occurrence_index = offset;
        }
        (
            intent,
            canonical_occurrence,
            pending_network_requests,
            delegated_path,
        )
    }

    fn attach_shell_text(
        &mut self,
        intent: &mut CommandIntent,
        script: &str,
        outer_occurrence: Option<OccurrenceId>,
        label: &str,
        remote: bool,
    ) -> Vec<NetworkRequestOccurrence> {
        const MAX_SHELL_EXEC_DEPTH: usize = 4;
        let dynamic = script.contains('$')
            || script.contains('`')
            || script.contains("{{")
            || script.contains("}}")
            || script.contains("<(")
            || script.contains(">(");
        if self.shell_exec_depth >= MAX_SHELL_EXEC_DEPTH {
            mark_unresolved_shell_route(
                &mut intent.effects,
                "shell interpreter nesting limit exceeded",
            );
            self.canonical.force_incomplete();
            return Vec::new();
        }
        let program = match abalone_syntax::parse_script(script, self.dialect) {
            Ok(program) => program,
            Err(_) => {
                append_unknown_reason(
                    &mut intent.effects,
                    &format!("{label} command string could not be parsed"),
                );
                if dynamic {
                    ensure_unresolved_read_write(&mut intent.effects);
                    append_unknown_reason(
                        &mut intent.effects,
                        &format!("{label} command string is dynamic"),
                    );
                }
                self.canonical.force_incomplete();
                return Vec::new();
            }
        };
        let mut nested = LowerCtx::new(self.dialect, self.hints);
        nested.shell_exec_depth = self.shell_exec_depth + 1;
        nested.ssh_remote_depth = self.ssh_remote_depth;
        nested.lower_program(&program, false, false, false, false);
        let nested_program_dynamic = nested.intents.iter().any(|nested_intent| {
            nested_intent.program.contains('$') || nested_intent.program.contains('`')
        });
        if nested_program_dynamic {
            ensure_unresolved_read_write(&mut intent.effects);
            append_unknown_reason(
                &mut intent.effects,
                &format!("{label} nested command program is dynamic"),
            );
            self.canonical.force_incomplete();
        }
        if dynamic {
            ensure_unresolved_read_write(&mut intent.effects);
            append_unknown_reason(
                &mut intent.effects,
                &format!("{label} command string is dynamic"),
            );
            self.canonical.force_incomplete();
        }
        let nested_requests = std::mem::take(&mut nested.network_requests);
        let nested_canonical = std::mem::take(&mut nested.canonical).into_graph();
        if !self
            .canonical
            .merge_remote_graph(nested_canonical, outer_occurrence, remote)
        {
            self.canonical.force_incomplete();
            intent.effects.push(Effect::Unknown {
                reason: CANONICAL_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }
        let mut seen_intents: HashSet<IntentKind> = intent.intents.iter().cloned().collect();
        let mut seen_flags: HashSet<String> = intent.flags.iter().cloned().collect();
        let mut seen_args: HashSet<String> = intent.positional_args.iter().cloned().collect();
        let mut seen_env: HashSet<String> = intent.env_keys.iter().cloned().collect();
        let mut seen_variables: HashSet<String> = intent.variables_used.iter().cloned().collect();
        for nested_intent in nested.intents {
            if nested_intent.in_conditional {
                intent.in_conditional = true;
            }
            for kind in nested_intent.intents {
                push_unique_intent(&mut intent.intents, &mut seen_intents, kind);
            }
            for effect in nested_intent.effects {
                if !intent.effects.contains(&effect) {
                    intent.effects.push(effect);
                }
            }
            intent.tags = intent.tags.union(nested_intent.tags);
            for flag in nested_intent.flags {
                push_unique_owned(&mut intent.flags, &mut seen_flags, flag);
            }
            for arg in nested_intent.positional_args {
                push_unique_owned(&mut intent.positional_args, &mut seen_args, arg);
            }
            for key in nested_intent.env_keys {
                push_unique_owned(&mut intent.env_keys, &mut seen_env, key);
            }
            for variable in nested_intent.variables_used {
                push_unique_owned(&mut intent.variables_used, &mut seen_variables, variable);
            }
            intent.redirects.extend(nested_intent.redirects);
            intent.has_variable |= nested_intent.has_variable;
            intent.has_command_sub |= nested_intent.has_command_sub;
        }
        nested_requests
    }

    fn attach_ssh_remote_command(
        &mut self,
        intent: &mut CommandIntent,
        raw_args: &[String],
        outer_occurrence: Option<OccurrenceId>,
        nested_requests: &mut Vec<NetworkRequestOccurrence>,
    ) {
        let Some(remote) = crate::network::ssh_remote_invocation(raw_args) else {
            return;
        };
        intent.remote_hosts = remote.hosts;
        if remote.unresolved_host {
            intent.effects.push(Effect::Unknown {
                reason: "SSH remote command transport host could not be resolved statically"
                    .to_string(),
            });
            self.canonical.force_incomplete();
        }
        if self.ssh_remote_depth >= MAX_SSH_REMOTE_COMMAND_DEPTH {
            intent.effects.push(Effect::Unknown {
                reason: "SSH remote command nesting limit exceeded".to_string(),
            });
            self.canonical.force_incomplete();
            return;
        }
        let program = match abalone_syntax::parse_script(&remote.command, self.dialect) {
            Ok(program) => program,
            Err(_) => {
                intent.effects.push(Effect::Unknown {
                    reason: "SSH remote command could not be parsed".to_string(),
                });
                self.canonical.force_incomplete();
                return;
            }
        };
        let mut remote_ctx = LowerCtx::new(self.dialect, self.hints);
        remote_ctx.ssh_remote_depth = self.ssh_remote_depth + 1;
        remote_ctx.lower_program(&program, false, false, false, false);
        nested_requests.extend(std::mem::take(&mut remote_ctx.network_requests));
        if remote_ctx.intents.iter().any(|remote_intent| {
            remote_intent.program.contains('$') || remote_intent.program.contains('`')
        }) {
            intent.effects.push(Effect::Unknown {
                reason: "SSH remote command program is dynamic".to_string(),
            });
            self.canonical.force_incomplete();
        }
        let remote_canonical = std::mem::take(&mut remote_ctx.canonical).into_graph();
        if !self
            .canonical
            .merge_remote_graph(remote_canonical, outer_occurrence, true)
        {
            self.canonical.force_incomplete();
            intent.effects.push(Effect::Unknown {
                reason: CANONICAL_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }
        let mut seen_intents: HashSet<IntentKind> = intent.intents.iter().cloned().collect();
        let mut seen_flags: HashSet<String> = intent.flags.iter().cloned().collect();
        let mut seen_args: HashSet<String> = intent.positional_args.iter().cloned().collect();
        let mut seen_env: HashSet<String> = intent.env_keys.iter().cloned().collect();
        let mut seen_variables: HashSet<String> = intent.variables_used.iter().cloned().collect();
        let mut has_canonical_overflow = intent.effects.iter().any(|existing| {
            matches!(
                existing,
                Effect::Unknown { reason } if reason == CANONICAL_EVIDENCE_OVERFLOW_REASON
            )
        });
        let mut has_descriptor_unknown = intent.effects.iter().any(|existing| {
            matches!(
                existing,
                Effect::Unknown { reason } if reason == DYNAMIC_DESCRIPTOR_UNKNOWN_REASON
            )
        });
        for remote_intent in remote_ctx.intents {
            for kind in remote_intent.intents {
                push_unique_intent(&mut intent.intents, &mut seen_intents, kind);
            }
            for effect in remote_intent.effects {
                if let Effect::Unknown { reason } = &effect {
                    if reason == CANONICAL_EVIDENCE_OVERFLOW_REASON {
                        if has_canonical_overflow {
                            continue;
                        }
                        has_canonical_overflow = true;
                    } else if reason == DYNAMIC_DESCRIPTOR_UNKNOWN_REASON {
                        if has_descriptor_unknown {
                            continue;
                        }
                        has_descriptor_unknown = true;
                    }
                }
                intent.effects.push(effect);
            }
            intent.tags = intent.tags.union(remote_intent.tags);
            for flag in remote_intent.flags {
                push_unique_owned(&mut intent.flags, &mut seen_flags, flag);
            }
            for arg in remote_intent.positional_args {
                push_unique_owned(&mut intent.positional_args, &mut seen_args, arg);
            }
            for key in remote_intent.env_keys {
                push_unique_owned(&mut intent.env_keys, &mut seen_env, key);
            }
            for variable in remote_intent.variables_used {
                push_unique_owned(&mut intent.variables_used, &mut seen_variables, variable);
            }
            intent.redirects.extend(remote_intent.redirects);
            intent.has_variable |= remote_intent.has_variable;
            intent.has_command_sub |= remote_intent.has_command_sub;
        }
    }

    // Recursively lower any commands embedded inside `$(...)`, `<(...)`, or `>(...)`.
    fn lower_nested_subs(&mut self, word: &IrWord, in_cond: bool, _in_sub: bool, in_bg: bool) {
        for part in &word.parts {
            self.lower_word_part_subs(part, in_cond, in_bg);
        }
    }

    // Lower substitutions inside one word part, including modifiers and quoting.
    fn lower_word_part_subs(&mut self, part: &IrWordPart, in_cond: bool, in_bg: bool) {
        use abalone_syntax::ir::VarModifier;
        match part {
            IrWordPart::CommandSub(prog) => {
                self.lower_substitution_program(prog, None, "$(...)", in_cond, in_bg);
            }
            IrWordPart::ProcessSub {
                is_output,
                program: prog,
            } => {
                let operator = if *is_output { ">(...)" } else { "<(...)" };
                self.lower_substitution_program(prog, Some(*is_output), operator, in_cond, in_bg);
            }
            IrWordPart::DoubleQuoted(inner) => {
                for p in inner {
                    self.lower_word_part_subs(p, in_cond, in_bg);
                }
            }
            IrWordPart::Variable(v) => {
                if let Some(modifier) = &v.modifier {
                    let parts = match modifier {
                        VarModifier::Default(parts)
                        | VarModifier::Assign(parts)
                        | VarModifier::Error(parts)
                        | VarModifier::Alt(parts) => parts,
                    };
                    for p in parts {
                        self.lower_word_part_subs(p, in_cond, in_bg);
                    }
                }
            }
            _ => {}
        }
    }

    fn lower_substitution_program(
        &mut self,
        prog: &IrProgram,
        process_output: Option<bool>,
        label: &str,
        in_cond: bool,
        in_bg: bool,
    ) {
        let substitution = self.canonical_begin_occurrence(CanonicalOccurrenceKind::Substitution);
        let previous_parent = self.canonical_parent;
        if let Some(occurrence) = substitution {
            self.canonical_parent = Some(occurrence);
        }
        self.substitution_depth += 1;
        let redirect_target = self.redirect_target_process_redirect;
        if redirect_target.is_some() {
            self.redirect_target_substitution_depth =
                self.redirect_target_substitution_depth.saturating_add(1);
        }
        self.lower_program(prog, in_cond, true, in_bg, false);
        self.substitution_depth -= 1;
        self.canonical_parent = previous_parent;
        if let Some(occurrence) = substitution {
            self.canonical
                .set_occurrence_metadata(occurrence, label, label, "", &[], &[], false);
            let placeholder = if self.redirect_target_substitution_depth == 1 {
                redirect_target.and_then(|key| self.redirect_process_placeholders.remove(&key))
            } else {
                None
            };
            let capture =
                self.canonical_connect_substitution(occurrence, process_output, label, placeholder);
            if let (Some(capture), Some(key), Some(is_output)) =
                (capture, redirect_target, process_output)
            {
                if self.redirect_target_substitution_depth == 1 {
                    self.redirect_process_endpoints
                        .insert(key, (capture, is_output));
                }
            }
        }
        if redirect_target.is_some() {
            self.redirect_target_substitution_depth =
                self.redirect_target_substitution_depth.saturating_sub(1);
        }
    }

    fn canonical_connect_substitution(
        &mut self,
        substitution: OccurrenceId,
        process_output: Option<bool>,
        label: &str,
        placeholder: Option<EndpointId>,
    ) -> Option<EndpointId> {
        let children: Vec<(OccurrenceId, CanonicalStreams)> = self
            .canonical
            .graph()
            .occurrences()
            .iter()
            .skip(substitution.saturating_add(1))
            .filter(|occurrence| {
                occurrence.parent == Some(substitution)
                    && matches!(
                        occurrence.kind,
                        CanonicalOccurrenceKind::Command
                            | CanonicalOccurrenceKind::Compound
                            | CanonicalOccurrenceKind::Subshell
                            | CanonicalOccurrenceKind::BraceGroup
                            | CanonicalOccurrenceKind::Trap
                    )
            })
            .filter_map(|occurrence| {
                let streams = self.canonical_streams.get(&occurrence.id)?.clone();
                let exposed = match process_output {
                    Some(true) => streams.pipeline_first,
                    None | Some(false) => streams.pipeline_last,
                };
                let unoverridden = match process_output {
                    Some(true) => streams
                        .bindings
                        .values()
                        .any(|binding| *binding == Some(streams.stdin)),
                    None | Some(false) => streams
                        .bindings
                        .values()
                        .any(|binding| *binding == Some(streams.stdout)),
                };
                (exposed && unoverridden).then_some((occurrence.id, streams))
            })
            .collect();
        let remote = self.ssh_remote_depth > 0;
        let certainty = if children.len() == 1 {
            CanonicalCertainty::Known
        } else {
            CanonicalCertainty::Possible
        };
        let endpoint_kind = match process_output {
            None => CanonicalEndpointKind::CommandSubstitution,
            Some(false) => CanonicalEndpointKind::ProcessSubstitutionInput,
            Some(true) => CanonicalEndpointKind::ProcessSubstitutionOutput,
        };
        let capture = if let Some(capture) = placeholder {
            if let Some(endpoint) = self.canonical.endpoint_mut(capture) {
                endpoint.kind = endpoint_kind;
                endpoint.owner = Some(substitution);
                endpoint.value = label.to_string();
                endpoint.unresolved = false;
            }
            capture
        } else {
            self.canonical
                .add_endpoint(endpoint_kind, Some(substitution), label, false)?
        };
        let operator = match process_output {
            None => "$(...)",
            Some(false) => "<(...)",
            Some(true) => ">(...)",
        };
        for (child, child_streams) in children {
            let child_remote = self
                .canonical
                .graph()
                .occurrences()
                .get(child)
                .is_some_and(|occurrence| occurrence.remote);
            let Some(provenance) =
                self.canonical
                    .add_provenance(child, operator, "", child_remote || remote)
            else {
                continue;
            };
            match process_output {
                None | Some(false) => {
                    let _ = self.canonical_add_edge(
                        child,
                        CanonicalOperation::StreamTransfer,
                        child_streams.stdout,
                        capture,
                        provenance,
                        CanonicalAccessMode::Transfer,
                        false,
                        certainty,
                        false,
                        child_remote || remote,
                    );
                }
                Some(true) => {
                    let _ = self.canonical_add_edge(
                        child,
                        CanonicalOperation::StreamTransfer,
                        capture,
                        child_streams.stdin,
                        provenance,
                        CanonicalAccessMode::Transfer,
                        false,
                        certainty,
                        false,
                        child_remote || remote,
                    );
                }
            }
        }
        Some(capture)
    }
}
