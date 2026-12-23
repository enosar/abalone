use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use super::*;

pub(super) fn extract_positional_args(args: &[IrWord]) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for arg in args {
        let text = arg.display_text();
        if !after_double_dash && text == "--" {
            after_double_dash = true;
            continue;
        }
        if after_double_dash || !text.starts_with('-') || text == "-" {
            out.push(text);
        }
    }
    out
}

// Collect variable names and substitution presence from an `IrWord`.
pub(super) fn collect_word_effects(
    word: &IrWord,
    vars: &mut Vec<String>,
    vars_seen: &mut HashSet<String>,
    has_sub: &mut bool,
) {
    for part in &word.parts {
        collect_part_effects(part, vars, vars_seen, has_sub);
    }
}

// Recursively collect variable names and substitution presence from an `IrWordPart`.
pub(super) fn collect_part_effects(
    part: &IrWordPart,
    vars: &mut Vec<String>,
    vars_seen: &mut HashSet<String>,
    has_sub: &mut bool,
) {
    match part {
        IrWordPart::Variable(v) => {
            if !vars_seen.contains(&v.name) {
                vars_seen.insert(v.name.clone());
                vars.push(v.name.clone());
            }
            if let Some(modifier) = &v.modifier {
                for p in modifier.parts() {
                    collect_part_effects(p, vars, vars_seen, has_sub);
                }
            }
        }
        IrWordPart::Arithmetic(expr) => {
            for name in abalone_syntax::ir::arithmetic_expression_variables(expr) {
                if !vars_seen.contains(&name) {
                    vars_seen.insert(name.clone());
                    vars.push(name);
                }
            }
        }
        IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => {
            *has_sub = true;
        }
        IrWordPart::DoubleQuoted(parts) => {
            for p in parts {
                collect_part_effects(p, vars, vars_seen, has_sub);
            }
        }
        IrWordPart::Literal(_) | IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) => {}
    }
}

// Convert a syntax-level `IrRedirect` into a `RedirectIntent`.

// Return the rendered display length of `word` without allocating, matching
// `IrWord::display_text` byte-for-byte.
pub(super) fn display_text_len(word: &IrWord) -> usize {
    fn part_len(part: &IrWordPart) -> usize {
        match part {
            IrWordPart::Literal(text)
            | IrWordPart::SingleQuoted(text)
            | IrWordPart::AnsiCQuoted(text) => text.len(),
            IrWordPart::DoubleQuoted(parts) => parts
                .iter()
                .map(part_len)
                .fold(0usize, usize::saturating_add),
            IrWordPart::Variable(variable) => variable
                .suffix
                .as_ref()
                .map_or(1usize, |_| 3usize)
                .saturating_add(
                    variable.name.len().saturating_add(
                        variable
                            .suffix
                            .as_ref()
                            .map_or(0usize, |suffix| suffix.len()),
                    ),
                ),
            IrWordPart::Arithmetic(expr) => 5usize.saturating_add(expr.len()),
            IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => 6,
        }
    }
    word.parts
        .iter()
        .map(part_len)
        .fold(0usize, usize::saturating_add)
}

/// Render `word` for network analysis while preserving lexical provenance for
/// literal (quoted or escaped) expansion-looking text. Real variable,
/// arithmetic, command, and process substitutions keep their rendered dynamic
/// spelling; literal spans containing URL-sensitive delimiters are marked so
/// parsers treat their internal `@`, `?`, `#`, `:`, and `/` bytes as literal
/// text rather than skipping them as expansions.
pub(super) fn render_network_word(word: &IrWord) -> String {
    struct Renderer {
        out: String,
        pending_literal: String,
    }

    impl Renderer {
        fn flush_literal(&mut self) {
            if !self.pending_literal.is_empty() {
                crate::dynamic::append_internal_literal_text(&mut self.out, &self.pending_literal);
                self.pending_literal.clear();
            }
        }

        fn push_part(&mut self, part: &IrWordPart) {
            match part {
                IrWordPart::Literal(text)
                | IrWordPart::SingleQuoted(text)
                | IrWordPart::AnsiCQuoted(text) => self.pending_literal.push_str(text),
                IrWordPart::DoubleQuoted(parts) => {
                    for inner in parts {
                        self.push_part(inner);
                    }
                }
                IrWordPart::Variable(variable) => {
                    self.flush_literal();
                    if let Some(suffix) = &variable.suffix {
                        crate::dynamic::push_internal_escaped(&mut self.out, "${");
                        crate::dynamic::push_internal_escaped(&mut self.out, &variable.name);
                        crate::dynamic::push_internal_escaped(&mut self.out, suffix);
                        crate::dynamic::push_internal_escaped(&mut self.out, "}");
                    } else {
                        crate::dynamic::push_internal_escaped(&mut self.out, "$");
                        crate::dynamic::push_internal_escaped(&mut self.out, &variable.name);
                    }
                }
                IrWordPart::Arithmetic(expr) => {
                    self.flush_literal();
                    crate::dynamic::push_internal_escaped(&mut self.out, "$((");
                    crate::dynamic::push_internal_escaped(&mut self.out, expr);
                    crate::dynamic::push_internal_escaped(&mut self.out, "))");
                }
                IrWordPart::CommandSub(_) => {
                    self.flush_literal();
                    crate::dynamic::push_internal_escaped(&mut self.out, "$(...)");
                }
                IrWordPart::ProcessSub { is_output, .. } => {
                    self.flush_literal();
                    crate::dynamic::push_internal_escaped(
                        &mut self.out,
                        if *is_output { ">(...)" } else { "<(...)" },
                    );
                }
            }
        }
    }

    let mut renderer = Renderer {
        out: String::new(),
        pending_literal: String::new(),
    };
    for part in &word.parts {
        renderer.push_part(part);
    }
    renderer.flush_literal();
    renderer.out
}

// Render `word` like `IrWord::display_text` while retaining at most
// `max_bytes` (UTF-8 boundary safe). Returns `(text, truncated)` so callers
// can bound redirect evidence without allocating an oversized target.
pub(super) fn display_text_bounded(word: &IrWord, max_bytes: usize) -> (String, bool) {
    struct BoundedText {
        out: String,
        max_bytes: usize,
        truncated: bool,
    }

    impl BoundedText {
        fn push(&mut self, text: &str) {
            if self.truncated || text.is_empty() {
                return;
            }
            let remaining = self.max_bytes - self.out.len();
            if text.len() <= remaining {
                self.out.push_str(text);
                return;
            }
            let mut end = remaining;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            self.out.push_str(&text[..end]);
            self.truncated = true;
        }
    }

    fn push_part(bounded: &mut BoundedText, part: &IrWordPart) {
        match part {
            IrWordPart::Literal(text)
            | IrWordPart::SingleQuoted(text)
            | IrWordPart::AnsiCQuoted(text) => bounded.push(text),
            IrWordPart::DoubleQuoted(parts) => {
                for inner in parts {
                    push_part(bounded, inner);
                }
            }
            IrWordPart::Variable(variable) => {
                if let Some(suffix) = &variable.suffix {
                    bounded.push("${");
                    bounded.push(&variable.name);
                    bounded.push(suffix);
                    bounded.push("}");
                } else {
                    bounded.push("$");
                    bounded.push(&variable.name);
                }
            }
            IrWordPart::Arithmetic(expr) => {
                bounded.push("$((");
                bounded.push(expr);
                bounded.push("))");
            }
            IrWordPart::CommandSub(_) => bounded.push("$(...)"),
            IrWordPart::ProcessSub { is_output, .. } => {
                bounded.push(if *is_output { ">(...)" } else { "<(...)" });
            }
        }
    }

    let mut bounded = BoundedText {
        out: String::new(),
        max_bytes,
        truncated: false,
    };
    for part in &word.parts {
        push_part(&mut bounded, part);
    }
    (bounded.out, bounded.truncated)
}

fn visit_display_part<'a>(part: &'a IrWordPart, visitor: &mut dyn FnMut(&'a [u8]) -> bool) -> bool {
    match part {
        IrWordPart::Literal(text)
        | IrWordPart::SingleQuoted(text)
        | IrWordPart::AnsiCQuoted(text) => visitor(text.as_bytes()),
        IrWordPart::DoubleQuoted(parts) => {
            for inner in parts {
                if !visit_display_part(inner, visitor) {
                    return false;
                }
            }
            true
        }
        IrWordPart::Variable(variable) => {
            if let Some(suffix) = &variable.suffix {
                visitor(b"${")
                    && visitor(variable.name.as_bytes())
                    && visitor(suffix.as_bytes())
                    && visitor(b"}")
            } else {
                visitor(b"$") && visitor(variable.name.as_bytes())
            }
        }
        IrWordPart::Arithmetic(expr) => {
            visitor(b"$((") && visitor(expr.as_bytes()) && visitor(b"))")
        }
        IrWordPart::CommandSub(_) => visitor(b"$(...)"),
        IrWordPart::ProcessSub { is_output, .. } => {
            visitor(if *is_output { b">(...)" } else { b"<(...)" })
        }
    }
}

// Visit rendered display bytes without allocating so descriptor classification
// can inspect huge targets in bounded memory.
pub(super) fn visit_display_text<'a>(
    word: &'a IrWord,
    visitor: &mut dyn FnMut(&'a [u8]) -> bool,
) -> bool {
    for part in &word.parts {
        if !visit_display_part(part, visitor) {
            return false;
        }
    }
    true
}

pub(super) fn display_text_equals(word: &IrWord, expected: &str) -> bool {
    let mut matched = true;
    let mut offset = 0usize;
    visit_display_text(word, &mut |piece| {
        let Some(end) = offset.checked_add(piece.len()) else {
            matched = false;
            return false;
        };
        if end > expected.len() || &expected.as_bytes()[offset..end] != piece {
            matched = false;
            return false;
        }
        offset = end;
        true
    });
    matched && offset == expected.len()
}

/// Append `value` to a small bounded collection unless present.
///
/// Membership is linear, so callers must only use this for collections whose
/// length is bounded by a small catalog or clause count. Input-sized
/// collections must use the hash-backed helpers below instead.
pub(super) fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Append `value` to `values` in insertion order unless an equal value is
/// already in `seen`.
///
/// The set is hash-backed so input-sized collections avoid quadratic
/// membership checks; duplicate values do not allocate a clone.
pub(super) fn push_unique_owned<T: Eq + Hash + Clone>(
    values: &mut Vec<T>,
    seen: &mut HashSet<T>,
    value: T,
) {
    if !seen.contains(&value) {
        seen.insert(value.clone());
        values.push(value);
    }
}

/// Append an owned copy of `value` to `values` in insertion order unless
/// `seen` already contains it.
pub(super) fn push_unique_string(
    values: &mut Vec<String>,
    seen: &mut HashSet<String>,
    value: &str,
) {
    if !seen.contains(value) {
        let owned = value.to_string();
        seen.insert(owned.clone());
        values.push(owned);
    }
}

/// Append `value` to `values` unless an equal string is already in `seen`.
///
/// The set borrows the caller-owned string so unique values allocate only the
/// owned copy stored in the output vector.
pub(super) fn push_unique_str<'a>(
    values: &mut Vec<String>,
    seen: &mut HashSet<&'a str>,
    value: &'a str,
) {
    if seen.insert(value) {
        values.push(value.to_string());
    }
}

/// Append `intent` to `intents` in insertion order unless it was already seen.
pub(super) fn push_unique_intent(
    intents: &mut Vec<IntentKind>,
    seen: &mut HashSet<IntentKind>,
    intent: IntentKind,
) {
    if !seen.contains(&intent) {
        seen.insert(intent.clone());
        intents.push(intent);
    }
}

impl Hash for IntentKind {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        match self {
            IntentKind::ReadFiles { targets } => targets.hash(state),
            IntentKind::WriteFiles { targets, append } => {
                targets.hash(state);
                append.hash(state);
            }
            IntentKind::ModifyFiles { targets, recursive } => {
                targets.hash(state);
                recursive.hash(state);
            }
            IntentKind::DeleteFiles {
                targets,
                recursive,
                force,
            } => {
                targets.hash(state);
                recursive.hash(state);
                force.hash(state);
            }
            IntentKind::NetworkSend {
                targets,
                domains,
                ip_addresses,
                ports,
            }
            | IntentKind::NetworkReceive {
                targets,
                domains,
                ip_addresses,
                ports,
            } => {
                targets.hash(state);
                domains.hash(state);
                ip_addresses.hash(state);
                ports.hash(state);
            }
            IntentKind::DnsResolve {
                domains,
                ip_addresses,
                ports,
                raw_operands,
            } => {
                domains.hash(state);
                ip_addresses.hash(state);
                ports.hash(state);
                raw_operands.hash(state);
            }
            IntentKind::NetworkListen { ports } => ports.hash(state),
            IntentKind::ProcessControl { targets, signal } => {
                targets.hash(state);
                signal.hash(state);
            }
            IntentKind::PrivilegeEscalation => {}
            IntentKind::ArbitraryExec { runner } => runner.hash(state),
            IntentKind::SystemInspect => {}
            IntentKind::TextOutput => {}
            IntentKind::ControlFlowCheck => {}
            IntentKind::VariableAssignment => {}
            IntentKind::ExternalCommand => {}
        }
    }
}

pub(super) fn recursive_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| matches!(flag.as_str(), "-r" | "-R" | "--recursive"))
}

pub(super) fn force_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| matches!(flag.as_str(), "-f" | "--force"))
}

pub(super) fn append_flag(name: &str, flags: &[String]) -> bool {
    name == "tee"
        && flags
            .iter()
            .any(|flag| matches!(flag.as_str(), "-a" | "--append"))
}

pub(super) fn is_builtin_for_dialect(name: &str, dialect: ShellDialect) -> bool {
    let builtins: &[&str] = match dialect {
        ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ksh | ShellDialect::Mksh => {
            catalog::SHELL_SH_BUILTINS
        }
        ShellDialect::Bash => catalog::SHELL_BASH_BUILTINS,
        ShellDialect::Zsh => catalog::SHELL_ZSH_BUILTINS,
        ShellDialect::Ash => catalog::SHELL_ASH_BUILTINS,
        ShellDialect::Fish => return false,
    };
    if builtins.contains(&name) {
        return true;
    }
    matches!(
        dialect,
        ShellDialect::Sh
            | ShellDialect::Dash
            | ShellDialect::Ash
            | ShellDialect::Ksh
            | ShellDialect::Mksh
    ) && matches!(name, "echo" | "printf")
}
