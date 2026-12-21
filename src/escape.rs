use crate::error::AbaloneError;
use crate::ir::{
    IrCase, IrCommand, IrFor, IrFunction, IrIf, IrList, IrListOp, IrLoop, IrPipeline,
    IrPipelineElement, IrProgram, IrRedirect, IrStatement, IrWord, IrWordPart, RedirectKind,
    ShellDialect, VarExpansion, VarModifier,
};

/// Escape and assemble a Layer 1 [`IrProgram`] into an executable command string
/// for `sh`, `bash`, or `zsh`.
pub fn assemble_program(
    program: &IrProgram,
    dialect: ShellDialect,
) -> Result<String, AbaloneError> {
    let mut rendered = Vec::with_capacity(program.statements.len());
    for stmt in &program.statements {
        rendered.push(assemble_statement(stmt, dialect)?);
    }
    Ok(rendered.join("; "))
}

// Assemble a single IR statement into shell source for `dialect`.
fn assemble_statement(stmt: &IrStatement, dialect: ShellDialect) -> Result<String, AbaloneError> {
    match stmt {
        IrStatement::List(list) => assemble_list(list, dialect),
        IrStatement::If(ir_if) => assemble_if(ir_if, dialect),
        IrStatement::For(ir_for) => assemble_for(ir_for, dialect),
        IrStatement::While(lp) => assemble_loop("while", lp, dialect),
        IrStatement::Until(lp) => assemble_loop("until", lp, dialect),
        IrStatement::Case(ir_case) => assemble_case(ir_case, dialect),
        IrStatement::Function(func) => assemble_function(func, dialect),
        IrStatement::Arithmetic(expr) => match dialect {
            ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ash | ShellDialect::Fish => {
                Err(AbaloneError::Assembly(format!(
                    "`(( ... ))` arithmetic command is not supported in {}",
                    dialect
                )))
            }
            ShellDialect::Bash | ShellDialect::Zsh => Ok(format!("(( {expr} ))")),
        },
        IrStatement::ExtendedTest(words) => match dialect {
            ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ash | ShellDialect::Fish => {
                Err(AbaloneError::Assembly(format!(
                    "`[[ ... ]]` extended test is not supported in {}",
                    dialect
                )))
            }
            ShellDialect::Bash | ShellDialect::Zsh => {
                let mut rendered = Vec::with_capacity(words.len());
                for w in words {
                    let t = w.display_text();
                    if matches!(t.as_str(), "&&" | "||" | "(" | ")" | "<" | ">") {
                        rendered.push(t);
                    } else {
                        rendered.push(escape_word(w, dialect)?);
                    }
                }
                Ok(format!("[[ {} ]]", rendered.join(" ")))
            }
        },
        IrStatement::Subshell(prog) => Ok(format!("( {} )", assemble_program(prog, dialect)?)),
        IrStatement::BraceGroup(prog) => Ok(format!("{{ {}; }}", assemble_program(prog, dialect)?)),
    }
}

// Assemble a `for` loop into shell source.
fn assemble_for(ir_for: &IrFor, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let mut out = format!("for {}", ir_for.var);
    if let Some(items) = &ir_for.items {
        out.push_str(" in");
        for item in items {
            out.push(' ');
            out.push_str(&escape_word(item, dialect)?);
        }
    }
    out.push_str("; do ");
    out.push_str(&assemble_program(&ir_for.body, dialect)?);
    out.push_str("; done");
    Ok(out)
}

// Assemble a `while` or `until` loop into shell source.
fn assemble_loop(kw: &str, lp: &IrLoop, dialect: ShellDialect) -> Result<String, AbaloneError> {
    Ok(format!(
        "{kw} {}; do {}; done",
        assemble_program(&lp.condition, dialect)?,
        assemble_program(&lp.body, dialect)?
    ))
}

// Assemble a `case` statement and its pattern arms into shell source.
fn assemble_case(ir_case: &IrCase, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let mut out = format!("case {} in ", escape_word(&ir_case.word, dialect)?);
    for arm in &ir_case.arms {
        let mut pats = Vec::with_capacity(arm.patterns.len());
        for p in &arm.patterns {
            let txt = p.display_text();
            // Preserve glob patterns (`*`, `?`, `[...]`) unquoted in case arms
            if txt.contains('*') || txt.contains('?') || txt.contains('[') {
                pats.push(txt);
            } else {
                pats.push(escape_word(p, dialect)?);
            }
        }
        out.push_str(&pats.join(" | "));
        out.push_str(") ");
        out.push_str(&assemble_program(&arm.body, dialect)?);
        out.push_str(" ;; ");
    }
    out.push_str("esac");
    Ok(out)
}

// Assemble a shell function definition into POSIX `name() ...` syntax.
fn assemble_function(func: &IrFunction, dialect: ShellDialect) -> Result<String, AbaloneError> {
    Ok(format!(
        "{}() {}",
        func.name,
        assemble_statement(&func.body, dialect)?
    ))
}

// Assemble an `if / elif / else / fi` conditional into shell source.
fn assemble_if(ir_if: &IrIf, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let mut out = String::new();
    for (idx, (cond, body)) in ir_if.branches.iter().enumerate() {
        if idx == 0 {
            out.push_str("if ");
        } else {
            out.push_str("; elif ");
        }
        out.push_str(&assemble_program(cond, dialect)?);
        out.push_str("; then ");
        out.push_str(&assemble_program(body, dialect)?);
    }
    if let Some(else_b) = &ir_if.else_branch {
        out.push_str("; else ");
        out.push_str(&assemble_program(else_b, dialect)?);
    }
    out.push_str("; fi");
    Ok(out)
}

// Assemble a list of pipelines joined by `&&`, `||`, `;`, or `&`.
fn assemble_list(list: &IrList, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let mut out = assemble_pipeline(&list.first, dialect)?;
    for (op, pl) in &list.rest {
        match op {
            IrListOp::Seq => {
                out.push_str("; ");
                out.push_str(&assemble_pipeline(pl, dialect)?);
            }
            IrListOp::And => {
                out.push_str(" && ");
                out.push_str(&assemble_pipeline(pl, dialect)?);
            }
            IrListOp::Or => {
                out.push_str(" || ");
                out.push_str(&assemble_pipeline(pl, dialect)?);
            }
            IrListOp::Background => {
                out.push_str(" &");
                if !pl.elements.is_empty() {
                    out.push(' ');
                    out.push_str(&assemble_pipeline(pl, dialect)?);
                }
            }
        }
    }
    Ok(out)
}

// Assemble a pipeline of commands/compounds joined by `|`.
fn assemble_pipeline(pl: &IrPipeline, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let mut parts = Vec::with_capacity(pl.elements.len());
    for elem in &pl.elements {
        match elem {
            IrPipelineElement::Command(cmd) => parts.push(assemble_command(cmd, dialect)?),
            IrPipelineElement::Compound { stmt, redirects } => {
                let mut s = assemble_statement(stmt, dialect)?;
                for redir in redirects {
                    s.push(' ');
                    s.push_str(&assemble_redirect(redir, dialect)?);
                }
                parts.push(s);
            }
        }
    }
    let joined = parts.join(" | ");
    if pl.negated {
        Ok(format!("! {joined}"))
    } else {
        Ok(joined)
    }
}

// Assemble a single command with its env assignments, escaped args, and redirects.
fn assemble_command(cmd: &IrCommand, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let mut parts = Vec::new();

    for env in &cmd.env_assignments {
        let val = escape_word(&env.value, dialect)?;
        parts.push(format!("{}={val}", env.key));
    }

    if let Some(prog) = &cmd.program {
        parts.push(escape_word(prog, dialect)?);
    }

    for arg in &cmd.args {
        parts.push(escape_word(arg, dialect)?);
    }

    for redir in &cmd.redirects {
        parts.push(assemble_redirect(redir, dialect)?);
    }

    Ok(parts.join(" "))
}

// Assemble an I/O redirection (and any attached here-document body).
fn assemble_redirect(redir: &IrRedirect, dialect: ShellDialect) -> Result<String, AbaloneError> {
    let op = redirect_op(redir.kind, dialect)?;
    let fd_prefix = redir.fd.map(|f| f.to_string()).unwrap_or_default();
    let target = escape_word(&redir.target, dialect)?;
    let mut s = format!("{fd_prefix}{op} {target}");
    if let Some(body) = &redir.here_doc_body {
        s.push('\n');
        s.push_str(body);
        s.push_str(&redir.target.display_text());
    }
    Ok(s)
}

// Map a RedirectKind to its dialect-specific shell operator string.
fn redirect_op(kind: RedirectKind, dialect: ShellDialect) -> Result<&'static str, AbaloneError> {
    match kind {
        RedirectKind::Stdin => Ok("<"),
        RedirectKind::StdoutTruncate => Ok(">"),
        RedirectKind::StdoutAppend => Ok(">>"),
        RedirectKind::DupIn => Ok("<&"),
        RedirectKind::DupOut => Ok(">&"),
        RedirectKind::StdoutStderrTruncate => match dialect {
            ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ash | ShellDialect::Fish => {
                Ok(">")
            }
            ShellDialect::Bash | ShellDialect::Zsh => Ok("&>"),
        },
        RedirectKind::StdoutStderrAppend => match dialect {
            ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ash | ShellDialect::Fish => {
                Ok(">>")
            }
            ShellDialect::Bash | ShellDialect::Zsh => Ok("&>>"),
        },
        RedirectKind::HereString => match dialect {
            ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ash | ShellDialect::Fish => {
                Err(AbaloneError::Assembly(format!(
                    "here-string `<<<` is not supported in {}",
                    dialect
                )))
            }
            ShellDialect::Bash | ShellDialect::Zsh => Ok("<<<"),
        },
        RedirectKind::HereDoc => Ok("<<"),
        RedirectKind::HereDocStrip => Ok("<<-"),
    }
}

/// Escape an [`IrWord`] safely for the target [`ShellDialect`].
pub fn escape_word(word: &IrWord, dialect: ShellDialect) -> Result<String, AbaloneError> {
    if word.parts.is_empty() {
        return Ok("''".to_string());
    }

    // Fast path: static words without variables, command/process substitutions, arithmetic, or ANSI-C quotes
    if !word.has_variable()
        && !word.has_command_sub()
        && !word
            .parts
            .iter()
            .any(|p| matches!(p, IrWordPart::AnsiCQuoted(_) | IrWordPart::Arithmetic(_)))
    {
        let text = word.display_text();
        return escape_static_str(&text);
    }

    let mut out = String::new();
    for part in &word.parts {
        match part {
            IrWordPart::Literal(s) | IrWordPart::SingleQuoted(s) => {
                out.push_str(&escape_static_str(s)?);
            }
            IrWordPart::AnsiCQuoted(s) => {
                out.push_str(&format!("$'{s}'"));
            }
            IrWordPart::DoubleQuoted(inner) => {
                out.push('"');
                for p in inner {
                    out.push_str(&assemble_double_quoted_part(p, dialect)?);
                }
                out.push('"');
            }
            IrWordPart::Variable(v) => out.push_str(&assemble_var(v)),
            IrWordPart::Arithmetic(expr) => out.push_str(&format!("$(({expr}))")),
            IrWordPart::CommandSub(prog) => {
                let inner = assemble_program(prog, dialect)?;
                out.push_str(&format!("$({inner})"));
            }
            IrWordPart::ProcessSub { is_output, program } => {
                if !dialect.supports_bash_extensions() {
                    return Err(AbaloneError::Assembly(format!(
                        "process substitution is not supported in {}",
                        dialect
                    )));
                }
                let inner = assemble_program(program, dialect)?;
                let prefix = if *is_output { ">" } else { "<" };
                out.push_str(&format!("{prefix}({inner})"));
            }
        }
    }
    Ok(out)
}

// Escape and assemble a word part inside a double-quoted string.
fn assemble_double_quoted_part(
    part: &IrWordPart,
    dialect: ShellDialect,
) -> Result<String, AbaloneError> {
    match part {
        IrWordPart::Literal(s) | IrWordPart::SingleQuoted(s) | IrWordPart::AnsiCQuoted(s) => {
            if s.contains('\0') {
                return Err(AbaloneError::Assembly("cannot escape NUL byte".to_string()));
            }
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if matches!(ch, '"' | '\\' | '$' | '`') {
                    out.push('\\');
                }
                out.push(ch);
            }
            Ok(out)
        }
        IrWordPart::DoubleQuoted(inner) => {
            let mut out = String::new();
            for p in inner {
                out.push_str(&assemble_double_quoted_part(p, dialect)?);
            }
            Ok(out)
        }
        IrWordPart::Variable(v) => Ok(assemble_var(v)),
        IrWordPart::Arithmetic(expr) => Ok(format!("$(({expr}))")),
        IrWordPart::CommandSub(prog) => {
            let inner = assemble_program(prog, dialect)?;
            Ok(format!("$({inner})"))
        }
        IrWordPart::ProcessSub { is_output, program } => {
            let inner = assemble_program(program, dialect)?;
            let prefix = if *is_output { ">" } else { "<" };
            Ok(format!("{prefix}({inner})"))
        }
    }
}

// Render a variable/parameter expansion back into shell syntax.
fn assemble_var(v: &VarExpansion) -> String {
    if !v.braced && v.modifier.is_none() {
        return format!("${}", v.name);
    }
    match &v.modifier {
        None => format!("${{{}}}", v.name),
        Some(m) => {
            let (op, parts) = match m {
                VarModifier::Default(p) => (":-", p),
                VarModifier::Assign(p) => (":=", p),
                VarModifier::Error(p) => (":?", p),
                VarModifier::Alt(p) => (":+", p),
            };
            let mut val = String::new();
            for part in parts {
                if let IrWordPart::Literal(s) = part {
                    val.push_str(s);
                }
            }
            format!("${{{}{}{}}}", v.name, op, val)
        }
    }
}

// Escape a static string using POSIX single-quoting when needed.
fn escape_static_str(s: &str) -> Result<String, AbaloneError> {
    if s.contains('\0') {
        return Err(AbaloneError::Assembly(
            "cannot escape word containing NUL byte".to_string(),
        ));
    }

    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-'))
    {
        return Ok(s.to_string());
    }

    let mut escaped = String::with_capacity(s.len() + 2);
    escaped.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            escaped.push_str("'\\''");
        } else {
            escaped.push(ch);
        }
    }
    escaped.push('\'');
    Ok(escaped)
}
