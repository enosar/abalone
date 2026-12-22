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
pub(super) fn collect_word_effects(word: &IrWord, vars: &mut Vec<String>, has_sub: &mut bool) {
    for part in &word.parts {
        collect_part_effects(part, vars, has_sub);
    }
}

// Recursively collect variable names and substitution presence from an `IrWordPart`.
pub(super) fn collect_part_effects(part: &IrWordPart, vars: &mut Vec<String>, has_sub: &mut bool) {
    match part {
        IrWordPart::Variable(v) => {
            if !vars.contains(&v.name) {
                vars.push(v.name.clone());
            }
            if let Some(modifier) = &v.modifier {
                for p in modifier.parts() {
                    collect_part_effects(p, vars, has_sub);
                }
            }
        }
        IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => {
            *has_sub = true;
        }
        IrWordPart::DoubleQuoted(parts) => {
            for p in parts {
                collect_part_effects(p, vars, has_sub);
            }
        }
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::Arithmetic(_) => {}
    }
}

// Convert a syntax-level `IrRedirect` into a `RedirectIntent`.

pub(super) fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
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
        ShellDialect::Sh | ShellDialect::Dash => catalog::SHELL_SH_BUILTINS,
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
        ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ash
    ) && matches!(name, "echo" | "printf")
}
