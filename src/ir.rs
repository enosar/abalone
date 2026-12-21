use std::fmt;
use std::str::FromStr;

/// Target shell dialect for parsing, validation, and command assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellDialect {
    Sh,
    Bash,
    Zsh,
}

impl ShellDialect {
    /// Return the canonical shell dialect name (`"sh"`, `"bash"`, or `"zsh"`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            ShellDialect::Sh => "sh",
            ShellDialect::Bash => "bash",
            ShellDialect::Zsh => "zsh",
        }
    }
}

impl fmt::Display for ShellDialect {
    // Format ShellDialect as its lowercase shell name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ShellDialect {
    type Err = String;

    // Parse a shell dialect string (`"sh"`, `"bash"`, or `"zsh"`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "sh" => Ok(ShellDialect::Sh),
            "bash" => Ok(ShellDialect::Bash),
            "zsh" => Ok(ShellDialect::Zsh),
            _ => Err(format!("unsupported shell dialect: `{s}`")),
        }
    }
}

/// Top-level IR representation of a parsed shell script or command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrProgram {
    pub statements: Vec<IrStatement>,
}

/// A statement in the shell IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrStatement {
    /// A list of pipelines joined by `&&`, `||`, `;`, or `&`.
    List(IrList),
    /// An `if ... then ... [elif ...]* [else ...] fi` conditional.
    If(IrIf),
    /// A `for <var> [in <words...>] do ... done` loop.
    For(IrFor),
    /// A `while <cond> do ... done` loop.
    While(IrLoop),
    /// An `until <cond> do ... done` loop.
    Until(IrLoop),
    /// A `case <word> in ... esac` conditional.
    Case(IrCase),
    /// A shell function definition (`name() ...` or `function name ...`).
    Function(IrFunction),
    /// An arithmetic command `(( ... ))` (bash/zsh).
    Arithmetic(String),
    /// An extended test expression `[[ ... ]]` (bash/zsh).
    ExtendedTest(Vec<IrWord>),
    /// A subshell `( ... )`.
    Subshell(IrProgram),
    /// A brace group `{ ...; }`.
    BraceGroup(IrProgram),
}

/// A `for` loop (`for var in words...; do body; done`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFor {
    pub var: String,
    pub items: Option<Vec<IrWord>>,
    pub body: IrProgram,
}

/// A `while` or `until` loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrLoop {
    pub condition: IrProgram,
    pub body: IrProgram,
}

/// A `case` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCase {
    pub word: IrWord,
    pub arms: Vec<IrCaseArm>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCaseArm {
    pub patterns: Vec<IrWord>,
    pub body: IrProgram,
}

/// A shell function definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFunction {
    pub name: String,
    pub body: Box<IrStatement>,
}

/// A list of pipelines connected by list operators (`&&`, `||`, `;`, `&`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrList {
    pub first: IrPipeline,
    pub rest: Vec<(IrListOp, IrPipeline)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrListOp {
    Seq,
    And,
    Or,
    Background,
}

/// Conditional `if` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrIf {
    pub branches: Vec<(IrProgram, IrProgram)>,
    pub else_branch: Option<IrProgram>,
}

/// A pipeline of commands (`[!] cmd1 | cmd2 | ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrPipeline {
    pub negated: bool,
    pub elements: Vec<IrPipelineElement>,
}

/// An element within a pipeline: either a simple command or a compound statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrPipelineElement {
    Command(IrCommand),
    Compound {
        stmt: Box<IrStatement>,
        redirects: Vec<IrRedirect>,
    },
}

/// A single command invocation with optional environment assignments and redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrCommand {
    pub env_assignments: Vec<EnvAssignment>,
    pub program: Option<IrWord>,
    pub args: Vec<IrWord>,
    pub redirects: Vec<IrRedirect>,
}

impl IrCommand {
    /// Extract all flag-like arguments (supporting GNU `--long`, `--long=val`,
    /// combined short flags `-la` -> `["-la", "-l", "-a"]`, and BSD flags).
    /// Stops flag extraction after `--`.
    pub fn extract_flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        for arg in &self.args {
            let text = arg.display_text();
            if text == "--" {
                break;
            }
            if text.starts_with("--") && text.len() > 2 {
                let name = text.split('=').next().unwrap_or(&text);
                flags.push(name.to_string());
            } else if text.starts_with('-') && text.len() > 1 {
                flags.push(text.clone());
                if text.len() > 2 {
                    for ch in text[1..].chars() {
                        flags.push(format!("-{ch}"));
                    }
                }
            }
        }
        flags
    }
}

/// A `KEY=VALUE` prefix assignment on a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvAssignment {
    pub key: String,
    pub value: IrWord,
}

/// A structured word composed of literal, quoted, variable, and substitution parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrWord {
    pub parts: Vec<IrWordPart>,
}

impl IrWord {
    /// Construct a word containing a single literal part.
    pub fn literal(s: impl Into<String>) -> Self {
        Self {
            parts: vec![IrWordPart::Literal(s.into())],
        }
    }

    /// Returns a human-readable / canonical representation of the word.
    pub fn display_text(&self) -> String {
        let mut out = String::new();
        for part in &self.parts {
            part.push_display(&mut out);
        }
        out
    }

    /// Returns `true` if this word contains any variable expansion.
    pub fn has_variable(&self) -> bool {
        self.parts.iter().any(|p| p.has_variable())
    }

    /// Returns `true` if this word contains any command substitution.
    pub fn has_command_sub(&self) -> bool {
        self.parts.iter().any(|p| p.has_command_sub())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrWordPart {
    Literal(String),
    SingleQuoted(String),
    AnsiCQuoted(String),
    DoubleQuoted(Vec<IrWordPart>),
    Variable(VarExpansion),
    Arithmetic(String),
    CommandSub(Box<IrProgram>),
    ProcessSub {
        is_output: bool,
        program: Box<IrProgram>,
    },
}

impl IrWordPart {
    // Append a human-readable representation of this word part to `out`.
    fn push_display(&self, out: &mut String) {
        match self {
            IrWordPart::Literal(s) | IrWordPart::SingleQuoted(s) | IrWordPart::AnsiCQuoted(s) => {
                out.push_str(s)
            }
            IrWordPart::DoubleQuoted(parts) => {
                for p in parts {
                    p.push_display(out);
                }
            }
            IrWordPart::Variable(v) => {
                out.push('$');
                out.push_str(&v.name);
            }
            IrWordPart::Arithmetic(expr) => {
                out.push_str("$((");
                out.push_str(expr);
                out.push_str("))");
            }
            IrWordPart::CommandSub(_) => out.push_str("$(...)"),
            IrWordPart::ProcessSub { is_output, .. } => {
                out.push_str(if *is_output { ">(...)" } else { "<(...)" });
            }
        }
    }

    /// Returns `true` if this word part contains a variable expansion.
    pub fn has_variable(&self) -> bool {
        match self {
            IrWordPart::Variable(_) => true,
            IrWordPart::DoubleQuoted(parts) => parts.iter().any(|p| p.has_variable()),
            _ => false,
        }
    }

    /// Returns `true` if this word part contains a command or process substitution.
    pub fn has_command_sub(&self) -> bool {
        match self {
            IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => true,
            IrWordPart::DoubleQuoted(parts) => parts.iter().any(|p| p.has_command_sub()),
            _ => false,
        }
    }
}

/// A variable or parameter expansion (`$VAR`, `${VAR:-default}`, `$?`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarExpansion {
    pub name: String,
    pub braced: bool,
    pub modifier: Option<VarModifier>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarModifier {
    Default(Vec<IrWordPart>),
    Assign(Vec<IrWordPart>),
    Error(Vec<IrWordPart>),
    Alt(Vec<IrWordPart>),
}

/// I/O redirection attached to a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrRedirect {
    pub fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: IrWord,
    pub here_doc_body: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    Stdin,
    StdoutTruncate,
    StdoutAppend,
    DupIn,
    DupOut,
    StdoutStderrTruncate,
    StdoutStderrAppend,
    HereString,
    HereDoc,
    HereDocStrip,
}
