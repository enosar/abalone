use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Current version of the Abalone Intermediate Representation schema.
pub const IR_VERSION: u32 = 3;

/// Source location span (byte offsets and 1-based line/column) in the original shell input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    pub start: usize,
    pub end: usize,
    pub line: u32,
    pub column: u32,
}

impl SourceSpan {
    /// Compute a [`SourceSpan`] from byte offsets in `input`.
    #[must_use]
    pub fn from_offsets(input: &str, start: usize, end: usize) -> Self {
        let mut clamped_start = start.min(input.len());
        while clamped_start > 0 && !input.is_char_boundary(clamped_start) {
            clamped_start -= 1;
        }
        let mut clamped_end = end.min(input.len()).max(clamped_start);
        while clamped_end < input.len() && !input.is_char_boundary(clamped_end) {
            clamped_end += 1;
        }
        let prefix = &input[..clamped_start];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
        let last_nl = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
        let column = (clamped_start - last_nl) as u32 + 1;
        Self {
            start: clamped_start,
            end: clamped_end,
            line,
            column,
        }
    }
}

/// Target shell dialect for parsing, validation, and safety analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShellDialect {
    Sh,
    Bash,
    Zsh,
    Dash,
    Ash,
    Ksh,
    Mksh,
    Fish,
}

impl ShellDialect {
    /// Return the canonical shell dialect name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            ShellDialect::Sh => "sh",
            ShellDialect::Bash => "bash",
            ShellDialect::Zsh => "zsh",
            ShellDialect::Dash => "dash",
            ShellDialect::Ash => "ash",
            ShellDialect::Ksh => "ksh",
            ShellDialect::Mksh => "mksh",
            ShellDialect::Fish => "fish",
        }
    }

    /// Returns `true` if this dialect uses POSIX-compatible shell syntax.
    #[must_use]
    pub fn is_posix_compatible(&self) -> bool {
        !matches!(self, ShellDialect::Fish)
    }

    /// Returns `true` if this dialect supports Bash/Zsh/Ksh/Mksh extensions
    /// (`[[ ... ]]`, `(( ... ))`, `<<<`, `&>`, `|&`, `<(...)`, `function` keyword).
    #[must_use]
    pub fn supports_bash_extensions(&self) -> bool {
        self.supports_function_keyword()
    }

    /// Returns `true` if POSIX shell functions (`name() { ... }`) are supported.
    #[must_use]
    pub fn supports_posix_functions(&self) -> bool {
        self.is_posix_compatible()
    }

    /// Returns `true` if shell variable assignments and expansions are supported.
    #[must_use]
    pub fn supports_variables(&self) -> bool {
        self.is_posix_compatible()
    }

    /// Returns `true` if conditional statements are supported.
    #[must_use]
    pub fn supports_conditionals(&self) -> bool {
        self.is_posix_compatible()
    }

    /// Returns `true` if loop statements are supported.
    #[must_use]
    pub fn supports_loops(&self) -> bool {
        self.is_posix_compatible()
    }

    /// Returns `true` if the `function` keyword is supported.
    #[must_use]
    pub fn supports_function_keyword(&self) -> bool {
        matches!(
            self,
            ShellDialect::Bash | ShellDialect::Zsh | ShellDialect::Ksh | ShellDialect::Mksh
        )
    }

    /// Returns `true` if `[[ ... ]]` extended test expressions are supported.
    #[must_use]
    pub fn supports_extended_test(&self) -> bool {
        matches!(
            self,
            ShellDialect::Bash | ShellDialect::Zsh | ShellDialect::Ksh | ShellDialect::Mksh
        )
    }

    /// Returns `true` if `(( ... ))` arithmetic commands are supported.
    #[must_use]
    pub fn supports_arithmetic_commands(&self) -> bool {
        matches!(
            self,
            ShellDialect::Bash | ShellDialect::Zsh | ShellDialect::Ksh | ShellDialect::Mksh
        )
    }

    /// Returns `true` if process substitutions (`<(...)`, `>(...)`) are supported.
    #[must_use]
    pub fn supports_process_substitution(&self) -> bool {
        matches!(
            self,
            ShellDialect::Bash | ShellDialect::Zsh | ShellDialect::Ksh | ShellDialect::Mksh
        )
    }

    /// Returns `true` if here-strings (`<<<`) are supported.
    #[must_use]
    pub fn supports_here_strings(&self) -> bool {
        matches!(
            self,
            ShellDialect::Bash | ShellDialect::Zsh | ShellDialect::Ksh | ShellDialect::Mksh
        )
    }

    /// Returns `true` if `select` loops are supported.
    #[must_use]
    pub fn supports_select(&self) -> bool {
        matches!(
            self,
            ShellDialect::Bash | ShellDialect::Zsh | ShellDialect::Ksh | ShellDialect::Mksh
        )
    }

    /// Returns `true` if Zsh `repeat` loops are supported.
    #[must_use]
    pub fn supports_repeat(&self) -> bool {
        matches!(self, ShellDialect::Zsh)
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

    // Parse a shell dialect string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "sh" => Ok(ShellDialect::Sh),
            "bash" => Ok(ShellDialect::Bash),
            "zsh" => Ok(ShellDialect::Zsh),
            "dash" => Ok(ShellDialect::Dash),
            "ash" => Ok(ShellDialect::Ash),
            "ksh" | "ksh93" => Ok(ShellDialect::Ksh),
            "mksh" => Ok(ShellDialect::Mksh),
            "fish" => Ok(ShellDialect::Fish),
            _ => Err(format!("unsupported shell dialect: `{s}`")),
        }
    }
}

/// Classification of dynamic or unresolved expressions in the IR.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DynamicKind {
    VariableExpansion { name: String, has_modifier: bool },
    ArithmeticExpansion { expr: String },
    CommandSubstitution,
    ProcessSubstitution { is_output: bool },
}

/// A tracked dynamic or unresolved expression with its location/role.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DynamicExpression {
    pub kind: DynamicKind,
    pub role: String,
    pub quoted: bool,
}

/// Collect unbraced parameter-expansion variable names from an arithmetic
/// expression string accepted by the parser (`$NAME`, `$1`, and special
/// parameters such as `$?`/`$#`). Dynamic braced expansions and command
/// substitutions are rejected by the parser before reaching this helper.
#[must_use]
pub fn arithmetic_expression_variables(expr: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let mut variables = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'$' {
            index += 1;
            continue;
        }
        let next = bytes.get(index + 1).copied();
        match next {
            Some(byte) if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = index + 1;
                let mut end = start + 1;
                while let Some(&byte) = bytes.get(end) {
                    if byte.is_ascii_alphanumeric() || byte == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                variables.push(expr[start..end].to_string());
                index = end;
            }
            Some(byte)
                if matches!(
                    byte,
                    b'?' | b'#' | b'@' | b'*' | b'$' | b'!' | b'-' | b'0'..=b'9'
                ) =>
            {
                variables.push((byte as char).to_string());
                index += 2;
            }
            _ => index += 1,
        }
    }
    variables
}

fn push_arithmetic_dynamic(expr: &str, role: &str, quoted: bool, out: &mut Vec<DynamicExpression>) {
    out.push(DynamicExpression {
        kind: DynamicKind::ArithmeticExpansion {
            expr: expr.to_string(),
        },
        role: role.to_string(),
        quoted,
    });
    for name in arithmetic_expression_variables(expr) {
        out.push(DynamicExpression {
            kind: DynamicKind::VariableExpansion {
                name,
                has_modifier: false,
            },
            role: role.to_string(),
            quoted,
        });
    }
}

/// Top-level IR representation of a parsed shell script or command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrProgram {
    pub statements: Vec<IrStatement>,
}

impl IrProgram {
    /// Deterministic canonical JSON serialization of the IR.
    #[must_use]
    pub fn canonical_serialize(&self) -> String {
        serde_json::to_string(self).expect("IrProgram serialization is infallible")
    }

    /// Deserialize an [`IrProgram`] from canonical JSON.
    pub fn from_canonical_json(json: &str) -> Result<Self, crate::error::ParseError> {
        if canonical_json_nesting_depth(json) > MAX_CANONICAL_JSON_DEPTH {
            return Err(crate::error::ParseError::new(
                format!(
                    "invalid canonical IR JSON: maximum nesting depth ({MAX_CANONICAL_JSON_DEPTH}) exceeded"
                ),
                None,
            ));
        }
        let mut deserializer = serde_json::Deserializer::from_str(json);
        deserializer.disable_recursion_limit();
        let program = Self::deserialize(&mut deserializer).map_err(|e| {
            crate::error::ParseError::new(format!("invalid canonical IR JSON: {e}"), None)
        })?;
        deserializer.end().map_err(|e| {
            crate::error::ParseError::new(format!("invalid canonical IR JSON: {e}"), None)
        })?;
        validate_pipeline_connectors(&program)?;
        Ok(program)
    }

    /// Collect all dynamic / unresolved expressions across all statements in this program.
    #[must_use]
    pub fn collect_dynamic_expressions(&self) -> Vec<DynamicExpression> {
        let mut out = Vec::new();
        for stmt in &self.statements {
            stmt.collect_dynamic(&mut out);
        }
        out
    }
}

/// Canonical IR JSON nesting limit aligned with the parser's scope budget.
///
/// Each parser scope can add several serialized wrapper containers (list,
/// pipeline, compound element, statement), so allow a generous per-scope
/// multiplier over [`crate::parser::MAX_PARSE_DEPTH`]. The parser also enforces
/// this exact serialized-container depth at every parse endpoint through
/// [`canonical_json_program_depth`], including nested substitution and trap
/// handler programs, so every accepted syntax tree round-trips through
/// canonical JSON. The limit is enforced iteratively before calling
/// `serde_json` with its recursion limit disabled, keeping decoding
/// stack-bounded by an accepted syntax tree's depth.
pub(crate) const MAX_CANONICAL_JSON_DEPTH: usize = crate::parser::MAX_PARSE_DEPTH * 12 + 64;

// Compute maximum `{`/`[` nesting depth in JSON text, ignoring brackets inside strings.
fn canonical_json_nesting_depth(json: &str) -> usize {
    let bytes = json.as_bytes();
    let mut depth = 0usize;
    let mut max_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max_depth
}

// One pending IR value while iteratively computing the canonical JSON
// container depth. `parent_depth` counts the JSON containers already open
// around this value, mirroring serde's externally tagged enum encoding.
#[derive(Clone, Copy)]
enum JsonDepthTask<'a> {
    Program(&'a IrProgram, usize),
    Statement(&'a IrStatement, usize),
    List(&'a IrList, usize),
    If(&'a IrIf, usize),
    For(&'a IrFor, usize),
    Loop(&'a IrLoop, usize),
    Repeat(&'a IrRepeat, usize),
    Case(&'a IrCase, usize),
    CaseArm(&'a IrCaseArm, usize),
    Function(&'a IrFunction, usize),
    Trap(&'a IrTrap, usize),
    TrapAction(&'a TrapAction, usize),
    Pipeline(&'a IrPipeline, usize),
    PipelineElement(&'a IrPipelineElement, usize),
    Command(&'a IrCommand, usize),
    Redirect(&'a IrRedirect, usize),
    EnvAssignment(&'a EnvAssignment, usize),
    Word(&'a IrWord, usize),
    WordPart(&'a IrWordPart, usize),
    VarExpansion(&'a VarExpansion, usize),
    VarModifier(&'a VarModifier, usize),
}

// Compute the maximum JSON container nesting depth of `program`'s canonical
// serialization without allocating JSON or recursing over the syntax tree.
pub(crate) fn canonical_json_program_depth(program: &IrProgram) -> usize {
    let mut max_depth = 0usize;
    let mut stack = vec![JsonDepthTask::Program(program, 0)];
    while let Some(task) = stack.pop() {
        match task {
            JsonDepthTask::Program(prog, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                let statements = object + 1;
                max_depth = max_depth.max(statements);
                for stmt in &prog.statements {
                    stack.push(JsonDepthTask::Statement(stmt, statements));
                }
            }
            JsonDepthTask::Statement(stmt, parent) => {
                let wrapper = parent + 1;
                max_depth = max_depth.max(wrapper);
                match stmt {
                    IrStatement::List(list) => stack.push(JsonDepthTask::List(list, wrapper)),
                    IrStatement::If(ir_if) => stack.push(JsonDepthTask::If(ir_if, wrapper)),
                    IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                        stack.push(JsonDepthTask::For(ir_for, wrapper));
                    }
                    IrStatement::ArithmeticFor { body, .. } => {
                        let content = wrapper + 1;
                        max_depth = max_depth.max(content);
                        stack.push(JsonDepthTask::Program(body, content));
                    }
                    IrStatement::While(lp) | IrStatement::Until(lp) => {
                        stack.push(JsonDepthTask::Loop(lp, wrapper));
                    }
                    IrStatement::Repeat(rep) => stack.push(JsonDepthTask::Repeat(rep, wrapper)),
                    IrStatement::Case(ir_case) => {
                        stack.push(JsonDepthTask::Case(ir_case, wrapper));
                    }
                    IrStatement::Function(func) => {
                        stack.push(JsonDepthTask::Function(func, wrapper));
                    }
                    IrStatement::Coproc { body, .. } => {
                        let content = wrapper + 1;
                        max_depth = max_depth.max(content);
                        stack.push(JsonDepthTask::Statement(body, content));
                    }
                    IrStatement::Trap(trap) => stack.push(JsonDepthTask::Trap(trap, wrapper)),
                    IrStatement::Arithmetic(_) => {}
                    IrStatement::ExtendedTest(words) => {
                        let array = wrapper + 1;
                        max_depth = max_depth.max(array);
                        for word in words {
                            stack.push(JsonDepthTask::Word(word, array));
                        }
                    }
                    IrStatement::Subshell(prog) | IrStatement::BraceGroup(prog) => {
                        stack.push(JsonDepthTask::Program(prog, wrapper));
                    }
                }
            }
            JsonDepthTask::List(list, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Pipeline(&list.first, object));
                let rest = object + 1;
                max_depth = max_depth.max(rest);
                for (_, pipeline) in &list.rest {
                    let tuple = rest + 1;
                    max_depth = max_depth.max(tuple);
                    stack.push(JsonDepthTask::Pipeline(pipeline, tuple));
                }
            }
            JsonDepthTask::If(ir_if, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                let branches = object + 1;
                max_depth = max_depth.max(branches);
                for (condition, body) in &ir_if.branches {
                    let tuple = branches + 1;
                    max_depth = max_depth.max(tuple);
                    stack.push(JsonDepthTask::Program(condition, tuple));
                    stack.push(JsonDepthTask::Program(body, tuple));
                }
                if let Some(else_branch) = &ir_if.else_branch {
                    stack.push(JsonDepthTask::Program(else_branch, object));
                }
            }
            JsonDepthTask::For(ir_for, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                if let Some(items) = &ir_for.items {
                    let array = object + 1;
                    max_depth = max_depth.max(array);
                    for item in items {
                        stack.push(JsonDepthTask::Word(item, array));
                    }
                }
                stack.push(JsonDepthTask::Program(&ir_for.body, object));
            }
            JsonDepthTask::Loop(lp, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Program(&lp.condition, object));
                stack.push(JsonDepthTask::Program(&lp.body, object));
            }
            JsonDepthTask::Repeat(rep, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Word(&rep.count, object));
                stack.push(JsonDepthTask::Program(&rep.body, object));
            }
            JsonDepthTask::Case(ir_case, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Word(&ir_case.word, object));
                let arms = object + 1;
                max_depth = max_depth.max(arms);
                for arm in &ir_case.arms {
                    stack.push(JsonDepthTask::CaseArm(arm, arms));
                }
            }
            JsonDepthTask::CaseArm(arm, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                let patterns = object + 1;
                max_depth = max_depth.max(patterns);
                for pattern in &arm.patterns {
                    stack.push(JsonDepthTask::Word(pattern, patterns));
                }
                stack.push(JsonDepthTask::Program(&arm.body, object));
            }
            JsonDepthTask::Function(func, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Statement(&func.body, object));
            }
            JsonDepthTask::Trap(trap, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::TrapAction(&trap.action, object));
                let signals = object + 1;
                max_depth = max_depth.max(signals);
                let redirects = object + 1;
                max_depth = max_depth.max(redirects);
                for redirect in &trap.redirects {
                    stack.push(JsonDepthTask::Redirect(redirect, redirects));
                }
                let assignments = object + 1;
                max_depth = max_depth.max(assignments);
                for assignment in &trap.env_assignments {
                    stack.push(JsonDepthTask::EnvAssignment(assignment, assignments));
                }
            }
            JsonDepthTask::TrapAction(action, parent) => match action {
                TrapAction::Handler(prog) => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                    stack.push(JsonDepthTask::Program(prog, wrapper));
                }
                TrapAction::Dynamic(word) => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                    stack.push(JsonDepthTask::Word(word, wrapper));
                }
                TrapAction::Reset | TrapAction::Ignore | TrapAction::List => {}
            },
            JsonDepthTask::Pipeline(pipeline, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                let elements = object + 1;
                max_depth = max_depth.max(elements);
                let pipes = object + 1;
                max_depth = max_depth.max(pipes);
                for element in &pipeline.elements {
                    stack.push(JsonDepthTask::PipelineElement(element, elements));
                }
            }
            JsonDepthTask::PipelineElement(element, parent) => {
                let wrapper = parent + 1;
                max_depth = max_depth.max(wrapper);
                match element {
                    IrPipelineElement::Command(command) => {
                        stack.push(JsonDepthTask::Command(command, wrapper));
                    }
                    IrPipelineElement::Compound { stmt, redirects } => {
                        let content = wrapper + 1;
                        max_depth = max_depth.max(content);
                        stack.push(JsonDepthTask::Statement(stmt, content));
                        let redirs = content + 1;
                        max_depth = max_depth.max(redirs);
                        for redirect in redirects {
                            stack.push(JsonDepthTask::Redirect(redirect, redirs));
                        }
                    }
                }
            }
            JsonDepthTask::Command(command, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                let assignments = object + 1;
                max_depth = max_depth.max(assignments);
                for assignment in &command.env_assignments {
                    stack.push(JsonDepthTask::EnvAssignment(assignment, assignments));
                }
                if let Some(program) = &command.program {
                    stack.push(JsonDepthTask::Word(program, object));
                }
                let args = object + 1;
                max_depth = max_depth.max(args);
                for arg in &command.args {
                    stack.push(JsonDepthTask::Word(arg, args));
                }
                let redirects = object + 1;
                max_depth = max_depth.max(redirects);
                for redirect in &command.redirects {
                    stack.push(JsonDepthTask::Redirect(redirect, redirects));
                }
            }
            JsonDepthTask::Redirect(redirect, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Word(&redirect.target, object));
            }
            JsonDepthTask::EnvAssignment(assignment, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                stack.push(JsonDepthTask::Word(&assignment.value, object));
            }
            JsonDepthTask::Word(word, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                let parts = object + 1;
                max_depth = max_depth.max(parts);
                for part in &word.parts {
                    stack.push(JsonDepthTask::WordPart(part, parts));
                }
            }
            JsonDepthTask::WordPart(part, parent) => match part {
                IrWordPart::Literal(_)
                | IrWordPart::SingleQuoted(_)
                | IrWordPart::AnsiCQuoted(_)
                | IrWordPart::Arithmetic(_) => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                }
                IrWordPart::DoubleQuoted(parts) => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                    let array = wrapper + 1;
                    max_depth = max_depth.max(array);
                    for part in parts {
                        stack.push(JsonDepthTask::WordPart(part, array));
                    }
                }
                IrWordPart::Variable(variable) => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                    stack.push(JsonDepthTask::VarExpansion(variable, wrapper));
                }
                IrWordPart::CommandSub(prog) => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                    stack.push(JsonDepthTask::Program(prog, wrapper));
                }
                IrWordPart::ProcessSub { program, .. } => {
                    let wrapper = parent + 1;
                    max_depth = max_depth.max(wrapper);
                    let content = wrapper + 1;
                    max_depth = max_depth.max(content);
                    stack.push(JsonDepthTask::Program(program, content));
                }
            },
            JsonDepthTask::VarExpansion(variable, parent) => {
                let object = parent + 1;
                max_depth = max_depth.max(object);
                if let Some(modifier) = &variable.modifier {
                    stack.push(JsonDepthTask::VarModifier(modifier, object));
                }
            }
            JsonDepthTask::VarModifier(modifier, parent) => {
                let wrapper = parent + 1;
                max_depth = max_depth.max(wrapper);
                let array = wrapper + 1;
                max_depth = max_depth.max(array);
                for part in modifier.parts() {
                    stack.push(JsonDepthTask::WordPart(part, array));
                }
            }
        }
    }
    max_depth
}

// Validate structural pipeline connector invariants for decoded canonical IR.
// Legacy JSON with a missing `pipes` field defaults to an empty vector; that
// remains valid only for zero/one-element pipelines, while a multi-stage
// pipeline that lost operator identity is rejected instead of assuming `|`.
fn validate_pipeline_connectors(program: &IrProgram) -> Result<(), crate::error::ParseError> {
    validate_program_connectors(program)
}

fn validate_pipeline_shape(pipeline: &IrPipeline) -> Result<(), crate::error::ParseError> {
    let expected = pipeline.elements.len().saturating_sub(1);
    if pipeline.pipes.len() != expected {
        return Err(crate::error::ParseError::new(
            format!(
                "invalid canonical IR JSON: pipeline has {} element(s) and {} connector operator(s); expected {}",
                pipeline.elements.len(),
                pipeline.pipes.len(),
                expected
            ),
            None,
        ));
    }
    for element in &pipeline.elements {
        match element {
            IrPipelineElement::Command(command) => {
                for assignment in &command.env_assignments {
                    validate_word_connectors(&assignment.value)?;
                }
                if let Some(program) = &command.program {
                    validate_word_connectors(program)?;
                }
                for arg in &command.args {
                    validate_word_connectors(arg)?;
                }
                for redirect in &command.redirects {
                    validate_word_connectors(&redirect.target)?;
                }
            }
            IrPipelineElement::Compound { stmt, redirects } => {
                validate_statement_connectors(stmt)?;
                for redirect in redirects {
                    validate_word_connectors(&redirect.target)?;
                }
            }
        }
    }
    Ok(())
}

fn validate_program_connectors(program: &IrProgram) -> Result<(), crate::error::ParseError> {
    for statement in &program.statements {
        validate_statement_connectors(statement)?;
    }
    Ok(())
}

fn validate_statement_connectors(statement: &IrStatement) -> Result<(), crate::error::ParseError> {
    match statement {
        IrStatement::List(list) => {
            validate_pipeline_shape(&list.first)?;
            for (_, pipeline) in &list.rest {
                validate_pipeline_shape(pipeline)?;
            }
        }
        IrStatement::If(ir_if) => {
            for (condition, body) in &ir_if.branches {
                validate_program_connectors(condition)?;
                validate_program_connectors(body)?;
            }
            if let Some(else_branch) = &ir_if.else_branch {
                validate_program_connectors(else_branch)?;
            }
        }
        IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
            if let Some(items) = &ir_for.items {
                for item in items {
                    validate_word_connectors(item)?;
                }
            }
            validate_program_connectors(&ir_for.body)?;
        }
        IrStatement::ArithmeticFor { body, .. } => validate_program_connectors(body)?,
        IrStatement::While(lp) | IrStatement::Until(lp) => {
            validate_program_connectors(&lp.condition)?;
            validate_program_connectors(&lp.body)?;
        }
        IrStatement::Repeat(repeat) => {
            validate_word_connectors(&repeat.count)?;
            validate_program_connectors(&repeat.body)?;
        }
        IrStatement::Case(ir_case) => {
            validate_word_connectors(&ir_case.word)?;
            for arm in &ir_case.arms {
                for pattern in &arm.patterns {
                    validate_word_connectors(pattern)?;
                }
                validate_program_connectors(&arm.body)?;
            }
        }
        IrStatement::Function(func) => validate_statement_connectors(&func.body)?,
        IrStatement::Coproc { body, .. } => validate_statement_connectors(body)?,
        IrStatement::Trap(trap) => {
            for assignment in &trap.env_assignments {
                validate_word_connectors(&assignment.value)?;
            }
            match &trap.action {
                TrapAction::Handler(program) => validate_program_connectors(program)?,
                TrapAction::Dynamic(word) => validate_word_connectors(word)?,
                TrapAction::Reset | TrapAction::Ignore | TrapAction::List => {}
            }
            for redirect in &trap.redirects {
                validate_word_connectors(&redirect.target)?;
            }
        }
        IrStatement::Arithmetic(_) => {}
        IrStatement::ExtendedTest(words) => {
            for word in words {
                validate_word_connectors(word)?;
            }
        }
        IrStatement::Subshell(program) | IrStatement::BraceGroup(program) => {
            validate_program_connectors(program)?;
        }
    }
    Ok(())
}

fn validate_word_connectors(word: &IrWord) -> Result<(), crate::error::ParseError> {
    for part in &word.parts {
        validate_word_part_connectors(part)?;
    }
    Ok(())
}

fn validate_word_part_connectors(part: &IrWordPart) -> Result<(), crate::error::ParseError> {
    match part {
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::Arithmetic(_) => {}
        IrWordPart::DoubleQuoted(parts) => {
            for inner in parts {
                validate_word_part_connectors(inner)?;
            }
        }
        IrWordPart::Variable(variable) => {
            if let Some(modifier) = &variable.modifier {
                for inner in modifier.parts() {
                    validate_word_part_connectors(inner)?;
                }
            }
        }
        IrWordPart::CommandSub(program) | IrWordPart::ProcessSub { program, .. } => {
            validate_program_connectors(program)?;
        }
    }
    Ok(())
}

/// A statement in the shell IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrStatement {
    /// A list of pipelines joined by `&&`, `||`, `;`, or `&`.
    List(IrList),
    /// An `if ... then ... [elif ...]* [else ...] fi` conditional.
    If(IrIf),
    /// A `for <var> [in <words...>] do ... done` loop.
    For(IrFor),
    /// A `select <var> [in <words...>] do ... done` loop (bash/zsh/ksh/mksh).
    Select(IrFor),
    /// A C-style arithmetic `for (( init; cond; step )); do ... done` loop (bash/zsh/ksh/mksh).
    ArithmeticFor {
        init: String,
        cond: String,
        step: String,
        body: IrProgram,
    },
    /// A `while <cond> do ... done` loop.
    While(IrLoop),
    /// An `until <cond> do ... done` loop.
    Until(IrLoop),
    /// A Zsh `repeat <count> do ... done` loop.
    Repeat(IrRepeat),
    /// A `case <word> in ... esac` conditional.
    Case(IrCase),
    /// A shell function definition (`name() ...` or `function name ...`).
    Function(IrFunction),
    /// A coprocess (`coproc [NAME] command`) (bash/zsh/ksh/mksh).
    Coproc {
        name: Option<String>,
        body: Box<IrStatement>,
    },
    /// A signal handler (`trap [action] [signals...]`).
    Trap(IrTrap),
    /// An arithmetic command `(( ... ))` (bash/zsh/ksh/mksh).
    Arithmetic(String),
    /// An extended test expression `[[ ... ]]` (bash/zsh/ksh/mksh).
    ExtendedTest(Vec<IrWord>),
    /// A subshell `( ... )`.
    Subshell(IrProgram),
    /// A brace group `{ ...; }`.
    BraceGroup(IrProgram),
}

/// A `for` loop (`for var in words...; do body; done`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrFor {
    pub var: String,
    pub items: Option<Vec<IrWord>>,
    pub body: IrProgram,
}

/// A Zsh `repeat` loop (`repeat count do body done`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrRepeat {
    pub count: IrWord,
    pub body: IrProgram,
}

/// A `while` or `until` loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrLoop {
    pub condition: IrProgram,
    pub body: IrProgram,
}

/// A `case` statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrCase {
    pub word: IrWord,
    pub arms: Vec<IrCaseArm>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrCaseArm {
    pub patterns: Vec<IrWord>,
    pub body: IrProgram,
}

/// A shell function definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrFunction {
    pub name: String,
    pub body: Box<IrStatement>,
}

/// Action associated with a `trap` signal handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrapAction {
    /// Statically parsed handler program (`trap 'cmd' SIG...`).
    Handler(IrProgram),
    /// Dynamically constructed handler word (`trap "$CMD" SIG...`), tracked for fail-closed analysis.
    Dynamic(IrWord),
    /// Reset signal disposition to default (`trap - SIG...`).
    Reset,
    /// Ignore the specified signals (`trap '' SIG...`).
    Ignore,
    /// List active traps (`trap` or `trap -p` / `trap -l`).
    List,
}

/// A `trap` signal-handler statement (`trap [action] [signals...] [redirects...]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrTrap {
    pub action: TrapAction,
    /// Static signal names/numbers; dynamic signal operands are rejected at parse time.
    pub signals: Vec<String>,
    /// Interspersed redirections attached to the `trap` builtin invocation.
    pub redirects: Vec<IrRedirect>,
    /// Leading environment assignments before the `trap` builtin, in source order.
    #[serde(default)]
    pub env_assignments: Vec<EnvAssignment>,
}

/// A list of pipelines connected by list operators (`&&`, `||`, `;`, `&`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrList {
    pub first: IrPipeline,
    pub rest: Vec<(IrListOp, IrPipeline)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrListOp {
    Seq,
    And,
    Or,
    Background,
}

/// Conditional `if` statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrIf {
    pub branches: Vec<(IrProgram, IrProgram)>,
    pub else_branch: Option<IrProgram>,
}

/// Pipeline connector operator identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrPipelineOp {
    /// Standard stdout-to-stdin pipeline (`|`).
    Pipe,
    /// Bash/Zsh combined stdout+stderr-to-stdin pipeline (`|&`).
    PipeBoth,
}

/// A pipeline of commands (`[!] cmd1 | cmd2 | ...`).
///
/// `pipes` has exactly one connector operator between each adjacent pair of
/// `elements` (`pipes.len() == elements.len().saturating_sub(1)`). The empty
/// pipeline sentinel used for trailing background operators has no connectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrPipeline {
    pub negated: bool,
    pub elements: Vec<IrPipelineElement>,
    /// Connector operators in source order between adjacent elements.
    /// Older canonical JSON without this field deserializes to an empty vector;
    /// deserialization rejects any multi-element pipeline that lost connector
    /// identity rather than assuming `|`.
    #[serde(default)]
    pub pipes: Vec<IrPipelineOp>,
}

/// An element within a pipeline: either a simple command or a compound statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrPipelineElement {
    Command(IrCommand),
    Compound {
        stmt: Box<IrStatement>,
        redirects: Vec<IrRedirect>,
    },
}

/// A single command invocation with optional environment assignments and redirects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvAssignment {
    pub key: String,
    pub value: IrWord,
}

/// A structured word composed of literal, quoted, variable, and substitution parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

    /// Returns `true` if this word is completely static (no variables, arithmetic, or substitutions).
    #[must_use]
    pub fn is_fully_static(&self) -> bool {
        self.parts.iter().all(|p| p.is_static())
    }

    /// Collect dynamic expressions contained in this word under `role`.
    pub fn collect_dynamic(&self, role: &str, out: &mut Vec<DynamicExpression>) {
        for part in &self.parts {
            part.collect_dynamic(role, false, out);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
                if let Some(suffix) = &v.suffix {
                    out.push_str("${");
                    out.push_str(&v.name);
                    out.push_str(suffix);
                    out.push('}');
                } else {
                    out.push('$');
                    out.push_str(&v.name);
                }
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
            IrWordPart::Variable(v) => v
                .modifier
                .as_ref()
                .is_some_and(|m| m.parts().iter().any(IrWordPart::has_command_sub)),
            IrWordPart::DoubleQuoted(parts) => parts.iter().any(|p| p.has_command_sub()),
            _ => false,
        }
    }

    /// Returns `true` if this word part is completely static.
    #[must_use]
    pub fn is_static(&self) -> bool {
        match self {
            IrWordPart::Literal(_) | IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) => {
                true
            }
            IrWordPart::DoubleQuoted(parts) => parts.iter().all(|p| p.is_static()),
            IrWordPart::Variable(_)
            | IrWordPart::Arithmetic(_)
            | IrWordPart::CommandSub(_)
            | IrWordPart::ProcessSub { .. } => false,
        }
    }

    fn collect_dynamic(&self, role: &str, quoted: bool, out: &mut Vec<DynamicExpression>) {
        match self {
            IrWordPart::Literal(_) | IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) => {}
            IrWordPart::DoubleQuoted(parts) => {
                for p in parts {
                    p.collect_dynamic(role, true, out);
                }
            }
            IrWordPart::Variable(v) => {
                out.push(DynamicExpression {
                    kind: DynamicKind::VariableExpansion {
                        name: v.name.clone(),
                        has_modifier: v.modifier.is_some() || v.suffix.is_some(),
                    },
                    role: role.to_string(),
                    quoted,
                });
                if let Some(modifier) = &v.modifier {
                    for p in modifier.parts() {
                        p.collect_dynamic(role, quoted, out);
                    }
                }
            }
            IrWordPart::Arithmetic(expr) => {
                push_arithmetic_dynamic(expr, role, quoted, out);
            }
            IrWordPart::CommandSub(prog) => {
                out.push(DynamicExpression {
                    kind: DynamicKind::CommandSubstitution,
                    role: role.to_string(),
                    quoted,
                });
                for stmt in &prog.statements {
                    stmt.collect_dynamic(out);
                }
            }
            IrWordPart::ProcessSub { is_output, program } => {
                out.push(DynamicExpression {
                    kind: DynamicKind::ProcessSubstitution {
                        is_output: *is_output,
                    },
                    role: role.to_string(),
                    quoted,
                });
                for stmt in &program.statements {
                    stmt.collect_dynamic(out);
                }
            }
        }
    }
}

impl IrStatement {
    fn collect_dynamic(&self, out: &mut Vec<DynamicExpression>) {
        match self {
            IrStatement::List(list) => {
                list.first.collect_dynamic(out);
                for (_, pl) in &list.rest {
                    pl.collect_dynamic(out);
                }
            }
            IrStatement::If(ir_if) => {
                for (cond, body) in &ir_if.branches {
                    for s in &cond.statements {
                        s.collect_dynamic(out);
                    }
                    for s in &body.statements {
                        s.collect_dynamic(out);
                    }
                }
                if let Some(el) = &ir_if.else_branch {
                    for s in &el.statements {
                        s.collect_dynamic(out);
                    }
                }
            }
            IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                if let Some(items) = &ir_for.items {
                    for item in items {
                        item.collect_dynamic("for_item", out);
                    }
                }
                for s in &ir_for.body.statements {
                    s.collect_dynamic(out);
                }
            }
            IrStatement::ArithmeticFor {
                init,
                cond,
                step,
                body,
            } => {
                for (role, expr) in [
                    ("arith_for_init", init),
                    ("arith_for_cond", cond),
                    ("arith_for_step", step),
                ] {
                    if !expr.trim().is_empty() {
                        push_arithmetic_dynamic(expr, role, false, out);
                    }
                }
                for s in &body.statements {
                    s.collect_dynamic(out);
                }
            }
            IrStatement::Repeat(rep) => {
                rep.count.collect_dynamic("repeat_count", out);
                for s in &rep.body.statements {
                    s.collect_dynamic(out);
                }
            }
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                for s in &lp.condition.statements {
                    s.collect_dynamic(out);
                }
                for s in &lp.body.statements {
                    s.collect_dynamic(out);
                }
            }
            IrStatement::Case(ir_case) => {
                ir_case.word.collect_dynamic("case_word", out);
                for arm in &ir_case.arms {
                    for p in &arm.patterns {
                        p.collect_dynamic("case_pattern", out);
                    }
                    for s in &arm.body.statements {
                        s.collect_dynamic(out);
                    }
                }
            }
            IrStatement::Function(f) => f.body.collect_dynamic(out),
            IrStatement::Coproc { body, .. } => body.collect_dynamic(out),
            IrStatement::Trap(t) => {
                for env in &t.env_assignments {
                    env.value.collect_dynamic("env_assignment", out);
                }
                match &t.action {
                    TrapAction::Handler(prog) => {
                        for s in &prog.statements {
                            s.collect_dynamic(out);
                        }
                    }
                    TrapAction::Dynamic(w) => w.collect_dynamic("trap_handler", out),
                    TrapAction::Reset | TrapAction::Ignore | TrapAction::List => {}
                }
                for redir in &t.redirects {
                    redir.target.collect_dynamic("trap_redirect", out);
                }
            }
            IrStatement::Arithmetic(expr) => {
                push_arithmetic_dynamic(expr, "arithmetic_cmd", false, out);
            }
            IrStatement::ExtendedTest(words) => {
                for w in words {
                    w.collect_dynamic("extended_test", out);
                }
            }
            IrStatement::Subshell(prog) | IrStatement::BraceGroup(prog) => {
                for s in &prog.statements {
                    s.collect_dynamic(out);
                }
            }
        }
    }
}

impl IrPipeline {
    fn collect_dynamic(&self, out: &mut Vec<DynamicExpression>) {
        for el in &self.elements {
            match el {
                IrPipelineElement::Command(cmd) => {
                    for env in &cmd.env_assignments {
                        env.value.collect_dynamic("env_assignment", out);
                    }
                    if let Some(prog) = &cmd.program {
                        prog.collect_dynamic("program", out);
                    }
                    for arg in &cmd.args {
                        arg.collect_dynamic("arg", out);
                    }
                    for redir in &cmd.redirects {
                        redir.target.collect_dynamic("redirect_target", out);
                    }
                }
                IrPipelineElement::Compound { stmt, redirects } => {
                    stmt.collect_dynamic(out);
                    for redir in redirects {
                        redir.target.collect_dynamic("redirect_target", out);
                    }
                }
            }
        }
    }
}

/// A variable or parameter expansion (`$VAR`, `${VAR:-default}`, `$?`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarExpansion {
    pub name: String,
    pub braced: bool,
    pub modifier: Option<VarModifier>,
    /// Raw braced pattern/transform suffix (for example `/pattern/replacement`
    /// or `#prefix`) whose operator has no dedicated structured variant yet.
    /// Kept verbatim so display rendering preserves the enclosing `${...}`
    /// boundary instead of leaking operators such as `/` into host parsing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VarModifier {
    Default(Vec<IrWordPart>),
    Assign(Vec<IrWordPart>),
    Error(Vec<IrWordPart>),
    Alt(Vec<IrWordPart>),
}

impl VarModifier {
    /// Return the structured word parts of this modifier operand.
    #[must_use]
    pub fn parts(&self) -> &[IrWordPart] {
        match self {
            VarModifier::Default(parts)
            | VarModifier::Assign(parts)
            | VarModifier::Error(parts)
            | VarModifier::Alt(parts) => parts,
        }
    }
}

/// I/O redirection attached to a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrRedirect {
    pub fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: IrWord,
    pub here_doc_body: Option<String>,
    /// Whether a here-document body expands substitutions/parameters (false
    /// for quoted delimiters, single-quoted bodies, and non-heredoc redirects).
    #[serde(default)]
    pub here_doc_expanding: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedirectKind {
    Stdin,
    StdoutTruncate,
    StdoutAppend,
    /// Explicit clobber override (`>|`, POSIX `sh`/Bash/Zsh/Ksh/Mksh).
    StdoutClobber,
    /// Open for read and write (`<>`, POSIX `sh`/Bash/Zsh/Ksh/Mksh).
    ReadWrite,
    DupIn,
    DupOut,
    StdoutStderrTruncate,
    StdoutStderrAppend,
    HereString,
    HereDoc,
    HereDocStrip,
}
