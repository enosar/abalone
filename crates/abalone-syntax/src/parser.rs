use std::cell::Cell;

use crate::error::ParseError;
use crate::ir::{
    EnvAssignment, IrCase, IrCaseArm, IrCommand, IrFor, IrFunction, IrIf, IrList, IrListOp, IrLoop,
    IrPipeline, IrPipelineElement, IrPipelineOp, IrProgram, IrRedirect, IrRepeat, IrStatement,
    IrWord, IrWordPart, RedirectKind, ShellDialect, TrapAction, VarExpansion, VarModifier,
};

pub(crate) const MAX_PARSE_DEPTH: usize = 64;
const MAX_PARSE_WORK: usize = 2_000_000;

// Bounded portable numeric trap signal range: 0 is the EXIT pseudo-condition
// and Linux signal numbers span 1..=64 (NSIG - 1).
const MAX_TRAP_SIGNAL_NUMBER: u32 = 64;
// Bash real-time signal names accept SIGRTMIN+N / SIGRTMAX-N offsets within
// the Linux window SIGRTMIN (34) ..= SIGRTMAX (64), i.e. 0..=30.
const MAX_BASH_RT_SIGNAL_OFFSET: u32 = 30;

thread_local! {
    static PARSE_DEPTH: Cell<usize> = const { Cell::new(0) };
    static PARSE_WORK: Cell<usize> = const { Cell::new(0) };
}

struct ParseScope;

impl Drop for ParseScope {
    fn drop(&mut self) {
        PARSE_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn enter_parse_scope() -> Result<ParseScope, ParseError> {
    let current = PARSE_DEPTH.with(Cell::get);
    if current >= MAX_PARSE_DEPTH {
        return Err(ParseError::new(
            "maximum parser nesting depth exceeded",
            None,
        ));
    }
    if current == 0 {
        PARSE_WORK.with(|work| work.set(0));
    }
    PARSE_DEPTH.with(|depth| depth.set(current + 1));
    Ok(ParseScope)
}

fn charge_parse_work(amount: usize) -> Result<(), ParseError> {
    PARSE_WORK.with(|work| {
        let next = work.get().saturating_add(amount);
        if next > MAX_PARSE_WORK {
            Err(ParseError::new("parser work budget exceeded", None))
        } else {
            work.set(next);
            Ok(())
        }
    })
}

fn rebase_parse_error(input: &str, mut err: ParseError, offset: usize) -> ParseError {
    if let Some(span) = err.span {
        let start = span.start.saturating_add(offset).min(input.len());
        let end = span.end.saturating_add(offset).min(input.len()).max(start);
        err.span = Some(crate::ir::SourceSpan::from_offsets(input, start, end));
        err.position = Some(start);
    } else if let Some(pos) = err.position {
        let shifted = pos.saturating_add(offset).min(input.len());
        err.position = Some(shifted);
        err.span = Some(crate::ir::SourceSpan::from_offsets(input, shifted, shifted));
    }
    err
}

// Rebase a diagnostic from a decoded static trap handler text onto the
// enclosing raw source using the decoded-to-raw offset map.
fn rebase_trap_handler_error(
    input: &str,
    mut err: ParseError,
    source_map: &WordSourceMap,
) -> ParseError {
    if let Some(span) = err.span {
        let start = source_map.map_offset(span.start).min(input.len());
        let end = if span.end > span.start {
            source_map
                .map_end_offset(span.end)
                .min(input.len())
                .max(start)
        } else {
            start
        };
        err.span = Some(crate::ir::SourceSpan::from_offsets(input, start, end));
        err.position = Some(start);
    } else if let Some(pos) = err.position {
        let shifted = source_map.map_offset(pos).min(input.len());
        err.position = Some(shifted);
        err.span = Some(crate::ir::SourceSpan::from_offsets(input, shifted, shifted));
    } else {
        let start = source_map.map_offset(0).min(input.len());
        let end = source_map
            .map_end_offset(source_map.decoded_len)
            .min(input.len())
            .max(start);
        err.span = Some(crate::ir::SourceSpan::from_offsets(input, start, end));
        err.position = Some(start);
    }
    err
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word {
        word: IrWord,
        /// True when the word is lexically unquoted/unescaped so keywords can be recognized.
        bare: bool,
        /// True when a lexically raw/unquoted `NAME=` prefix makes the word
        /// eligible to split into an environment assignment.
        env_assignment: bool,
        /// Byte offsets of the raw token in the enclosing input.
        start: usize,
        end: usize,
    },
    Pipe,
    PipeBoth,
    AndIf,
    OrIf,
    Semi {
        explicit: bool,
    },
    DoubleSemi,
    Amp,
    LParen,
    RParen,
    Bang,
    ArithCmd(String),
    ExtendedTest(Vec<IrWord>),
    Redirect {
        fd: Option<u32>,
        kind: RedirectKind,
    },
    HereDocBody {
        body: String,
        expands: bool,
    },
}

#[derive(Debug, Clone)]
struct TrapWord {
    word: IrWord,
    start: usize,
    end: usize,
}

/// One decoded-character segment mapped back to its raw source byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WordSourceSegment {
    decoded_start: usize,
    decoded_end: usize,
    raw_start: usize,
    raw_end: usize,
}

/// Decoded-byte-offset to raw-source-offset map for a statically decoded word.
///
/// Quotes, escapes, ANSI-C decoding, and removed line continuations can all
/// change byte lengths between a decoded word and its source slice. Static
/// `trap` handlers are parsed from decoded text, so nested diagnostics need
/// this map to recover the original source positions.
#[derive(Debug, Clone)]
struct WordSourceMap {
    enabled: bool,
    decoded_len: usize,
    raw_start: usize,
    raw_end: usize,
    segments: Vec<WordSourceSegment>,
}

impl WordSourceMap {
    fn disabled() -> Self {
        Self {
            enabled: false,
            decoded_len: 0,
            raw_start: 0,
            raw_end: 0,
            segments: Vec::new(),
        }
    }

    fn enabled(raw_start: usize, raw_end: usize) -> Self {
        Self {
            enabled: true,
            decoded_len: 0,
            raw_start,
            raw_end,
            segments: Vec::new(),
        }
    }

    fn record_char(&mut self, ch: char, raw_start: usize, raw_end: usize) {
        if !self.enabled {
            return;
        }
        let decoded_start = self.decoded_len;
        let decoded_end = decoded_start + ch.len_utf8();
        self.segments.push(WordSourceSegment {
            decoded_start,
            decoded_end,
            raw_start,
            raw_end,
        });
        self.decoded_len = decoded_end;
    }

    fn record_verbatim(&mut self, text: &str, raw_start: usize) {
        if !self.enabled {
            return;
        }
        for (offset, ch) in text.char_indices() {
            let char_start = raw_start + offset;
            self.record_char(ch, char_start, char_start + ch.len_utf8());
        }
    }

    fn map_offset(&self, offset: usize) -> usize {
        if !self.enabled {
            return offset;
        }
        if self.segments.is_empty() {
            return self.raw_start;
        }
        for segment in &self.segments {
            if offset < segment.decoded_end {
                if offset <= segment.decoded_start {
                    return segment.raw_start;
                }
                let relative = offset - segment.decoded_start;
                if segment.raw_end.saturating_sub(segment.raw_start)
                    == segment.decoded_end.saturating_sub(segment.decoded_start)
                {
                    return segment.raw_start + relative;
                }
                return segment.raw_start;
            }
        }
        self.segments
            .last()
            .map_or(self.raw_end, |segment| segment.raw_end)
    }

    // Map an exclusive decoded end offset onto the raw source. Unlike a start
    // offset, an end at a decoded segment boundary must use the preceding
    // decoded character's raw end so removed quote boundaries, ANSI-C escapes,
    // and line continuations are not pulled into the span.
    fn map_end_offset(&self, offset: usize) -> usize {
        if !self.enabled {
            return offset;
        }
        if self.segments.is_empty() {
            return self.raw_start;
        }
        for segment in &self.segments {
            if offset <= segment.decoded_end {
                if offset <= segment.decoded_start {
                    return segment.raw_start;
                }
                let relative = offset - segment.decoded_start;
                if segment.raw_end.saturating_sub(segment.raw_start)
                    == segment.decoded_end.saturating_sub(segment.decoded_start)
                {
                    return segment.raw_start + relative;
                }
                return segment.raw_end;
            }
        }
        self.segments
            .last()
            .map_or(self.raw_end, |segment| segment.raw_end)
    }
}

/// Parse a shell script or command string for `dialect` into Layer 1 syntax IR ([`IrProgram`]).
///
/// The shell dialect is the Layer 1 flavor hint (`sh` plain POSIX,
/// `bash`, `zsh`, `ash`, `dash`, `ksh`, `mksh`, or the limited `fish` frontend). Supported constructs:
/// - Simple commands with any flags and arguments (GNU/BSD coreutils & external)
/// - Environment variable assignments (`KEY=VAL cmd`, standalone `KEY=VAL`)
/// - Pipelines (`|`, `|&`, `!`)
/// - Conditionals (`if/elif/else/fi`, `case/in/esac`, `&&`, `||`, `[ ... ]`, `[[ ... ]]`)
/// - Loops (`for/in/do/done`, `while/do/done`, `until/do/done`, arithmetic `for ((...))`, `select` in bash/zsh/ksh/mksh, `repeat` in zsh)
/// - Functions (`name() { ... }` in POSIX flavors and `function name { ... }` in bash/zsh/ksh/mksh)
/// - Arithmetic (`(( ... ))`, `$(( ... ))`)
/// - Subshells (`(...)`) and brace groups (`{ ...; }`)
/// - Coprocesses (`coproc [NAME] command` in bash/zsh/ksh/mksh) and `trap` signal handlers
///   (recursive static handlers; whitespace/comment/newline-only no-op handlers are accepted,
///   malformed explicit semicolons where a statement is required are rejected, numeric reset
///   operands are bounded to 0..=64, and Bash single-operand named signal resets use the
///   documented POSIX/SIGINFO/bounded-RT inventory; dynamic handlers and `$-`/special-parameter
///   operands lower conservatively)
/// - Variables (`$VAR`, `${VAR:-default}`, `$?`, etc.), command substitutions (`$(...)`, `` `...` ``),
///   process substitutions (`<(...)`, `>(...)`), and ANSI-C quotes (`$'...'`)
/// - Redirections (`<`, `>`, `>>`, `2>`, `2>&1`, `&>`, `&>>`, `<<<`, `<<`, `<<-`)
pub fn parse_script(input: &str, dialect: ShellDialect) -> Result<IrProgram, ParseError> {
    // Explicit semicolons where a command is required are rejected for every
    // shell script (matching fail-closed handling of trap handlers); the
    // Fish front end uses its own grammar and parser path.
    parse_script_inner(input, dialect, true)
}

// Parse a statically decoded trap handler program. Genuine no-op handlers
// (whitespace, comments, or newlines only) parse to an empty program, while
// explicit semicolon separators cannot masquerade as empty programs. Strict
// handler parsing also propagates through nested substitution tokenization so
// malformed inner command lists fail closed.
fn parse_trap_handler_script(input: &str, dialect: ShellDialect) -> Result<IrProgram, ParseError> {
    let _scope = enter_parse_scope()?;
    if dialect == ShellDialect::Fish {
        return parse_fish_script(input);
    }
    let tokens = tokenize_script(input, dialect, true)?;
    if tokens
        .iter()
        .all(|token| matches!(token, Token::Semi { explicit: false }))
    {
        return Ok(IrProgram {
            statements: Vec::new(),
        });
    }
    parse_tokenized_script(input, dialect, &tokens, true)
}

// Build the diagnostic used when an explicit `;` appears where a command is
// required. Newlines remain ordinary separators and a trailing `;` after a
// real command stays accepted.
fn unexpected_semicolon_error() -> ParseError {
    ParseError::new("unexpected `;` separator where a command is required", None)
}

fn tokenize_script(
    input: &str,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<Vec<Token>, ParseError> {
    tokenize(input, dialect, strict_semicolons).map_err(|mut e| {
        if e.span.is_none() {
            if let Some(pos) = e.position {
                e.span = Some(crate::ir::SourceSpan::from_offsets(input, pos, pos));
            }
        }
        e
    })
}

fn parse_script_inner(
    input: &str,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<IrProgram, ParseError> {
    let _scope = enter_parse_scope()?;
    if dialect == ShellDialect::Fish {
        return parse_fish_script(input);
    }
    let tokens = tokenize_script(input, dialect, strict_semicolons)?;
    if tokens.is_empty() {
        return Err(ParseError::with_span(
            "empty shell script",
            crate::ir::SourceSpan::from_offsets(input, 0, 0),
        ));
    }
    parse_tokenized_script(input, dialect, &tokens, strict_semicolons)
}

fn parse_tokenized_script(
    input: &str,
    dialect: ShellDialect,
    tokens: &[Token],
    strict_semicolons: bool,
) -> Result<IrProgram, ParseError> {
    let mut parser = Parser {
        tokens,
        pos: 0,
        dialect,
        input,
        strict_semicolons,
    };
    let prog = parser.parse_program(&[])?;
    if parser.pos < parser.tokens.len() {
        return Err(ParseError::new(
            format!("unexpected token `{:?}`", parser.tokens[parser.pos]),
            None,
        ));
    }
    if prog.statements.is_empty() {
        return Err(ParseError::with_span(
            "no executable statements found",
            crate::ir::SourceSpan::from_offsets(input, 0, input.len()),
        ));
    }
    enforce_syntax_tree_depth(&prog)?;
    Ok(prog)
}

// Reject syntax trees whose canonical JSON exceeds the decoding container
// limit. Each parse level is scope-budgeted independently, so nested
// substitution/trap programs can compose into a tree deeper than either half
// alone; this endpoint check keeps every accepted IR round-trippable.
fn enforce_syntax_tree_depth(program: &IrProgram) -> Result<(), ParseError> {
    let depth = crate::ir::canonical_json_program_depth(program);
    let limit = crate::ir::MAX_CANONICAL_JSON_DEPTH;
    if depth > limit {
        return Err(ParseError::new(
            format!(
                "maximum parser nesting depth exceeded: syntax tree depth {depth} exceeds canonical IR limit {limit}"
            ),
            None,
        ));
    }
    Ok(())
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    dialect: ShellDialect,
    input: &'a str,
    // Trap handler programs reject explicit `;` where a statement is required
    // while keeping newline separators and a single trailing `;` valid.
    strict_semicolons: bool,
}

impl<'a> Parser<'a> {
    // Return the current token without advancing the cursor.
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    // Return the literal string if the current token is a bare keyword word.
    fn peek_keyword(&self) -> Option<String> {
        match self.peek() {
            Some(Token::Word {
                word, bare: true, ..
            }) if word.parts.len() == 1 => match &word.parts[0] {
                IrWordPart::Literal(s) => Some(s.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    // Skip consecutive `;` or newline statement separators.
    fn skip_semis(&mut self) {
        while matches!(self.peek(), Some(Token::Semi { .. })) {
            self.pos += 1;
        }
    }

    // Skip consecutive newline-derived separators only.
    fn skip_newline_semis(&mut self) {
        while matches!(self.peek(), Some(Token::Semi { explicit: false })) {
            self.pos += 1;
        }
    }

    // Skip separators after a complete statement or header. In strict
    // trap-handler mode a single explicit `;` is accepted only before any
    // newline separator; newline-then-`;` and consecutive `;` are rejected
    // because they place an empty command in the list. Returns whether any
    // separator token was consumed so callers can require separators between
    // adjacent statements.
    fn skip_separators_after_complete(&mut self) -> Result<bool, ParseError> {
        if !self.strict_semicolons {
            let before = self.pos;
            self.skip_semis();
            return Ok(self.pos != before);
        }
        let mut saw_separator = false;
        while let Some(Token::Semi { explicit }) = self.peek() {
            let explicit = *explicit;
            if explicit && saw_separator {
                return Err(unexpected_semicolon_error());
            }
            saw_separator = true;
            self.pos += 1;
        }
        Ok(saw_separator)
    }

    // Reject an explicit `;` when a statement must begin immediately after the
    // current position in a strict trap-handler program.
    fn reject_explicit_semi_where_command_required(&self) -> Result<(), ParseError> {
        if self.strict_semicolons && matches!(self.peek(), Some(Token::Semi { explicit: true })) {
            return Err(unexpected_semicolon_error());
        }
        Ok(())
    }

    // Return true if the current token matches any of `stop_keywords`.
    fn at_stop_keyword(&self, stop_keywords: &[&str]) -> bool {
        if let Some(kw) = self.peek_keyword() {
            return stop_keywords.contains(&kw.as_str());
        }
        false
    }

    // Return true at a program terminator: EOF, `)`, `;;`, or a stop keyword.
    fn at_program_terminator(&self, stop_keywords: &[&str]) -> bool {
        self.pos >= self.tokens.len()
            || matches!(self.peek(), Some(Token::RParen | Token::DoubleSemi))
            || self.at_stop_keyword(stop_keywords)
    }

    // Parse a sequence of statements until EOF, `)`, `;;`, or a stop keyword.
    fn parse_program(&mut self, stop_keywords: &[&str]) -> Result<IrProgram, ParseError> {
        let _scope = enter_parse_scope()?;
        let mut statements = Vec::new();
        if self.strict_semicolons {
            self.skip_newline_semis();
            if matches!(self.peek(), Some(Token::Semi { explicit: true }))
                && self.tokens[self.pos..]
                    .iter()
                    .all(|token| matches!(token, Token::Semi { .. }))
            {
                // Separator-only input should still report the empty-program
                // diagnostic (with its source span) rather than treating the
                // separators as an executable statement.
                self.pos = self.tokens.len();
            } else {
                self.reject_explicit_semi_where_command_required()?;
            }
        } else {
            self.skip_semis();
        }
        loop {
            charge_parse_work(1)?;
            if self.at_program_terminator(stop_keywords) {
                break;
            }
            let stmt = self.parse_statement(stop_keywords)?;
            statements.push(stmt);
            let had_separator = self.skip_separators_after_complete()?;
            if self.at_program_terminator(stop_keywords) {
                break;
            }
            if !had_separator {
                return Err(ParseError::new(
                    "expected a command separator before the next statement",
                    None,
                ));
            }
        }
        Ok(IrProgram { statements })
    }

    // Parse a command list that the grammar requires to be nonempty, such as
    // compound-command bodies and `if` conditions. Genuinely empty case arms
    // and no-op trap handlers do not use this helper.
    fn parse_required_program(
        &mut self,
        stop_keywords: &[&str],
        context: &str,
    ) -> Result<IrProgram, ParseError> {
        let program = self.parse_program(stop_keywords)?;
        if program.statements.is_empty() {
            return Err(ParseError::new(
                format!("expected a nonempty command list in {context}"),
                None,
            ));
        }
        Ok(program)
    }

    // Parse a single statement (list/pipeline/compound).
    fn parse_statement(&mut self, stop_keywords: &[&str]) -> Result<IrStatement, ParseError> {
        self.parse_list(stop_keywords)
    }

    // Parse an `if ... then ... [elif ...]* [else ...] fi` conditional.
    fn parse_if(&mut self) -> Result<IrStatement, ParseError> {
        self.pos += 1; // consume `if`
        let mut branches = Vec::new();

        loop {
            let cond = self.parse_required_program(&["then"], "`if` condition")?;
            if self.peek_keyword().as_deref() != Some("then") {
                return Err(ParseError::new("expected `then` in `if` statement", None));
            }
            self.pos += 1;

            let body = self.parse_required_program(&["elif", "else", "fi"], "`then` body")?;
            branches.push((cond, body));

            match self.peek_keyword().as_deref() {
                Some("elif") => self.pos += 1,
                Some("else") => {
                    self.pos += 1;
                    let else_body = self.parse_required_program(&["fi"], "`else` body")?;
                    if self.peek_keyword().as_deref() != Some("fi") {
                        return Err(ParseError::new("expected `fi` to close `if`", None));
                    }
                    self.pos += 1;
                    return Ok(IrStatement::If(IrIf {
                        branches,
                        else_branch: Some(else_body),
                    }));
                }
                Some("fi") => {
                    self.pos += 1;
                    return Ok(IrStatement::If(IrIf {
                        branches,
                        else_branch: None,
                    }));
                }
                _ => return Err(ParseError::new("expected `fi` to close `if`", None)),
            }
        }
    }

    // Parse a `for <var> [in <items...>] do <body> done` or
    // `for (( init; cond; step )); do <body> done` loop.
    fn parse_for(&mut self) -> Result<IrStatement, ParseError> {
        self.pos += 1; // consume `for`
        if self.dialect.supports_bash_extensions() {
            if let Some(Token::ArithCmd(expr)) = self.peek().cloned() {
                self.pos += 1;
                let Some((init, cond, step)) = split_arithmetic_for_clauses(&expr) else {
                    return Err(ParseError::new(
                        "expected `for (( init; cond; step ))` with 3 semicolon-separated clauses",
                        None,
                    ));
                };
                let init = init.trim().to_string();
                let cond = cond.trim().to_string();
                let step = step.trim().to_string();
                let _ = self.skip_separators_after_complete()?;
                if self.peek_keyword().as_deref() != Some("do") {
                    return Err(ParseError::new(
                        "expected `do` in arithmetic `for` loop",
                        None,
                    ));
                }
                self.pos += 1;
                let body = self.parse_required_program(&["done"], "arithmetic `for` body")?;
                if self.peek_keyword().as_deref() != Some("done") {
                    return Err(ParseError::new(
                        "expected `done` to close arithmetic `for` loop",
                        None,
                    ));
                }
                self.pos += 1;
                return Ok(IrStatement::ArithmeticFor {
                    init,
                    cond,
                    step,
                    body,
                });
            }
        }
        let var = match self.peek_keyword() {
            Some(v) if is_valid_env_key(&v) => {
                self.pos += 1;
                v
            }
            _ => return Err(ParseError::new("expected loop variable in `for`", None)),
        };

        let items = if self.peek_keyword().as_deref() == Some("in") {
            self.pos += 1;
            let mut words = Vec::new();
            while let Some(tok) = self.peek().cloned() {
                if matches!(tok, Token::Semi { .. }) {
                    break;
                }
                match tok {
                    Token::Word { word, .. } => {
                        words.push(word);
                        self.pos += 1;
                    }
                    _ => return Err(ParseError::new("unexpected token in `for ... in`", None)),
                }
            }
            Some(words)
        } else {
            None
        };

        let _ = self.skip_separators_after_complete()?;
        if self.peek_keyword().as_deref() != Some("do") {
            return Err(ParseError::new("expected `do` in `for` loop", None));
        }
        self.pos += 1;
        let body = self.parse_required_program(&["done"], "`for` body")?;
        if self.peek_keyword().as_deref() != Some("done") {
            return Err(ParseError::new("expected `done` to close `for` loop", None));
        }
        self.pos += 1;
        Ok(IrStatement::For(IrFor { var, items, body }))
    }

    // Parse a `select <var> [in <items...>] do <body> done` loop (bash/zsh/ksh/mksh).
    fn parse_select(&mut self) -> Result<IrStatement, ParseError> {
        if !self.dialect.supports_select() {
            return Err(ParseError::new(
                format!("`select` loops are not supported in {}", self.dialect),
                None,
            ));
        }
        self.pos += 1; // consume `select`
        let var = match self.peek_keyword() {
            Some(v) if is_valid_env_key(&v) => {
                self.pos += 1;
                v
            }
            _ => return Err(ParseError::new("expected loop variable in `select`", None)),
        };

        let items = if self.peek_keyword().as_deref() == Some("in") {
            self.pos += 1;
            let mut words = Vec::new();
            while let Some(tok) = self.peek().cloned() {
                if matches!(tok, Token::Semi { .. }) {
                    break;
                }
                match tok {
                    Token::Word { word, .. } => {
                        words.push(word);
                        self.pos += 1;
                    }
                    _ => return Err(ParseError::new("unexpected token in `select ... in`", None)),
                }
            }
            Some(words)
        } else {
            None
        };

        let _ = self.skip_separators_after_complete()?;
        if self.peek_keyword().as_deref() != Some("do") {
            return Err(ParseError::new("expected `do` in `select` loop", None));
        }
        self.pos += 1;
        let body = self.parse_required_program(&["done"], "`select` body")?;
        if self.peek_keyword().as_deref() != Some("done") {
            return Err(ParseError::new(
                "expected `done` to close `select` loop",
                None,
            ));
        }
        self.pos += 1;
        Ok(IrStatement::Select(IrFor { var, items, body }))
    }

    // Parse a Zsh `repeat <count> do <body> done` loop.
    fn parse_repeat(&mut self) -> Result<IrStatement, ParseError> {
        if !self.dialect.supports_repeat() {
            return Err(ParseError::new(
                format!("`repeat` loops are not supported in {}", self.dialect),
                None,
            ));
        }
        self.pos += 1; // consume `repeat`
        let count = match self.peek().cloned() {
            Some(Token::Word { word, .. }) => {
                self.pos += 1;
                word
            }
            _ => return Err(ParseError::new("expected count after `repeat`", None)),
        };
        let _ = self.skip_separators_after_complete()?;
        let body = if self.peek_keyword().as_deref() == Some("do") {
            self.pos += 1;
            let body = self.parse_required_program(&["done"], "`repeat` body")?;
            if self.peek_keyword().as_deref() != Some("done") {
                return Err(ParseError::new(
                    "expected `done` to close `repeat` loop",
                    None,
                ));
            }
            self.pos += 1;
            body
        } else {
            let _scope = enter_parse_scope()?;
            let stmt = self.parse_single_stage_statement()?;
            IrProgram {
                statements: vec![stmt],
            }
        };
        Ok(IrStatement::Repeat(IrRepeat { count, body }))
    }

    // Parse one pipeline stage (with optional leading `!` negation) as a
    // statement without consuming enclosing pipeline/list connectors. Used for
    // alternate Zsh `repeat count body` bodies so a trailing `| cat` stays in
    // the enclosing pipeline (notably for a single-stage coprocess body).
    fn parse_single_stage_statement(&mut self) -> Result<IrStatement, ParseError> {
        let negated = if matches!(self.peek(), Some(Token::Bang)) {
            self.pos += 1;
            true
        } else {
            false
        };
        let element = self.parse_pipeline_element()?;
        Ok(IrStatement::List(IrList {
            first: IrPipeline {
                negated,
                elements: vec![element],
                pipes: Vec::new(),
            },
            rest: Vec::new(),
        }))
    }

    // Parse a `while` or `until` loop (`cond; do body; done`).
    fn parse_while_or_until(&mut self, is_until: bool) -> Result<IrStatement, ParseError> {
        self.pos += 1; // consume `while` / `until`
        let condition = self.parse_required_program(&["do"], "loop condition")?;
        if self.peek_keyword().as_deref() != Some("do") {
            return Err(ParseError::new("expected `do` in loop", None));
        }
        self.pos += 1;
        let body = self.parse_required_program(&["done"], "loop body")?;
        if self.peek_keyword().as_deref() != Some("done") {
            return Err(ParseError::new("expected `done` to close loop", None));
        }
        self.pos += 1;
        let lp = IrLoop { condition, body };
        if is_until {
            Ok(IrStatement::Until(lp))
        } else {
            Ok(IrStatement::While(lp))
        }
    }

    // Parse a `case <word> in <arms...> esac` statement.
    fn parse_case(&mut self) -> Result<IrStatement, ParseError> {
        self.pos += 1; // consume `case`
        let word = match self.peek().cloned() {
            Some(Token::Word { word, .. }) => {
                self.pos += 1;
                word
            }
            _ => return Err(ParseError::new("expected word after `case`", None)),
        };
        if self.peek_keyword().as_deref() != Some("in") {
            return Err(ParseError::new("expected `in` in `case` statement", None));
        }
        self.pos += 1;

        let mut arms = Vec::new();
        loop {
            if self.strict_semicolons {
                self.skip_newline_semis();
                self.reject_explicit_semi_where_command_required()?;
            } else {
                self.skip_semis();
            }
            if self.peek_keyword().as_deref() == Some("esac") {
                self.pos += 1;
                break;
            }
            if matches!(self.peek(), Some(Token::LParen)) {
                self.pos += 1;
            }
            let mut patterns = Vec::new();
            loop {
                match self.peek().cloned() {
                    Some(Token::Word { word: pat, .. }) => {
                        patterns.push(pat);
                        self.pos += 1;
                    }
                    // The tokenizer treats `!` after `|` or `(` as pipeline
                    // negation, but in a case pattern list those tokens separate
                    // patterns and `!` is an ordinary literal pattern word.
                    Some(Token::Bang) => {
                        patterns.push(IrWord::literal("!"));
                        self.pos += 1;
                    }
                    _ => return Err(ParseError::new("expected pattern in `case` arm", None)),
                }
                if matches!(self.peek(), Some(Token::Pipe)) {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !matches!(self.peek(), Some(Token::RParen)) {
                return Err(ParseError::new("expected `)` after `case` pattern", None));
            }
            self.pos += 1;

            let body = self.parse_program(&["esac"])?;
            if matches!(self.peek(), Some(Token::DoubleSemi)) {
                self.pos += 1;
            }
            arms.push(IrCaseArm { patterns, body });
        }

        Ok(IrStatement::Case(IrCase { word, arms }))
    }

    // Parse a `function <name> [()] { ... }` declaration (bash/zsh/ksh/mksh).
    fn parse_function_keyword(&mut self) -> Result<IrStatement, ParseError> {
        if !self.dialect.supports_bash_extensions() {
            return Err(ParseError::new(
                format!(
                    "`function` keyword is not supported in {} (use `name() {{ ... }}`)",
                    self.dialect
                ),
                None,
            ));
        }
        self.pos += 1; // consume `function`
        let name = match self.peek_keyword() {
            Some(n) => {
                self.pos += 1;
                n
            }
            None => return Err(ParseError::new("expected function name", None)),
        };
        if matches!(self.peek(), Some(Token::LParen)) {
            self.pos += 1;
            if !matches!(self.peek(), Some(Token::RParen)) {
                return Err(ParseError::new(
                    "expected `)` in function declaration",
                    None,
                ));
            }
            self.pos += 1;
        }
        if self.strict_semicolons {
            self.skip_newline_semis();
        } else {
            self.skip_semis();
        }
        let body = Box::new(self.parse_compound_body()?);
        Ok(IrStatement::Function(IrFunction { name, body }))
    }

    // Return the token index of the command word for a `trap` builtin
    // invocation at the current pipeline-element position, skipping leading
    // environment assignments and redirections. Only a fully static word that
    // decodes to bare `trap` counts; qualified paths such as `/tmp/trap` and
    // `trap()` function definitions do not.
    fn trap_builtin_word_index(&self) -> Option<usize> {
        let mut idx = self.pos;
        loop {
            match self.tokens.get(idx)? {
                Token::Redirect { .. } => {
                    if !matches!(self.tokens.get(idx + 1), Some(Token::Word { .. })) {
                        return None;
                    }
                    idx += 2;
                    if matches!(self.tokens.get(idx), Some(Token::HereDocBody { .. })) {
                        idx += 1;
                    }
                }
                Token::Word {
                    word,
                    env_assignment,
                    ..
                } => {
                    if try_split_env_assignment(word, *env_assignment).is_some() {
                        idx += 1;
                        continue;
                    }
                    if !word.is_fully_static() || word.display_text() != "trap" {
                        return None;
                    }
                    if matches!(self.tokens.get(idx + 1), Some(Token::LParen))
                        && matches!(self.tokens.get(idx + 2), Some(Token::RParen))
                    {
                        return None;
                    }
                    return Some(idx);
                }
                _ => return None,
            }
        }
    }

    // Consume leading redirections (and prefix environment assignments) of a
    // recognized `trap` invocation, returning both in source order.
    fn parse_trap_prefix(&mut self) -> Result<(Vec<EnvAssignment>, Vec<IrRedirect>), ParseError> {
        let mut env_assignments = Vec::new();
        let mut redirects = Vec::new();
        loop {
            match self.peek().cloned() {
                Some(Token::Redirect { fd, kind }) => {
                    redirects.push(self.parse_redirect_token(fd, kind)?);
                }
                Some(Token::Word {
                    word,
                    env_assignment,
                    ..
                }) => {
                    let Some((key, value)) = try_split_env_assignment(&word, env_assignment) else {
                        break;
                    };
                    env_assignments.push(EnvAssignment { key, value });
                    self.pos += 1;
                }
                _ => break,
            }
        }
        Ok((env_assignments, redirects))
    }

    // Parse one redirect operator token and its target operand.
    fn parse_redirect_token(
        &mut self,
        fd: Option<u32>,
        kind: RedirectKind,
    ) -> Result<IrRedirect, ParseError> {
        self.pos += 1; // consume redirect operator
        let Some(Token::Word { word: target, .. }) = self.peek().cloned() else {
            return Err(ParseError::new("expected redirect target", None));
        };
        self.pos += 1;
        let (here_doc_body, here_doc_expanding) =
            if matches!(kind, RedirectKind::HereDoc | RedirectKind::HereDocStrip) {
                if let Some(Token::HereDocBody { body, expands }) = self.peek().cloned() {
                    self.pos += 1;
                    (Some(body), expands)
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            };
        Ok(IrRedirect {
            fd,
            kind,
            target,
            here_doc_body,
            here_doc_expanding,
        })
    }

    // Parse a `trap [action] [signals...] [redirects...]` signal-handler builtin.
    fn parse_trap(
        &mut self,
        leading_env_assignments: Vec<EnvAssignment>,
        leading_redirects: Vec<IrRedirect>,
    ) -> Result<IrStatement, ParseError> {
        use crate::ir::{IrTrap, TrapAction};

        self.pos += 1; // consume `trap`
        let (cmd, tail_redirects) = self.parse_trap_tail()?;
        let mut redirects = leading_redirects;
        redirects.extend(tail_redirects);
        if cmd.is_empty() {
            return Ok(IrStatement::Trap(IrTrap {
                action: TrapAction::List,
                signals: Vec::new(),
                redirects,
                env_assignments: leading_env_assignments,
            }));
        }

        // Handle `trap -p ...` or `trap -l ...`, consuming an optional `--`
        // option terminator before validating listing operands.
        let first_text = cmd[0].word.display_text();
        let inspection_option = first_text.strip_prefix('-').is_some_and(|short| {
            !short.is_empty() && short.chars().all(|ch| matches!(ch, 'p' | 'P' | 'l' | 'L'))
        });
        if inspection_option {
            let operand_start = if cmd
                .get(1)
                .is_some_and(|item| item.word.is_fully_static() && item.word.display_text() == "--")
            {
                2
            } else {
                1
            };
            let signals = self.static_trap_signals(&cmd[operand_start..])?;
            return Ok(IrStatement::Trap(IrTrap {
                action: TrapAction::List,
                signals,
                redirects,
                env_assignments: leading_env_assignments,
            }));
        }

        let idx = if first_text == "--" { 1 } else { 0 };
        let Some(action) = cmd.get(idx) else {
            return Ok(IrStatement::Trap(IrTrap {
                action: TrapAction::List,
                signals: Vec::new(),
                redirects,
                env_assignments: leading_env_assignments,
            }));
        };
        let action_word = &action.word;

        // A leading unsigned decimal operand is the POSIX numeric reset form
        // (`trap 2 15`), not a handler command named `2`. Bash only accepts
        // valid signal numbers here; out-of-range numeric operands fail closed
        // instead of silently discarding handler analysis.
        let action_text = action_word.display_text();
        if action_word.is_fully_static()
            && !action_text.is_empty()
            && action_text.bytes().all(|byte| byte.is_ascii_digit())
        {
            if !is_valid_trap_signal_number(&action_text) {
                return Err(ParseError::with_span(
                    format!(
                        "trap signal number `{action_text}` is outside supported range 0..={MAX_TRAP_SIGNAL_NUMBER}"
                    ),
                    crate::ir::SourceSpan::from_offsets(self.input, action.start, action.end),
                ));
            }
            let signals = self.static_trap_signals(&cmd[idx..])?;
            return Ok(IrStatement::Trap(IrTrap {
                action: TrapAction::Reset,
                signals,
                redirects,
                env_assignments: leading_env_assignments,
            }));
        }

        // Bash also treats a single static operand naming a signal as a reset
        // form (`trap INT`, `trap SIGINT`, `trap -- INT`). Quote removal has
        // already happened in `display_text`, matching Bash's operand parsing;
        // two operands such as `trap 'INT' EXIT` remain a handler for EXIT.
        if self.dialect == ShellDialect::Bash
            && cmd.len() == idx + 1
            && action_word.is_fully_static()
            && is_bash_trap_signal_name(&action_text)
        {
            let signals = self.static_trap_signals(&cmd[idx..])?;
            return Ok(IrStatement::Trap(IrTrap {
                action: TrapAction::Reset,
                signals,
                redirects,
                env_assignments: leading_env_assignments,
            }));
        }

        let signals = self.static_trap_signals(&cmd[idx + 1..])?;
        let action = if action_word.parts.is_empty()
            || (action_word.is_fully_static() && action_word.display_text().is_empty())
        {
            TrapAction::Ignore
        } else if action_word.is_fully_static() {
            if action_text == "-" {
                TrapAction::Reset
            } else {
                let source_map = self.trap_handler_source_map(action.start, action.end)?;
                let prog = parse_trap_handler_script(&action_text, self.dialect)
                    .map_err(|err| rebase_trap_handler_error(self.input, err, &source_map))?;
                TrapAction::Handler(prog)
            }
        } else {
            TrapAction::Dynamic(action_word.clone())
        };

        Ok(IrStatement::Trap(IrTrap {
            action,
            signals,
            redirects,
            env_assignments: leading_env_assignments,
        }))
    }

    // Validate and quote-remove static trap signal operands. Dynamic signal
    // words and out-of-range numeric signal operands are rejected so
    // substitutions can never be silently discarded.
    fn static_trap_signals(&self, words: &[TrapWord]) -> Result<Vec<String>, ParseError> {
        let mut signals = Vec::with_capacity(words.len());
        for item in words {
            if !item.word.is_fully_static() {
                return Err(ParseError::with_span(
                    "dynamic trap signal operand is not supported",
                    crate::ir::SourceSpan::from_offsets(self.input, item.start, item.end),
                ));
            }
            let text = item.word.display_text();
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
                if !is_valid_trap_signal_number(&text) {
                    return Err(ParseError::with_span(
                        format!(
                            "trap signal number `{text}` is outside supported range 0..={MAX_TRAP_SIGNAL_NUMBER}"
                        ),
                        crate::ir::SourceSpan::from_offsets(self.input, item.start, item.end),
                    ));
                }
            } else if self.dialect == ShellDialect::Bash && !is_bash_trap_signal_name(&text) {
                return Err(ParseError::with_span(
                    format!("invalid Bash trap signal operand `{text}`"),
                    crate::ir::SourceSpan::from_offsets(self.input, item.start, item.end),
                ));
            }
            signals.push(text);
        }
        Ok(signals)
    }

    // Decode a static trap handler word's raw source slice into a
    // decoded-byte-offset to raw-source-offset map.
    fn trap_handler_source_map(
        &self,
        start: usize,
        end: usize,
    ) -> Result<WordSourceMap, ParseError> {
        let mut map = WordSourceMap::enabled(start, end);
        let (_, next_i, _, _) =
            read_word_mapped(self.input, start, self.dialect, false, &mut map, true)?;
        debug_assert_eq!(next_i, end);
        Ok(map)
    }

    // Parse trap operands and interspersed redirections until a command
    // terminator, preserving the original word order and byte spans.
    fn parse_trap_tail(&mut self) -> Result<(Vec<TrapWord>, Vec<IrRedirect>), ParseError> {
        let mut words = Vec::new();
        let mut redirects = Vec::new();
        while let Some(tok) = self.peek().cloned() {
            match tok {
                Token::Pipe
                | Token::PipeBoth
                | Token::AndIf
                | Token::OrIf
                | Token::Semi { .. }
                | Token::DoubleSemi
                | Token::Amp
                | Token::RParen => break,
                Token::HereDocBody { .. } => self.pos += 1,
                Token::Word {
                    word, start, end, ..
                } => {
                    words.push(TrapWord { word, start, end });
                    self.pos += 1;
                }
                Token::Redirect { fd, kind } => {
                    self.pos += 1;
                    match self.peek().cloned() {
                        Some(Token::Word { word: target, .. }) => {
                            self.pos += 1;
                            let (here_doc_body, here_doc_expanding) = if matches!(
                                kind,
                                RedirectKind::HereDoc | RedirectKind::HereDocStrip
                            ) {
                                if let Some(Token::HereDocBody { body, expands }) =
                                    self.peek().cloned()
                                {
                                    self.pos += 1;
                                    (Some(body), expands)
                                } else {
                                    (None, false)
                                }
                            } else {
                                (None, false)
                            };
                            redirects.push(IrRedirect {
                                fd,
                                kind,
                                target,
                                here_doc_body,
                                here_doc_expanding,
                            });
                        }
                        _ => {
                            return Err(ParseError::new("expected redirect target in `trap`", None))
                        }
                    }
                }
                _ => {
                    return Err(ParseError::new("unexpected token in `trap`", None));
                }
            }
        }
        Ok((words, redirects))
    }

    // Parse a `coproc [NAME] <command|compound>` coprocess.
    fn parse_coproc(&mut self) -> Result<IrStatement, ParseError> {
        let _scope = enter_parse_scope()?;
        if !self.dialect.supports_bash_extensions() {
            return Err(ParseError::new(
                format!("`coproc` is not supported in {}", self.dialect),
                None,
            ));
        }
        self.pos += 1; // consume `coproc`
        let name = if let Some(cand) = self.peek_keyword() {
            let is_compound_start = is_coproc_compound_start(&cand, self.dialect);
            if !is_compound_start && is_valid_env_key(&cand) {
                // `coproc NAME { ... }` or `coproc NAME ( ... )`: only bare
                // compound keywords or `(` start a named coprocess body.
                let next_is_compound = matches!(
                    self.tokens.get(self.pos + 1),
                    Some(Token::LParen | Token::ArithCmd(_) | Token::ExtendedTest(_))
                ) || self
                    .keyword_at(self.pos + 1)
                    .is_some_and(|kw| is_coproc_compound_start(kw, self.dialect));
                if next_is_compound {
                    self.pos += 1;
                    Some(cand)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let negated = if matches!(self.peek(), Some(Token::Bang)) {
            self.pos += 1;
            true
        } else {
            false
        };
        let elem = self.parse_pipeline_element()?;
        let body = Box::new(IrStatement::List(IrList {
            first: IrPipeline {
                negated,
                elements: vec![elem],
                pipes: Vec::new(),
            },
            rest: Vec::new(),
        }));
        Ok(IrStatement::Coproc { name, body })
    }

    // Parse the compound body of a shell function (`{ ... }`, `( ... )`, or a
    // compound command such as `if`, `case`, `for`, `while`, or `until`).
    fn parse_compound_body(&mut self) -> Result<IrStatement, ParseError> {
        if matches!(self.peek(), Some(Token::LParen)) {
            return self.parse_subshell();
        }
        match self.peek_keyword().as_deref() {
            Some("{") => self.parse_brace_group(),
            Some("if") => self.parse_if(),
            Some("case") => self.parse_case(),
            Some("for") => self.parse_for(),
            Some("while") => self.parse_while_or_until(false),
            Some("until") => self.parse_while_or_until(true),
            Some("select") if self.dialect.supports_select() => self.parse_select(),
            Some("select") if self.is_select_loop_start() => Err(ParseError::new(
                format!("`select` loops are not supported in {}", self.dialect),
                None,
            )),
            Some("repeat") if self.dialect.supports_repeat() => self.parse_repeat(),
            Some("repeat") if self.is_repeat_loop_start() => Err(ParseError::new(
                format!("`repeat` loops are not supported in {}", self.dialect),
                None,
            )),
            _ => Err(ParseError::new(
                "expected compound body (`{ ... }`, `( ... )`, or compound command)",
                None,
            )),
        }
    }

    // Parse a `( ... )` subshell statement.
    fn parse_subshell(&mut self) -> Result<IrStatement, ParseError> {
        self.pos += 1; // consume `(`
        let prog = self.parse_required_program(&[], "subshell")?;
        if !matches!(self.peek(), Some(Token::RParen)) {
            return Err(ParseError::new("expected `)` to close subshell", None));
        }
        self.pos += 1;
        Ok(IrStatement::Subshell(prog))
    }

    // Parse a `{ ...; }` brace group statement.
    fn parse_brace_group(&mut self) -> Result<IrStatement, ParseError> {
        self.pos += 1; // consume `{`
        let prog = self.parse_required_program(&["}"], "brace group")?;
        if self.peek_keyword().as_deref() != Some("}") {
            return Err(ParseError::new("expected `}` to close brace group", None));
        }
        self.pos += 1;
        Ok(IrStatement::BraceGroup(prog))
    }

    // Parse a list of pipelines joined by `&&`, `||`, or `&`.
    fn parse_list(&mut self, stop_keywords: &[&str]) -> Result<IrStatement, ParseError> {
        let first = self.parse_pipeline()?;
        let mut rest = Vec::new();

        loop {
            let op = match self.peek() {
                Some(Token::AndIf) => IrListOp::And,
                Some(Token::OrIf) => IrListOp::Or,
                Some(Token::Amp) => {
                    self.pos += 1;
                    self.reject_explicit_semi_where_command_required()?;
                    if self.pos >= self.tokens.len()
                        || matches!(
                            self.peek(),
                            Some(Token::Semi { .. } | Token::RParen | Token::DoubleSemi)
                        )
                        || self.at_stop_keyword(stop_keywords)
                    {
                        rest.push((
                            IrListOp::Background,
                            IrPipeline {
                                negated: false,
                                elements: Vec::new(),
                                pipes: Vec::new(),
                            },
                        ));
                        break;
                    }
                    let next = self.parse_pipeline()?;
                    rest.push((IrListOp::Background, next));
                    continue;
                }
                _ => break,
            };
            self.pos += 1;
            if self.strict_semicolons {
                self.skip_newline_semis();
                self.reject_explicit_semi_where_command_required()?;
            } else {
                self.skip_semis();
            }
            let next = self.parse_pipeline()?;
            rest.push((op, next));
        }

        Ok(IrStatement::List(IrList { first, rest }))
    }

    // Parse a pipeline (`[!] elem1 | elem2 ...`) of commands or compound statements.
    fn parse_pipeline(&mut self) -> Result<IrPipeline, ParseError> {
        let mut negated = false;
        if matches!(self.peek(), Some(Token::Bang)) {
            negated = true;
            self.pos += 1;
        }

        let mut elements = Vec::new();
        let mut pipes = Vec::new();
        loop {
            elements.push(self.parse_pipeline_element()?);

            let pipe = match self.peek() {
                Some(Token::Pipe) => IrPipelineOp::Pipe,
                Some(Token::PipeBoth) => IrPipelineOp::PipeBoth,
                _ => break,
            };
            self.pos += 1;
            pipes.push(pipe);
            if self.strict_semicolons {
                self.skip_newline_semis();
                self.reject_explicit_semi_where_command_required()?;
            } else {
                self.skip_semis();
            }
        }

        Ok(IrPipeline {
            negated,
            elements,
            pipes,
        })
    }

    fn is_time_subshell_start(&self) -> bool {
        matches!(
            self.tokens.get(self.pos),
            Some(Token::Word { word, .. })
                if word.is_fully_static() && word.display_text() == "time"
        ) && matches!(self.tokens.get(self.pos + 1), Some(Token::LParen))
    }

    // Parse a single pipeline stage (command or compound statement), including
    // trailing compound redirections but not `|` separators.
    fn parse_pipeline_element(&mut self) -> Result<IrPipelineElement, ParseError> {
        // The tokenizer only enters the extended-test scanner when `[[` is
        // followed by whitespace (or a newline). At EOF it otherwise becomes a
        // bare command word, which would incorrectly accept an unterminated
        // `[[ ... ]]` condition. Reject it in command position; `echo [[` and
        // assignment operands remain ordinary words.
        if self.peek_keyword().as_deref() == Some("[[") {
            return Err(ParseError::new("unterminated `[[ ... ]]`", None));
        }
        if self.is_time_subshell_start() {
            self.pos += 1; // `time`
            let stmt = Box::new(self.parse_subshell()?);
            let redirects = self.parse_trailing_redirects()?;
            return Ok(IrPipelineElement::Compound { stmt, redirects });
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            let stmt = Box::new(self.parse_subshell()?);
            let redirects = self.parse_trailing_redirects()?;
            return Ok(IrPipelineElement::Compound { stmt, redirects });
        }
        if matches!(self.peek(), Some(Token::ArithCmd(_))) {
            let Some(Token::ArithCmd(expr)) = self.peek().cloned() else {
                unreachable!();
            };
            self.pos += 1;
            let stmt = Box::new(IrStatement::Arithmetic(expr));
            let redirects = self.parse_trailing_redirects()?;
            return Ok(IrPipelineElement::Compound { stmt, redirects });
        }
        if matches!(self.peek(), Some(Token::ExtendedTest(_))) {
            let Some(Token::ExtendedTest(words)) = self.peek().cloned() else {
                unreachable!();
            };
            self.pos += 1;
            let stmt = Box::new(IrStatement::ExtendedTest(words));
            let redirects = self.parse_trailing_redirects()?;
            return Ok(IrPipelineElement::Compound { stmt, redirects });
        }
        if self.trap_builtin_word_index().is_some() {
            let (leading_env_assignments, leading_redirects) = self.parse_trap_prefix()?;
            let stmt = Box::new(self.parse_trap(leading_env_assignments, leading_redirects)?);
            let redirects = self.parse_trailing_redirects()?;
            return Ok(IrPipelineElement::Compound { stmt, redirects });
        }
        if let Some(kw) = self.peek_keyword() {
            return match kw.as_str() {
                "{" => {
                    let stmt = Box::new(self.parse_brace_group()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "if" => {
                    let stmt = Box::new(self.parse_if()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "for" => {
                    let stmt = Box::new(self.parse_for()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "select" if self.dialect.supports_select() => {
                    let stmt = Box::new(self.parse_select()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "select" if self.is_select_loop_start() => Err(ParseError::new(
                    format!("`select` loops are not supported in {}", self.dialect),
                    None,
                )),
                "repeat" if self.dialect.supports_repeat() => {
                    let stmt = Box::new(self.parse_repeat()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "repeat" if self.is_repeat_loop_start() => Err(ParseError::new(
                    format!("`repeat` loops are not supported in {}", self.dialect),
                    None,
                )),
                "while" => {
                    let stmt = Box::new(self.parse_while_or_until(false)?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "until" => {
                    let stmt = Box::new(self.parse_while_or_until(true)?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "case" => {
                    let stmt = Box::new(self.parse_case()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "coproc" if self.is_posix_function_start() => {
                    let stmt = Box::new(self.parse_posix_function_definition(kw)?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "coproc" if self.dialect.supports_bash_extensions() => {
                    let stmt = Box::new(self.parse_coproc()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "coproc" => Err(ParseError::new(
                    format!("`coproc` is not supported in {}", self.dialect),
                    None,
                )),
                "trap" if self.is_posix_function_start() => {
                    let stmt = Box::new(self.parse_posix_function_definition(kw)?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "trap" => {
                    let stmt = Box::new(self.parse_trap(Vec::new(), Vec::new())?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                "then" | "elif" | "else" | "fi" | "do" | "done" | "esac" | "}" => Err(
                    ParseError::new(format!("unexpected reserved keyword `{kw}`"), None),
                ),
                "function" => {
                    let stmt = Box::new(self.parse_function_keyword()?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                _ if self.is_posix_function_start() => {
                    let stmt = Box::new(self.parse_posix_function_definition(kw)?);
                    let redirects = self.parse_trailing_redirects()?;
                    Ok(IrPipelineElement::Compound { stmt, redirects })
                }
                _ => Ok(IrPipelineElement::Command(self.parse_command()?)),
            };
        }
        Ok(IrPipelineElement::Command(self.parse_command()?))
    }

    // Parse a POSIX `name() body` function definition after its `name` keyword.
    fn parse_posix_function_definition(&mut self, name: String) -> Result<IrStatement, ParseError> {
        self.pos += 3; // name, (, )
        if self.strict_semicolons {
            self.skip_newline_semis();
        } else {
            self.skip_semis();
        }
        let body = Box::new(self.parse_compound_body()?);
        Ok(IrStatement::Function(IrFunction { name, body }))
    }

    // Check whether the current position starts a POSIX `name()` function definition.
    fn is_posix_function_start(&self) -> bool {
        matches!(self.tokens.get(self.pos + 1), Some(Token::LParen))
            && matches!(self.tokens.get(self.pos + 2), Some(Token::RParen))
    }

    // Return the bare literal keyword at token index `idx`, if any.
    fn keyword_at(&self, idx: usize) -> Option<&str> {
        match self.tokens.get(idx) {
            Some(Token::Word {
                word, bare: true, ..
            }) if word.parts.len() == 1 => match &word.parts[0] {
                IrWordPart::Literal(s) => Some(s.as_str()),
                _ => None,
            },
            _ => None,
        }
    }

    // Check whether `select` is being used as a select-loop keyword in a dialect
    // that does not support select loops (rather than as an ordinary command).
    fn is_select_loop_start(&self) -> bool {
        let Some(var) = self.keyword_at(self.pos + 1) else {
            return false;
        };
        if !is_valid_env_key(var) {
            return false;
        }
        if self.keyword_at(self.pos + 2) == Some("in") {
            return true;
        }
        let mut idx = self.pos + 2;
        while matches!(self.tokens.get(idx), Some(Token::Semi { .. })) {
            idx += 1;
        }
        self.keyword_at(idx) == Some("do")
    }

    // Check whether `repeat` is being used as a repeat-loop keyword in a dialect
    // that does not support repeat loops (rather than as an ordinary command).
    fn is_repeat_loop_start(&self) -> bool {
        if !matches!(self.tokens.get(self.pos + 1), Some(Token::Word { .. })) {
            return false;
        }
        let after_count = self.pos + 2;
        // The alternate Zsh form requires the brace group immediately after the
        // count. A separator (including a newline) ends the `repeat` command, so
        // a following brace group is an independent statement.
        if self.keyword_at(after_count) == Some("{") {
            return true;
        }
        let mut idx = after_count;
        while matches!(self.tokens.get(idx), Some(Token::Semi { .. })) {
            idx += 1;
        }
        self.keyword_at(idx) == Some("do")
    }

    // Parse any redirections attached immediately after a compound statement.
    fn parse_trailing_redirects(&mut self) -> Result<Vec<IrRedirect>, ParseError> {
        let mut redirects = Vec::new();
        while let Some(Token::Redirect { fd, kind }) = self.peek().cloned() {
            self.pos += 1;
            match self.peek().cloned() {
                Some(Token::Word { word: target, .. }) => {
                    self.pos += 1;
                    let (here_doc_body, here_doc_expanding) =
                        if matches!(kind, RedirectKind::HereDoc | RedirectKind::HereDocStrip) {
                            if let Some(Token::HereDocBody { body, expands }) = self.peek().cloned()
                            {
                                self.pos += 1;
                                (Some(body), expands)
                            } else {
                                (None, false)
                            }
                        } else {
                            (None, false)
                        };
                    redirects.push(IrRedirect {
                        fd,
                        kind,
                        target,
                        here_doc_body,
                        here_doc_expanding,
                    });
                }
                _ => return Err(ParseError::new("expected redirect target", None)),
            }
        }
        Ok(redirects)
    }

    // Parse a simple command with optional env assignments, arguments, and redirects.
    fn parse_command(&mut self) -> Result<IrCommand, ParseError> {
        let mut env_assignments = Vec::new();
        let mut words = Vec::new();
        let mut redirects = Vec::new();

        while let Some(tok) = self.peek().cloned() {
            match tok {
                Token::Pipe
                | Token::PipeBoth
                | Token::AndIf
                | Token::OrIf
                | Token::Semi { .. }
                | Token::DoubleSemi
                | Token::Amp
                | Token::RParen => break,
                Token::LParen | Token::Bang | Token::ArithCmd(_) | Token::ExtendedTest(_) => {
                    return Err(ParseError::new("unexpected token in command", None));
                }
                Token::HereDocBody { .. } => {
                    self.pos += 1;
                }
                Token::Redirect { fd, kind } => {
                    self.pos += 1;
                    match self.peek().cloned() {
                        Some(Token::Word { word: target, .. }) => {
                            self.pos += 1;
                            let (here_doc_body, here_doc_expanding) = if matches!(
                                kind,
                                RedirectKind::HereDoc | RedirectKind::HereDocStrip
                            ) {
                                if let Some(Token::HereDocBody { body, expands }) =
                                    self.peek().cloned()
                                {
                                    self.pos += 1;
                                    (Some(body), expands)
                                } else {
                                    (None, false)
                                }
                            } else {
                                (None, false)
                            };
                            redirects.push(IrRedirect {
                                fd,
                                kind,
                                target,
                                here_doc_body,
                                here_doc_expanding,
                            });
                        }
                        _ => return Err(ParseError::new("expected redirect target", None)),
                    }
                }
                Token::Word {
                    word: w,
                    env_assignment,
                    ..
                } => {
                    if words.is_empty() {
                        if let Some((k, v)) = try_split_env_assignment(&w, env_assignment) {
                            env_assignments.push(EnvAssignment { key: k, value: v });
                            self.pos += 1;
                            continue;
                        }
                    }
                    words.push(w);
                    self.pos += 1;
                }
            }
        }

        if words.is_empty() && env_assignments.is_empty() && redirects.is_empty() {
            return Err(ParseError::new("expected command name", None));
        }

        let program = if words.is_empty() {
            None
        } else {
            Some(words.remove(0))
        };
        Ok(IrCommand {
            env_assignments,
            program,
            args: words,
            redirects,
        })
    }
}

// Return true when `keyword` starts an actual compound command that can follow
// a coprocess name (`coproc NAME { ... }`, `coproc NAME ( ... )`, and the
// compound/loop keyword bodies parsed as pipeline elements). Keep this in sync
// with the tokenizer lookahead so body headers (`repeat`, `for`, `select`,
// etc.) establish pipeline-leading tokenization.
fn is_coproc_compound_start(keyword: &str, dialect: ShellDialect) -> bool {
    match keyword {
        "{" | "if" | "for" | "while" | "until" | "case" => true,
        "function" => dialect.supports_function_keyword(),
        "select" => dialect.supports_select(),
        "repeat" => dialect.supports_repeat(),
        "coproc" => dialect.supports_bash_extensions(),
        _ => false,
    }
}

// Return true when a bare word starts a loop header whose following
// variable/count word must leave the loop body at pipeline-leading position.
fn is_loop_header_keyword(keyword: &str, dialect: ShellDialect) -> bool {
    match keyword {
        "for" => true,
        "select" => dialect.supports_select(),
        "repeat" => dialect.supports_repeat(),
        _ => false,
    }
}

// Split a C-style arithmetic `for (( init; cond; step ))` header into exactly
// three top-level clauses. Semicolons inside quotes, escapes, or nested
// parentheses/brackets/braces do not separate clauses.
fn split_arithmetic_for_clauses(expr: &str) -> Option<(&str, &str, &str)> {
    let bytes = expr.as_bytes();
    let mut i = 0;
    let mut delimiters: Vec<u8> = Vec::new();
    let mut quote: Option<u8> = None;
    let mut splits = [0usize; 2];
    let mut split_count = 0usize;
    while i < bytes.len() {
        let byte = bytes[i];
        if let Some(active_quote) = quote {
            if active_quote == b'\'' {
                if byte == b'\'' {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if byte == b'\\' {
                i += 1;
                if i < bytes.len() {
                    i += expr[i..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
            if byte == b'"' {
                quote = None;
            }
            i += 1;
            continue;
        }
        match byte {
            b'\\' => {
                i += 1;
                if i < bytes.len() {
                    i += expr[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
            b'\'' | b'"' => {
                quote = Some(byte);
                i += 1;
            }
            b'(' => {
                delimiters.push(b')');
                i += 1;
            }
            b'[' => {
                delimiters.push(b']');
                i += 1;
            }
            b'{' => {
                delimiters.push(b'}');
                i += 1;
            }
            b')' | b']' | b'}' => {
                if delimiters.pop() != Some(byte) {
                    return None;
                }
                i += 1;
            }
            b';' if delimiters.is_empty() => {
                if split_count == 2 {
                    return None;
                }
                splits[split_count] = i;
                split_count += 1;
                i += 1;
            }
            _ => {
                if byte >= 0x80 {
                    i += expr[i..].chars().next().map_or(1, char::len_utf8);
                } else {
                    i += 1;
                }
            }
        }
    }
    if quote.is_some() || !delimiters.is_empty() || split_count != 2 {
        return None;
    }
    Some((
        &expr[..splits[0]],
        &expr[splits[0] + 1..splits[1]],
        &expr[splits[1] + 1..],
    ))
}

// Split a lexically eligible leading `KEY=VALUE` word into an assignment key
// and value word if valid. The tokenizer records whether the `=` separator was
// raw/unquoted so escaped or quoted forms such as `X\=1`, `\X=1`, or `X"=1"`
// remain ordinary command words.
fn try_split_env_assignment(word: &IrWord, env_assignment: bool) -> Option<(String, IrWord)> {
    if !env_assignment {
        return None;
    }
    let first = word.parts.first()?;
    let IrWordPart::Literal(s) = first else {
        return None;
    };
    let eq = s.find('=')?;
    let key = &s[..eq];
    if !is_valid_env_key(key) {
        return None;
    }
    let rest_first = &s[eq + 1..];
    let mut new_parts = Vec::new();
    if !rest_first.is_empty() || word.parts.len() == 1 {
        new_parts.push(IrWordPart::Literal(rest_first.to_string()));
    }
    new_parts.extend(word.parts.iter().skip(1).cloned());
    Some((key.to_string(), IrWord { parts: new_parts }))
}

// Return true if `key` is a valid POSIX shell variable/identifier name.
fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// Return true when `text` is an unsigned decimal trap signal number within
// the bounded portable range 0..=64.
fn is_valid_trap_signal_number(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text
            .parse::<u32>()
            .is_ok_and(|number| number <= MAX_TRAP_SIGNAL_NUMBER)
}

// Return true when a quote-removed trap operand names a signal accepted by
// Bash's `trap` builtin. Bash matches signal names case-insensitively with an
// optional `SIG` prefix, accepts the common POSIX/Linux aliases plus SIGINFO
// (where available), and accepts `EXIT`/`ERR`/`DEBUG`/`RETURN` pseudo-signals
// without `SIG`. Real-time spellings are bounded to RTMIN+0..=30 and
// RTMAX-0..=30; out-of-range offsets are not recognized as reset forms.
fn is_bash_trap_signal_name(name: &str) -> bool {
    if name.is_empty() || !name.is_ascii() {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    if matches!(upper.as_str(), "EXIT" | "ERR" | "DEBUG" | "RETURN") {
        return true;
    }
    let signal = upper.strip_prefix("SIG").unwrap_or(&upper);
    if matches!(
        signal,
        "HUP"
            | "INT"
            | "QUIT"
            | "ILL"
            | "TRAP"
            | "ABRT"
            | "IOT"
            | "BUS"
            | "FPE"
            | "KILL"
            | "USR1"
            | "SEGV"
            | "USR2"
            | "PIPE"
            | "ALRM"
            | "TERM"
            | "STKFLT"
            | "CHLD"
            | "CLD"
            | "CONT"
            | "STOP"
            | "TSTP"
            | "TTIN"
            | "TTOU"
            | "URG"
            | "XCPU"
            | "XFSZ"
            | "VTALRM"
            | "PROF"
            | "WINCH"
            | "IO"
            | "POLL"
            | "PWR"
            | "SYS"
            | "INFO"
            | "RTMIN"
            | "RTMAX"
    ) {
        return true;
    }
    if let Some(offset) = signal.strip_prefix("RTMIN+") {
        return is_valid_bash_rt_signal_offset(offset);
    }
    if let Some(offset) = signal.strip_prefix("RTMAX-") {
        return is_valid_bash_rt_signal_offset(offset);
    }
    false
}

// Validate the decimal offset in `RTMIN+N` / `RTMAX-N` against the bounded
// Linux real-time signal window.
fn is_valid_bash_rt_signal_offset(offset: &str) -> bool {
    !offset.is_empty()
        && offset.bytes().all(|byte| byte.is_ascii_digit())
        && offset
            .parse::<u32>()
            .is_ok_and(|number| number <= MAX_BASH_RT_SIGNAL_OFFSET)
}

// Tokenizer state for pipeline-leading detection across words and separators.
struct TokenizeState {
    pipeline_leading: bool,
    expect_header_word: bool,
    expect_function_name: bool,
    expect_coproc_header: bool,
    coproc_name_pending: bool,
}

// Clear coprocess header tracking when a token ends or replaces the coproc command header.
fn reset_coproc_state(state: &mut TokenizeState) {
    state.expect_coproc_header = false;
    state.coproc_name_pending = false;
}

// Lex shell source text into a stream of tokens for `dialect`.
fn tokenize(
    input: &str,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<Vec<Token>, ParseError> {
    let bytes = input.as_bytes();
    if let Some(pos) = bytes.iter().position(|&b| b == b'\0') {
        return Err(ParseError::new("NUL byte is not allowed", Some(pos)));
    }
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut pending_heredocs: Vec<(usize, String, bool, bool)> = Vec::new();
    // Track whether the next token begins a pipeline (start of input, after a
    // separator/pipe, or after a control keyword), where `!` is reserved for
    // pipeline negation instead of being an ordinary argument word. Also track
    // loop headers and `function` names so compound bodies start at pipeline
    // start.
    let mut state = TokenizeState {
        pipeline_leading: true,
        expect_header_word: false,
        expect_function_name: false,
        expect_coproc_header: false,
        coproc_name_pending: false,
    };

    while i < bytes.len() {
        charge_parse_work(1)?;
        let b = bytes[i];
        if state.expect_function_name
            && matches!(b, b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>')
        {
            state.expect_function_name = false;
        }
        let start = i;
        let starts_process_sub = matches!(b, b'<' | b'>')
            && dialect.supports_bash_extensions()
            && bytes.get(skip_line_continuations(input, i + 1)?) == Some(&b'(');
        match b {
            b'\\' if bytes.get(i + 1) == Some(&b'\n') => {
                i += 2;
            }
            b' ' | b'\t' => i += 1,
            b'\n' => {
                tokens.push(Token::Semi { explicit: false });
                state.pipeline_leading = true;
                reset_coproc_state(&mut state);
                i += 1;
                if !pending_heredocs.is_empty() {
                    let drained = std::mem::take(&mut pending_heredocs);
                    for (slot, delim, strip_tabs, expand) in drained {
                        let (body, next_i) =
                            read_heredoc_body(input, i, &delim, strip_tabs, expand)?;
                        tokens[slot] = Token::HereDocBody {
                            body,
                            expands: expand,
                        };
                        i = next_i;
                    }
                }
            }
            b';' => {
                if bytes.get(i + 1) == Some(&b';') {
                    if bytes.get(i + 2) == Some(&b'&') {
                        if !dialect.supports_bash_extensions() {
                            return Err(ParseError::new(
                                format!("`;;&` is not supported in {dialect}"),
                                Some(i),
                            ));
                        }
                        tokens.push(Token::DoubleSemi);
                        i += 3;
                    } else {
                        tokens.push(Token::DoubleSemi);
                        i += 2;
                    }
                } else if bytes.get(i + 1) == Some(&b'&') && dialect.supports_bash_extensions() {
                    tokens.push(Token::DoubleSemi);
                    i += 2;
                } else {
                    tokens.push(Token::Semi { explicit: true });
                    i += 1;
                }
                state.pipeline_leading = true;
                reset_coproc_state(&mut state);
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    charge_parse_work(1)?;
                    i += 1;
                }
            }
            b'|' => {
                if bytes.get(i + 1) == Some(&b'|') {
                    tokens.push(Token::OrIf);
                    i += 2;
                } else if bytes.get(i + 1) == Some(&b'&') {
                    if matches!(dialect, ShellDialect::Bash | ShellDialect::Zsh) {
                        tokens.push(Token::PipeBoth);
                        i += 2;
                    } else {
                        return Err(ParseError::new(
                            format!(
                                "`|&` combined-output pipelines are not supported in {dialect}"
                            ),
                            Some(i),
                        ));
                    }
                } else {
                    tokens.push(Token::Pipe);
                    i += 1;
                }
                state.pipeline_leading = true;
                reset_coproc_state(&mut state);
            }
            b'&' => {
                if bytes.get(i + 1) == Some(&b'&') {
                    tokens.push(Token::AndIf);
                    i += 2;
                    state.pipeline_leading = true;
                } else if bytes.get(i + 1) == Some(&b'>') && dialect.supports_bash_extensions() {
                    if bytes.get(i + 2) == Some(&b'>') {
                        tokens.push(Token::Redirect {
                            fd: None,
                            kind: RedirectKind::StdoutStderrAppend,
                        });
                        i += 3;
                    } else {
                        tokens.push(Token::Redirect {
                            fd: None,
                            kind: RedirectKind::StdoutStderrTruncate,
                        });
                        i += 2;
                    }
                    state.pipeline_leading = false;
                } else {
                    tokens.push(Token::Amp);
                    i += 1;
                    state.pipeline_leading = true;
                }
                reset_coproc_state(&mut state);
            }
            b'(' => {
                reset_coproc_state(&mut state);
                let second = skip_line_continuations(input, i + 1)?;
                let arithmetic =
                    if bytes.get(second) == Some(&b'(') && dialect.supports_bash_extensions() {
                        read_arith_cmd(input, second + 1).ok()
                    } else {
                        None
                    };
                if let Some((expr, next_i)) = arithmetic {
                    if expr.contains("$(") || expr.contains("${") || expr.contains('`') {
                        return Err(ParseError::new(
                            "dynamic arithmetic command is not supported",
                            Some(i),
                        ));
                    }
                    tokens.push(Token::ArithCmd(expr));
                    i = next_i;
                    state.pipeline_leading = false;
                } else {
                    tokens.push(Token::LParen);
                    i += 1;
                    state.pipeline_leading = true;
                }
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
                state.pipeline_leading = true;
                reset_coproc_state(&mut state);
            }
            b'[' if bytes.get(i + 1) == Some(&b'[')
                && dialect.supports_bash_extensions()
                && matches!(bytes.get(i + 2), Some(b' ' | b'\t' | b'\n')) =>
            {
                let (words, next_i) = read_extended_test(input, i + 2, dialect, strict_semicolons)?;
                tokens.push(Token::ExtendedTest(words));
                i = next_i;
                state.pipeline_leading = false;
                reset_coproc_state(&mut state);
            }
            b'[' if bytes.get(i + 1) == Some(&b'[')
                && !dialect.supports_bash_extensions()
                && matches!(bytes.get(i + 2), Some(b' ' | b'\t' | b'\n')) =>
            {
                return Err(ParseError::new(
                    format!("`[[ ... ]]` extended test is not supported in {dialect}"),
                    Some(i),
                ));
            }
            b'!' => {
                let look = skip_line_continuations(input, i + 1)?;
                if state.pipeline_leading
                    && !state.coproc_name_pending
                    && matches!(
                        bytes.get(look),
                        None | Some(
                            b' ' | b'\t' | b'\n' | b';' | b'(' | b')' | b'<' | b'>' | b'|' | b'&'
                        )
                    )
                {
                    tokens.push(Token::Bang);
                    reset_coproc_state(&mut state);
                    i += 1;
                } else {
                    let (word, next_i, bare, env_assignment) =
                        read_word(input, i, dialect, false, strict_semicolons)?;
                    push_word_token(
                        &mut tokens,
                        &mut state,
                        LexedWord {
                            word,
                            bare,
                            env_assignment,
                        },
                        start,
                        next_i,
                        dialect,
                    );
                    i = next_i;
                }
            }
            b'<' | b'>' if starts_process_sub => {
                let (word, next_i, bare, env_assignment) =
                    read_word(input, i, dialect, false, strict_semicolons)?;
                push_word_token(
                    &mut tokens,
                    &mut state,
                    LexedWord {
                        word,
                        bare,
                        env_assignment,
                    },
                    start,
                    next_i,
                    dialect,
                );
                i = next_i;
            }
            b'<' | b'>' => {
                reset_coproc_state(&mut state);
                let (kind, next_i) = read_redirect_op(input, i, dialect)?;
                tokens.push(Token::Redirect { fd: None, kind });
                i = consume_dup_dash_target(input, next_i, kind, dialect, &mut tokens, &mut state)?;
                if matches!(kind, RedirectKind::HereDoc | RedirectKind::HereDocStrip) {
                    i = queue_heredoc(
                        input,
                        i,
                        kind,
                        dialect,
                        strict_semicolons,
                        &mut tokens,
                        &mut pending_heredocs,
                    )?;
                }
                state.pipeline_leading = false;
            }
            b'0'..=b'9' => {
                // A duplication redirect (`2>&`, `>&`, `<&`) awaits its target
                // operand, so leading digits there are part of that word even
                // when another redirect follows (`2>&01>out`).
                let awaiting_dup_operand = matches!(
                    tokens.last(),
                    Some(Token::Redirect {
                        kind: RedirectKind::DupIn | RedirectKind::DupOut,
                        ..
                    })
                );
                let fd_redirect = if awaiting_dup_operand {
                    None
                } else {
                    parse_fd_redirect(input, i)?
                };
                if let Some((fd, operator)) = fd_redirect {
                    reset_coproc_state(&mut state);
                    let (kind, next_i) = read_redirect_op(input, operator, dialect)?;
                    tokens.push(Token::Redirect { fd: Some(fd), kind });
                    i = consume_dup_dash_target(
                        input,
                        next_i,
                        kind,
                        dialect,
                        &mut tokens,
                        &mut state,
                    )?;
                    if matches!(kind, RedirectKind::HereDoc | RedirectKind::HereDocStrip) {
                        i = queue_heredoc(
                            input,
                            i,
                            kind,
                            dialect,
                            strict_semicolons,
                            &mut tokens,
                            &mut pending_heredocs,
                        )?;
                    }
                    state.pipeline_leading = false;
                } else {
                    let (word, next_i, bare, env_assignment) =
                        read_word(input, i, dialect, false, strict_semicolons)?;
                    push_word_token(
                        &mut tokens,
                        &mut state,
                        LexedWord {
                            word,
                            bare,
                            env_assignment,
                        },
                        start,
                        next_i,
                        dialect,
                    );
                    i = next_i;
                }
            }
            _ => {
                let (word, next_i, bare, env_assignment) =
                    read_word(input, i, dialect, false, strict_semicolons)?;
                push_word_token(
                    &mut tokens,
                    &mut state,
                    LexedWord {
                        word,
                        bare,
                        env_assignment,
                    },
                    start,
                    next_i,
                    dialect,
                );
                i = next_i;
            }
        }
        if i == start {
            return Err(ParseError::new("unexpected token in shell input", Some(i)));
        }
    }

    if !pending_heredocs.is_empty() {
        return Err(ParseError::new("unterminated here-document", None));
    }

    Ok(tokens)
}

// Consume a lexically unquoted leading `-` after a descriptor duplication
// operator (`>&`, `<&`, with or without a numeric fd) in Bash, skipping logical
// horizontal whitespace and line continuations first, as the complete redirect
// target word. Bash lexes `>&-touch true` and `>& -touch true` as closing
// stdout and then running `touch true`, while quoted or escaped leading dashes
// stay part of a filename word (`>&"-report"`, `>&\-report`). Zsh and POSIX
// shells keep the dash attached to the target as a filename (`>& -report`
// writes `-report`).
fn consume_dup_dash_target(
    input: &str,
    i: usize,
    kind: RedirectKind,
    dialect: ShellDialect,
    tokens: &mut Vec<Token>,
    state: &mut TokenizeState,
) -> Result<usize, ParseError> {
    if dialect != ShellDialect::Bash || !matches!(kind, RedirectKind::DupIn | RedirectKind::DupOut)
    {
        return Ok(i);
    }
    let dash = skip_horizontal_whitespace(input, i)?;
    if input.as_bytes().get(dash) != Some(&b'-') {
        return Ok(i);
    }
    push_word_token(
        tokens,
        state,
        LexedWord {
            word: IrWord {
                parts: vec![IrWordPart::Literal("-".to_string())],
            },
            bare: true,
            env_assignment: false,
        },
        dash,
        dash + 1,
        dialect,
    );
    Ok(dash + 1)
}

// Lexed word plus the lexical flags needed while constructing its token.
struct LexedWord {
    word: IrWord,
    bare: bool,
    env_assignment: bool,
}

// Append a word token and update pipeline-leading tracking for the next token.
fn push_word_token(
    tokens: &mut Vec<Token>,
    state: &mut TokenizeState,
    lexed: LexedWord,
    start: usize,
    end: usize,
    dialect: ShellDialect,
) {
    let LexedWord {
        word,
        bare,
        env_assignment,
    } = lexed;
    if state.expect_function_name {
        // The word after `function` is the function name; the compound body
        // that follows begins at pipeline-leading position.
        state.expect_function_name = false;
        state.pipeline_leading = true;
        tokens.push(Token::Word {
            word,
            bare,
            env_assignment,
            start,
            end,
        });
        return;
    }
    let literal = if bare { word_literal(&word) } else { None };
    if state.expect_coproc_header {
        // The first word after `coproc` may be an optional NAME or begin the
        // command/compound body. Compound bodies start at pipeline-leading
        // position so `!`/header keywords tokenize like ordinary pipelines.
        state.expect_coproc_header = false;
        if literal.is_some_and(|kw| is_coproc_compound_start(kw, dialect)) {
            mark_coproc_compound_body(state, &word, bare, literal, dialect);
        } else if bare && literal.is_some_and(is_valid_env_key) {
            state.coproc_name_pending = true;
            state.pipeline_leading = true;
        } else {
            state.pipeline_leading = false;
        }
        tokens.push(Token::Word {
            word,
            bare,
            env_assignment,
            start,
            end,
        });
        return;
    }
    if state.coproc_name_pending {
        // The previous identifier is a coprocess NAME only when this next word
        // is a bare compound-command starter; otherwise it was a command word.
        state.coproc_name_pending = false;
        if literal.is_some_and(|kw| is_coproc_compound_start(kw, dialect)) {
            mark_coproc_compound_body(state, &word, bare, literal, dialect);
        } else {
            state.pipeline_leading = false;
        }
        tokens.push(Token::Word {
            word,
            bare,
            env_assignment,
            start,
            end,
        });
        return;
    }
    let was_leading = state.pipeline_leading;
    let starts_loop_header =
        was_leading && literal.is_some_and(|kw| is_loop_header_keyword(kw, dialect));
    if state.expect_header_word {
        // The variable/count word follows a loop keyword; whatever comes next
        // (`do`, `{`, or a body pipeline) begins at pipeline-leading position.
        state.pipeline_leading = true;
        state.expect_header_word = false;
    } else {
        state.pipeline_leading = word_preserves_pipeline_leading(&word, bare, was_leading);
    }
    if starts_loop_header {
        state.expect_header_word = true;
    }
    if was_leading && literal == Some("function") {
        state.expect_function_name = true;
    }
    if was_leading && literal == Some("coproc") {
        state.expect_coproc_header = true;
        state.pipeline_leading = true;
    }
    tokens.push(Token::Word {
        word,
        bare,
        env_assignment,
        start,
        end,
    });
}

// Mark the state after a compound-command starter at a coprocess body
// position. Nested `coproc` headers re-enter coprocess header tracking so a
// following `!`/compound header tokenizes like its own pipeline start.
fn mark_coproc_compound_body(
    state: &mut TokenizeState,
    word: &IrWord,
    bare: bool,
    literal: Option<&str>,
    dialect: ShellDialect,
) {
    if literal == Some("coproc") {
        state.expect_coproc_header = true;
        state.pipeline_leading = true;
        return;
    }
    state.pipeline_leading = word_preserves_pipeline_leading(word, bare, true);
    if literal.is_some_and(|kw| is_loop_header_keyword(kw, dialect)) {
        state.expect_header_word = true;
    }
    if literal == Some("function") {
        state.expect_function_name = true;
    }
}

// Return the literal text when a bare word consists of a single literal part.
fn word_literal(word: &IrWord) -> Option<&str> {
    match word.parts.as_slice() {
        [IrWordPart::Literal(s)] => Some(s.as_str()),
        _ => None,
    }
}

// Return true when a bare word emitted at a pipeline-leading position keeps the
// next token at pipeline start, such as control keywords that introduce a
// command list (`if ! cmd`, `do ! cmd`, `{ ! cmd; }`).
fn word_preserves_pipeline_leading(word: &IrWord, bare: bool, was_leading: bool) -> bool {
    was_leading
        && bare
        && matches!(
            word_literal(word),
            Some("if" | "then" | "elif" | "else" | "while" | "until" | "do" | "{")
        )
}

// Queue a here-document delimiter word and pending body for a `<<` or `<<-`
// redirection, reserving a placeholder body token directly after the delimiter
// so bodies can be filled in one pass with the final token order preserved.
// Shared by ordinary and numeric-FD redirection branches.
fn queue_heredoc(
    input: &str,
    i: usize,
    kind: RedirectKind,
    dialect: ShellDialect,
    strict_semicolons: bool,
    tokens: &mut Vec<Token>,
    pending_heredocs: &mut Vec<(usize, String, bool, bool)>,
) -> Result<usize, ParseError> {
    let delimiter_start = skip_horizontal_whitespace(input, i)?;
    let (delim, strip_tabs, expand, after_delim) =
        parse_heredoc_delimiter(input, i, kind, dialect, strict_semicolons)?;
    tokens.push(Token::Word {
        word: IrWord::literal(delim.clone()),
        bare: false,
        env_assignment: false,
        start: delimiter_start,
        end: after_delim,
    });
    let slot = tokens.len();
    tokens.push(Token::HereDocBody {
        body: String::new(),
        expands: false,
    });
    pending_heredocs.push((slot, delim, strip_tabs, expand));
    Ok(after_delim)
}

// Parse a here-document delimiter word after its `<<`/`<<-` operator. Returns
// the quote-removed literal delimiter, tab-stripping and expansion behavior,
// and the offset just past the delimiter word.
fn parse_heredoc_delimiter(
    input: &str,
    i: usize,
    kind: RedirectKind,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<(String, bool, bool, usize), ParseError> {
    let delimiter_start = skip_horizontal_whitespace(input, i)?;
    let (delim_word, after_delim, _, _) =
        read_word(input, delimiter_start, dialect, false, strict_semicolons)?;
    let delimiter_raw = &input[delimiter_start..after_delim];
    if delimiter_raw.is_empty() {
        return Err(ParseError::new(
            "expected here-document delimiter",
            Some(delimiter_start),
        ));
    }
    validate_heredoc_delimiter_word(&delim_word)?;
    let quoted =
        heredoc_delimiter_is_quoted(delimiter_raw, &delim_word, dialect, strict_semicolons)?;
    let expand = !quoted;
    let delim = heredoc_delimiter_literal(delimiter_raw, dialect, quoted)?;
    Ok((
        delim,
        kind == RedirectKind::HereDocStrip,
        expand,
        after_delim,
    ))
}

// Reject command and process substitutions anywhere in a here-document
// delimiter word tree. The structured word retains parts that raw delimiter
// scanners can miss, including substitutions nested in `${...}` modifiers and
// adjacent to quoted literal parts. Quoted literal text such as `'$('` stays
// literal and is not traversed as a substitution.
fn validate_heredoc_delimiter_word(word: &IrWord) -> Result<(), ParseError> {
    for part in &word.parts {
        validate_heredoc_delimiter_part(part)?;
    }
    Ok(())
}

fn validate_heredoc_delimiter_part(part: &IrWordPart) -> Result<(), ParseError> {
    match part {
        IrWordPart::CommandSub(_) => Err(ParseError::new(
            "command substitution in here-document delimiter is not supported",
            None,
        )),
        IrWordPart::ProcessSub { .. } => Err(ParseError::new(
            "process substitution in here-document delimiter is not supported",
            None,
        )),
        IrWordPart::DoubleQuoted(parts) => {
            for nested in parts {
                validate_heredoc_delimiter_part(nested)?;
            }
            Ok(())
        }
        IrWordPart::Variable(variable) => {
            if let Some(modifier) = &variable.modifier {
                for nested in modifier.parts() {
                    validate_heredoc_delimiter_part(nested)?;
                }
            }
            Ok(())
        }
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::Arithmetic(_) => Ok(()),
    }
}

// Return true when a validated here-document delimiter word contains active
// top-level quoting or escaping. Quotes and backslashes inside `${...}` braces
// belong to the expansion text and do not mark the outer delimiter word as
// quoted. Top-level quote parts come from the structured word; escapes are
// folded into literal parts during lexing, so scan the raw word for active
// backslashes while skipping continuations and braced expansions.
fn heredoc_delimiter_is_quoted(
    raw: &str,
    word: &IrWord,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<bool, ParseError> {
    if word.parts.iter().any(|part| {
        matches!(
            part,
            IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) | IrWordPart::DoubleQuoted(_)
        )
    }) {
        return Ok(true);
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'$' => {
                let look = skip_line_continuations(raw, i + 1)?;
                if bytes.get(look) == Some(&b'{') {
                    i = skip_braced_param(raw, look + 1, false, dialect, strict_semicolons)?;
                } else {
                    i = look;
                }
            }
            b'\\' => {
                let next = skip_line_continuations(raw, i)?;
                if next == i {
                    return Ok(true);
                }
                i = next;
            }
            _ => i += 1,
        }
    }
    Ok(false)
}

// Scan a `${...}` expansion whose opening brace is immediately before
// `start`. Returns the offset just past the matching `}` (or the input end when
// unbalanced) and whether the brace closed. Inside an enclosing double-quoted
// expansion, single quotes are literal characters rather than quote delimiters;
// double-quoted spans still protect braces while backslashes escape the next
// byte in both contexts. Nested command substitutions, backticks, and braced
// expansions are scanned in their own quote/escape contexts before resuming
// the enclosing context, so a single-quoted `}` or `)` inside a nested
// substitution does not close the outer expansion.
fn scan_braced_param(
    input: &str,
    start: usize,
    in_double_quotes: bool,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<(usize, bool), ParseError> {
    let _scope = enter_parse_scope()?;
    let bytes = input.as_bytes();
    let mut i = start;
    let mut depth = 1usize;
    let mut quote = None::<u8>;
    while i < bytes.len() && depth > 0 {
        charge_parse_work(1)?;
        let b = bytes[i];
        let nested_in_double_quotes = in_double_quotes || quote == Some(b'"');
        match quote {
            Some(b'\'') => {
                if b == b'\'' {
                    quote = None;
                }
            }
            Some(b'"') => match b {
                b'\\' => i += 1,
                b'"' => quote = None,
                b'$' => {
                    let look = skip_line_continuations(input, i + 1)?;
                    match bytes.get(look).copied() {
                        Some(b'(') => {
                            let (_, next_i) =
                                read_paren_sub(input, look + 1, dialect, strict_semicolons)?;
                            i = next_i;
                            continue;
                        }
                        Some(b'{') => {
                            let (next_i, closed) = scan_braced_param(
                                input,
                                look + 1,
                                nested_in_double_quotes,
                                dialect,
                                strict_semicolons,
                            )?;
                            if !closed {
                                return Ok((next_i, false));
                            }
                            i = next_i;
                            continue;
                        }
                        _ => {}
                    }
                }
                b'`' => {
                    i = skip_backtick(input, i + 1)?;
                    continue;
                }
                _ => {}
            },
            _ => match b {
                b'\'' if !in_double_quotes => quote = Some(b'\''),
                b'"' => quote = Some(b'"'),
                b'\\' => i += 1,
                b'$' => {
                    let look = skip_line_continuations(input, i + 1)?;
                    match bytes.get(look).copied() {
                        Some(b'(') => {
                            let (_, next_i) =
                                read_paren_sub(input, look + 1, dialect, strict_semicolons)?;
                            i = next_i;
                            continue;
                        }
                        Some(b'{') => {
                            let (next_i, closed) = scan_braced_param(
                                input,
                                look + 1,
                                nested_in_double_quotes,
                                dialect,
                                strict_semicolons,
                            )?;
                            if !closed {
                                return Ok((next_i, false));
                            }
                            i = next_i;
                            continue;
                        }
                        Some(b'\'') if !nested_in_double_quotes => {
                            let mut j = look + 1;
                            while j < bytes.len() && bytes[j] != b'\'' {
                                charge_parse_work(1)?;
                                if bytes[j] == b'\\' {
                                    j += 1;
                                }
                                j += 1;
                            }
                            if j >= bytes.len() {
                                return Err(ParseError::new(
                                    "unterminated `$'...'` string",
                                    Some(i),
                                ));
                            }
                            i = j + 1;
                            continue;
                        }
                        _ => {}
                    }
                }
                b'`' => {
                    i = skip_backtick(input, i + 1)?;
                    continue;
                }
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            },
        }
        i += 1;
    }
    Ok((i, depth == 0))
}

// Return the offset just past a balanced `${...}` expansion, mirroring
// `read_dollar` brace scanning.
fn skip_braced_param(
    raw: &str,
    start: usize,
    in_double_quotes: bool,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<usize, ParseError> {
    scan_braced_param(raw, start, in_double_quotes, dialect, strict_semicolons).map(|(end, _)| end)
}

// Perform shell quote removal on a here-document delimiter word. Delimiter
// words undergo quote removal but no parameter expansion, so literal text such
// as `${END-x}` or `$EOF` must be preserved exactly apart from quotes and
// unquoted escapes. When the word has no active quoting, Bash preserves it
// verbatim (including quotes inside `${...}` expansions) apart from line
// continuations; quoted delimiters undergo full quote removal.
fn heredoc_delimiter_literal(
    raw: &str,
    dialect: ShellDialect,
    quoted: bool,
) -> Result<String, ParseError> {
    let bytes = raw.as_bytes();
    if !quoted {
        let mut out = String::with_capacity(raw.len());
        let mut i = 0;
        let mut quote = None::<u8>;
        while i < bytes.len() {
            charge_parse_work(1)?;
            let b = bytes[i];
            match (quote, b) {
                (None, b'\\') | (Some(b'"'), b'\\') if bytes.get(i + 1) == Some(&b'\n') => {
                    i += 2;
                    continue;
                }
                (None, b'\\') | (Some(b'"'), b'\\') => {
                    let ch = raw[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if i < bytes.len() {
                        charge_parse_work(1)?;
                        let next = raw[i..].chars().next().unwrap();
                        out.push(next);
                        i += next.len_utf8();
                    }
                    continue;
                }
                (None, b'\'') => quote = Some(b'\''),
                (None, b'"') => quote = Some(b'"'),
                (Some(b'\''), b'\'') => quote = None,
                (Some(b'"'), b'"') => quote = None,
                _ => {}
            }
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        return Ok(out);
    }
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        charge_parse_work(1)?;
        match bytes[i] {
            b'\0' => return Err(ParseError::new("NUL byte is not allowed", Some(i))),
            b'\'' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    charge_parse_work(1)?;
                    if bytes[i] == b'\0' {
                        return Err(ParseError::new("NUL byte is not allowed", Some(i)));
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(ParseError::new(
                        "unterminated single-quoted string",
                        Some(start),
                    ));
                }
                out.push_str(&raw[start..i]);
                i += 1;
            }
            b'"' => {
                let quote_start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    charge_parse_work(1)?;
                    match bytes[i] {
                        b'\0' => {
                            return Err(ParseError::new("NUL byte is not allowed", Some(i)));
                        }
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return Err(ParseError::new(
                                    "unterminated escape in double quotes",
                                    Some(i),
                                ));
                            }
                            if bytes[i] == b'\n' {
                                i += 1;
                                continue;
                            }
                            let ch = raw[i..].chars().next().unwrap();
                            if !matches!(ch, '"' | '\\' | '$' | '`' | '\n') {
                                out.push('\\');
                            }
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                        _ => {
                            let ch = raw[i..].chars().next().unwrap();
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
                if i >= bytes.len() {
                    return Err(ParseError::new(
                        "unterminated double-quoted string",
                        Some(quote_start),
                    ));
                }
                i += 1;
            }
            b'$' => {
                let look = skip_line_continuations(raw, i + 1)?;
                match bytes.get(look) {
                    Some(b'\'') => {
                        let start = look + 1;
                        let mut j = start;
                        while j < bytes.len() && bytes[j] != b'\'' {
                            charge_parse_work(1)?;
                            if bytes[j] == b'\\' {
                                j += 1;
                            }
                            j += 1;
                        }
                        if j >= bytes.len() {
                            return Err(ParseError::new("unterminated `$'...'` string", Some(i)));
                        }
                        let decoded = decode_ansi_c(&raw[start..j])?;
                        out.push_str(&decoded);
                        i = j + 1;
                    }
                    Some(b'"') if dialect.supports_bash_extensions() => {
                        // `$"..."` is locale-translated double-quoted quoting in
                        // bash/zsh; skip `$` so the quoted contents are quote-removed.
                        i = look;
                    }
                    _ => {
                        out.push('$');
                        i += 1;
                    }
                }
            }
            b'\\' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                i += 1;
                if i >= bytes.len() {
                    return Err(ParseError::new("trailing backslash", Some(i)));
                }
                if bytes[i] == b'\0' {
                    return Err(ParseError::new("NUL byte is not allowed", Some(i)));
                }
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Ok(out)
}

// Read one logical line, removing backslash-newline continuations. Backslash
// escapes are tracked by parity so an even run before a newline is not a
// continuation. Returns the joined line, next offset, and whether a newline
// ended the logical line.
fn read_continued_line(input: &str, start: usize) -> Result<(String, usize, bool), ParseError> {
    let bytes = input.as_bytes();
    let mut i = start;
    let mut line = String::new();
    let mut trailing_backslashes = 0usize;
    loop {
        let segment_start = i;
        while i < bytes.len() && bytes[i] != b'\n' {
            charge_parse_work(1)?;
            if bytes[i] == b'\\' {
                trailing_backslashes += 1;
            } else {
                trailing_backslashes = 0;
            }
            i += 1;
        }
        line.push_str(&input[segment_start..i]);
        if i >= bytes.len() {
            return Ok((line, i, false));
        }
        charge_parse_work(1)?;
        if trailing_backslashes % 2 == 1 {
            line.pop();
            trailing_backslashes -= 1;
            i += 1;
            continue;
        }
        i += 1;
        return Ok((line, i, true));
    }
}

// Return true when an expanding here-document body contains an invalid or
// executable `${...}` form. Command substitutions are accepted by the parser
// and marked unresolved during lowering.
fn heredoc_body_has_dynamic_content(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            let start = i + 2;
            let mut j = start;
            let mut depth = 1usize;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'{' => {
                        depth += 1;
                        j += 1;
                    }
                    b'}' => {
                        depth -= 1;
                        j += 1;
                    }
                    _ => j += 1,
                }
            }
            if depth != 0 {
                return true;
            }
            let inner = &body[start..j - 1];
            if inner.is_empty()
                || inner.chars().any(|ch| {
                    ch.is_whitespace()
                        || ch.is_control()
                        || matches!(ch, '`' | ';' | '|' | '&' | '(' | ')' | '<' | '>')
                })
            {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

// Read one here-document body line, removing line continuations for expanding
// bodies and returning the line text, next offset, and whether a newline ended
// the physical line.
fn read_heredoc_line(
    input: &str,
    i: usize,
    expand: bool,
) -> Result<(String, usize, bool), ParseError> {
    if expand {
        read_continued_line(input, i)
    } else {
        let line_end = input[i..].find('\n').map(|p| i + p).unwrap_or(input.len());
        let has_newline = line_end < input.len();
        charge_parse_work(line_end - i + usize::from(has_newline))?;
        if has_newline {
            Ok((input[i..line_end].to_string(), line_end + 1, true))
        } else {
            Ok((input[i..line_end].to_string(), line_end, false))
        }
    }
}

// Skip a here-document body while locating its terminating delimiter line,
// matching the line and delimiter rules used when the body is later read.
fn skip_heredoc_body(
    input: &str,
    mut i: usize,
    delim: &str,
    strip_tabs: bool,
    expand: bool,
) -> Result<usize, ParseError> {
    loop {
        if i >= input.len() {
            break;
        }
        let (line, next_i, had_newline) = read_heredoc_line(input, i, expand)?;
        let trimmed = if strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line.as_str()
        };
        if trimmed == delim {
            return Ok(next_i);
        }
        i = next_i;
        if !had_newline && i >= input.len() {
            break;
        }
    }
    Err(ParseError::new(
        format!("unterminated here-document (expected `{delim}`)"),
        None,
    ))
}

// Read a here-document body up to the matching delimiter line.
fn read_heredoc_body(
    input: &str,
    mut i: usize,
    delim: &str,
    strip_tabs: bool,
    expand: bool,
) -> Result<(String, usize), ParseError> {
    let mut body = String::new();
    let body_start = i;
    loop {
        if i >= input.len() {
            break;
        }
        let (line, next_i, had_newline) = read_heredoc_line(input, i, expand)?;
        let trimmed = if strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line.as_str()
        };
        if trimmed == delim {
            if expand && heredoc_body_has_dynamic_content(&body) {
                return Err(ParseError::new(
                    "dynamic here-document content is not supported",
                    Some(body_start),
                ));
            }
            return Ok((body, next_i));
        }
        body.push_str(trimmed);
        body.push('\n');
        if !had_newline && next_i >= input.len() {
            break;
        }
        i = next_i;
    }
    Err(ParseError::new(
        format!("unterminated here-document (expected `{delim}`)"),
        None,
    ))
}

// Read balanced `(( ... ))` arithmetic expression text. Backslash-newline
// continuations are removed while scanning so logical `((` opens and `))`
// closes still pair across a continuation, and the returned expression is
// normalized with continuations removed.
fn read_arith_cmd(input: &str, start: usize) -> Result<(String, usize), ParseError> {
    let bytes = input.as_bytes();
    let mut i = start;
    let mut depth = 0usize;
    let mut expr = String::new();
    let mut quote = None::<u8>;
    while i < bytes.len() {
        charge_parse_work(1)?;
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'\'' {
                // Single quotes preserve everything literally, including
                // parentheses and backslashes.
                let ch = input[i..].chars().next().unwrap();
                expr.push(ch);
                i += ch.len_utf8();
                if b == b'\'' {
                    quote = None;
                }
                continue;
            }
            // Double-quoted context: backslash escapes the next character
            // (and absorbs line continuations), while parentheses stay opaque.
            if b == b'\\' {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                expr.push('\\');
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let ch = input[i..].chars().next().unwrap();
                expr.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if b == b'"' {
                quote = None;
            }
            let ch = input[i..].chars().next().unwrap();
            expr.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            expr.push('\\');
            i += 1;
            if i >= bytes.len() {
                break;
            }
            let ch = input[i..].chars().next().unwrap();
            expr.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            expr.push(b as char);
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            expr.push('(');
            i += 1;
            continue;
        }
        if b == b')' {
            if depth > 0 {
                depth -= 1;
                expr.push(')');
                i += 1;
                continue;
            }
            let next = skip_line_continuations(input, i + 1)?;
            if bytes.get(next) == Some(&b')') {
                return Ok((expr.trim().to_string(), next + 1));
            }
            return Err(ParseError::new(
                "unexpected `)` in arithmetic expression",
                Some(i),
            ));
        }
        let ch = input[i..].chars().next().unwrap();
        expr.push(ch);
        i += ch.len_utf8();
    }
    Err(ParseError::new("unterminated `(( ... ))`", Some(start)))
}

// Read words and operators inside a `[[ ... ]]` extended test expression.
fn read_extended_test(
    input: &str,
    mut i: usize,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<(Vec<IrWord>, usize), ParseError> {
    let bytes = input.as_bytes();
    let mut words = Vec::new();
    while i < bytes.len() {
        charge_parse_work(1)?;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n') {
            charge_parse_work(1)?;
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes.get(i) == Some(&b']') && bytes.get(i + 1) == Some(&b']') {
            return Ok((words, i + 2));
        }
        if bytes.get(i) == Some(&b'&') && bytes.get(i + 1) == Some(&b'&') {
            words.push(IrWord::literal("&&"));
            i += 2;
            continue;
        }
        if bytes.get(i) == Some(&b'|') && bytes.get(i + 1) == Some(&b'|') {
            words.push(IrWord::literal("||"));
            i += 2;
            continue;
        }
        // Process substitutions (`<(...)`, `>(...)`) take precedence over `<`/`>`
        // comparison operators and grouping parentheses so nested commands stay
        // visible. Continued backslash-newline openers are recognized too.
        let starts_process_sub = matches!(bytes[i], b'<' | b'>')
            && dialect.supports_process_substitution()
            && bytes.get(skip_line_continuations(input, i + 1)?) == Some(&b'(');
        if !starts_process_sub && matches!(bytes[i], b'(' | b')' | b'<' | b'>') {
            words.push(IrWord::literal((bytes[i] as char).to_string()));
            i += 1;
            continue;
        }
        let (w, next_i, _, _) = read_word(input, i, dialect, false, strict_semicolons)?;
        if next_i == i {
            return Err(ParseError::new("unexpected token in `[[ ... ]]`", Some(i)));
        }
        words.push(w);
        i = next_i;
    }
    Err(ParseError::new("unterminated `[[ ... ]]`", None))
}

// Parse a numeric file-descriptor prefix at `i` followed by a redirect
// operator. Digits are contiguous apart from backslash-newline continuations,
// must fit in a `u32`, and must start at a command or token boundary.
fn parse_fd_redirect(input: &str, i: usize) -> Result<Option<(u32, usize)>, ParseError> {
    let bytes = input.as_bytes();
    if !(i == 0
        || matches!(
            bytes[i - 1],
            // `-` ends a split descriptor-close target (`>&-01>out`), so the
            // following digits start a fresh token at a redirect boundary.
            // `)` closes a subshell or arithmetic/compound command, so an
            // adjacent numeric redirect (`(echo ok)2>err`) starts a fresh
            // descriptor token rather than a separate word.
            b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'-'
        ))
    {
        return Ok(None);
    }

    let mut j = i;
    let mut fd = 0u32;
    let mut overflow = false;
    while let Some(byte) = bytes.get(j) {
        if !byte.is_ascii_digit() {
            break;
        }
        charge_parse_work(1)?;
        if let Some(next) = fd
            .checked_mul(10)
            .and_then(|value| value.checked_add(u32::from(byte - b'0')))
        {
            fd = next;
        } else {
            overflow = true;
        }
        j += 1;
        j = skip_line_continuations(input, j)?;
    }

    if !matches!(bytes.get(j), Some(b'<' | b'>')) {
        return Ok(None);
    }
    // A descriptor prefix before a process substitution opener is part of the
    // word (`12<(...)`, `12>(...)`), not a numeric redirection.
    if bytes.get(skip_line_continuations(input, j + 1)?) == Some(&b'(') {
        return Ok(None);
    }
    if overflow {
        return Err(ParseError::new("file descriptor is out of range", Some(i)));
    }
    Ok(Some((fd, j)))
}

// Read a redirection operator (`<`, `>`, `>>`, `>|`, `<>`, `<<`, `<<-`, `<<<`,
// `<&`, `>&`) with backslash-newline continuations removed between operator
// characters. `>|` and `<>` are POSIX core syntax (rejected for the limited
// Fish frontend, which tokenizes through the POSIX tokenizer and validates).
fn read_redirect_op(
    input: &str,
    i: usize,
    dialect: ShellDialect,
) -> Result<(RedirectKind, usize), ParseError> {
    let bytes = input.as_bytes();
    match bytes[i] {
        b'<' => {
            let after_lt = skip_line_continuations(input, i + 1)?;
            if bytes.get(after_lt) == Some(&b'<') {
                let after_second = skip_line_continuations(input, after_lt + 1)?;
                if bytes.get(after_second) == Some(&b'<') {
                    if !dialect.supports_bash_extensions() {
                        return Err(ParseError::new(
                            format!("here-strings are not supported in {dialect}"),
                            Some(i),
                        ));
                    }
                    Ok((RedirectKind::HereString, after_second + 1))
                } else if bytes.get(after_second) == Some(&b'-') {
                    Ok((RedirectKind::HereDocStrip, after_second + 1))
                } else {
                    Ok((RedirectKind::HereDoc, after_lt + 1))
                }
            } else if bytes.get(after_lt) == Some(&b'>') {
                if !dialect.is_posix_compatible() {
                    return Err(ParseError::new(
                        format!("`<>` read-write redirections are not supported in {dialect}"),
                        Some(i),
                    ));
                }
                Ok((RedirectKind::ReadWrite, after_lt + 1))
            } else if bytes.get(after_lt) == Some(&b'&') {
                Ok((RedirectKind::DupIn, after_lt + 1))
            } else {
                Ok((RedirectKind::Stdin, i + 1))
            }
        }
        b'>' => {
            let after_gt = skip_line_continuations(input, i + 1)?;
            if bytes.get(after_gt) == Some(&b'>') {
                Ok((RedirectKind::StdoutAppend, after_gt + 1))
            } else if bytes.get(after_gt) == Some(&b'|') {
                if !dialect.is_posix_compatible() {
                    return Err(ParseError::new(
                        format!("`>|` clobber redirections are not supported in {dialect}"),
                        Some(i),
                    ));
                }
                Ok((RedirectKind::StdoutClobber, after_gt + 1))
            } else if bytes.get(after_gt) == Some(&b'&') {
                Ok((RedirectKind::DupOut, after_gt + 1))
            } else {
                Ok((RedirectKind::StdoutTruncate, i + 1))
            }
        }
        _ => Err(ParseError::new("expected redirect operator", Some(i))),
    }
}

// Read a structured shell word (literals, quotes, variables, substitutions).
// Returns the word, next byte offset, whether the word is lexically bare, and
// whether it has a lexically raw/unquoted `NAME=` assignment prefix.
fn read_word(
    input: &str,
    i: usize,
    dialect: ShellDialect,
    in_double_quotes: bool,
    strict_semicolons: bool,
) -> Result<(IrWord, usize, bool, bool), ParseError> {
    let mut map = WordSourceMap::disabled();
    read_word_mapped(
        input,
        i,
        dialect,
        in_double_quotes,
        &mut map,
        strict_semicolons,
    )
}

fn read_word_mapped(
    input: &str,
    mut i: usize,
    dialect: ShellDialect,
    in_double_quotes: bool,
    map: &mut WordSourceMap,
    strict_semicolons: bool,
) -> Result<(IrWord, usize, bool, bool), ParseError> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut bare = true;
    let mut env_assignment = false;
    // True while every character seen so far is raw/unquoted literal text, so
    // the first raw `=` can split a `NAME=VALUE` prefix.
    let mut raw_prefix = true;

    while i < bytes.len() {
        charge_parse_work(1)?;
        let b = bytes[i];
        // Process substitution is inert inside double quotes, including inside a
        // double-quoted `${...}` modifier; command substitution remains active.
        let process_sub_paren = if matches!(b, b'<' | b'>')
            && dialect.supports_bash_extensions()
            && !in_double_quotes
        {
            let paren = skip_line_continuations(input, i + 1)?;
            (bytes.get(paren) == Some(&b'(')).then_some(paren)
        } else {
            None
        };
        match b {
            b'\0' => return Err(ParseError::new("NUL byte is not allowed", Some(i))),
            b'<' | b'>' => {
                let Some(paren) = process_sub_paren else {
                    break;
                };
                bare = false;
                raw_prefix = false;
                flush_lit(&mut lit, &mut parts);
                let is_output = b == b'>';
                let (inner, next_i) = read_paren_sub(input, paren + 1, dialect, strict_semicolons)?;
                let sub_prog = parse_script_inner(inner, dialect, strict_semicolons)
                    .map_err(|e| rebase_parse_error(input, e, paren + 1))?;
                parts.push(IrWordPart::ProcessSub {
                    is_output,
                    program: Box::new(sub_prog),
                });
                i = next_i;
            }
            b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' => break,
            b'\'' if in_double_quotes => {
                bare = false;
                raw_prefix = false;
                lit.push('\'');
                map.record_char('\'', i, i + 1);
                i += 1;
            }
            b'"' if in_double_quotes => {
                bare = false;
                raw_prefix = false;
                lit.push('"');
                map.record_char('"', i, i + 1);
                i += 1;
            }
            b'\'' => {
                bare = false;
                raw_prefix = false;
                flush_lit(&mut lit, &mut parts);
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    charge_parse_work(1)?;
                    if bytes[i] == b'\0' {
                        return Err(ParseError::new("NUL byte is not allowed", Some(i)));
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(ParseError::new(
                        "unterminated single-quoted string",
                        Some(start),
                    ));
                }
                let quoted = input[start..i].to_string();
                map.record_verbatim(&quoted, start);
                parts.push(IrWordPart::SingleQuoted(quoted));
                i += 1;
            }
            b'"' => {
                bare = false;
                raw_prefix = false;
                flush_lit(&mut lit, &mut parts);
                let (dq_parts, next_i) =
                    read_double_quoted(input, i + 1, dialect, map, strict_semicolons)?;
                parts.push(IrWordPart::DoubleQuoted(dq_parts));
                i = next_i;
            }
            b'$' => {
                bare = false;
                raw_prefix = false;
                flush_lit(&mut lit, &mut parts);
                let (part, next_i) =
                    read_dollar(input, i, dialect, in_double_quotes, map, strict_semicolons)?;
                parts.push(part);
                i = next_i;
            }
            b'`' => {
                bare = false;
                raw_prefix = false;
                flush_lit(&mut lit, &mut parts);
                let (part, next_i) = read_backtick(input, i + 1, dialect, strict_semicolons)?;
                parts.push(part);
                i = next_i;
            }
            b'\\' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                bare = false;
                raw_prefix = false;
                let escape_start = i;
                i += 1;
                if i >= bytes.len() {
                    return Err(ParseError::new("trailing backslash", Some(i)));
                }
                let ch = input[i..].chars().next().unwrap();
                let ch_end = i + ch.len_utf8();
                map.record_char(ch, escape_start, ch_end);
                if ch == '-' && parts.is_empty() && lit.is_empty() {
                    // Preserve the lexical quoting of an escaped leading dash so
                    // redirect lowering can distinguish `>&\-report` from `>&-report`.
                    parts.push(IrWordPart::SingleQuoted("-".to_string()));
                } else {
                    lit.push(ch);
                }
                i = ch_end;
            }
            _ => {
                let ch = input[i..].chars().next().unwrap();
                if raw_prefix && ch == '=' {
                    if is_valid_env_key(&lit) {
                        env_assignment = true;
                    }
                    raw_prefix = false;
                }
                lit.push(ch);
                map.record_char(ch, i, i + ch.len_utf8());
                i += ch.len_utf8();
            }
        }
    }

    flush_lit(&mut lit, &mut parts);
    Ok((IrWord { parts }, i, bare, env_assignment))
}

// Flush accumulated literal characters into `parts` if non-empty.
fn flush_lit(lit: &mut String, parts: &mut Vec<IrWordPart>) {
    if !lit.is_empty() {
        parts.push(IrWordPart::Literal(std::mem::take(lit)));
    }
}

// Return the byte immediately before `pos`, skipping backslash-newline
// continuations backward.
fn previous_significant_byte(input: &str, pos: usize) -> Result<Option<(usize, u8)>, ParseError> {
    let bytes = input.as_bytes();
    let mut p = pos;
    while p >= 2 && bytes[p - 2] == b'\\' && bytes[p - 1] == b'\n' {
        charge_parse_work(1)?;
        p -= 2;
    }
    if p == 0 {
        Ok(None)
    } else {
        Ok(Some((p - 1, bytes[p - 1])))
    }
}

// Return true when the `(` at `j` opens an arithmetic expansion/command, so
// `<<` inside it is a shift operator rather than a here-document redirection.
fn paren_opens_arithmetic(
    input: &str,
    j: usize,
    dialect: ShellDialect,
) -> Result<bool, ParseError> {
    let bytes = input.as_bytes();
    let next = skip_line_continuations(input, j + 1)?;
    let next_is_paren = bytes.get(next) == Some(&b'(');
    match previous_significant_byte(input, j)? {
        Some((_, b'$')) if next_is_paren => Ok(true),
        Some((prev_index, b'(')) => {
            if matches!(
                previous_significant_byte(input, prev_index)?,
                Some((_, b'$'))
            ) {
                Ok(true)
            } else {
                Ok(dialect.supports_arithmetic_commands())
            }
        }
        _ if next_is_paren => Ok(dialect.supports_arithmetic_commands()),
        _ => Ok(false),
    }
}

// Scan a double-quoted context inside a `(...)` substitution and return the
// offset just past its closing quote. Nested command/braced substitutions and
// backticks are scanned in their own contexts so quotes and parentheses inside
// them do not terminate the enclosing quote or substitution.
fn scan_double_quoted_in_sub(
    input: &str,
    mut i: usize,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<usize, ParseError> {
    let start = i;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        charge_parse_work(1)?;
        match bytes[i] {
            b'"' => return Ok(i + 1),
            b'\\' => {
                i += 1;
                if i < bytes.len() {
                    charge_parse_work(1)?;
                    i += 1;
                }
            }
            b'$' => {
                let look = skip_line_continuations(input, i + 1)?;
                match bytes.get(look).copied() {
                    Some(b'(') => {
                        let (_, next_i) =
                            read_paren_sub(input, look + 1, dialect, strict_semicolons)?;
                        i = next_i;
                    }
                    Some(b'{') => {
                        let (next_i, closed) =
                            scan_braced_param(input, look + 1, true, dialect, strict_semicolons)?;
                        if !closed {
                            return Err(ParseError::new("unterminated `${...}`", Some(i)));
                        }
                        i = next_i;
                    }
                    _ => i = look,
                }
            }
            b'`' => {
                i = skip_backtick(input, i + 1)?;
            }
            _ => i += 1,
        }
    }
    Err(ParseError::new(
        "unterminated double-quoted string",
        Some(start),
    ))
}

// Read balanced `(...)` content for command or process substitution.
// Unquoted `#` at the start of a word begins a comment in POSIX-compatible
// shells, so parentheses inside comments must not affect nesting or terminate
// the substitution. Quotes, escapes, line continuations, nested parentheses,
// nested command/braced substitutions (including inside double quotes), and
// here-document bodies keep their lexical meaning: `#` inside an open parameter
// expansion is literal modifier text rather than a comment delimiter, and
// here-document body lines up to the delimiter are skipped for paren balancing.
fn read_paren_sub(
    input: &str,
    start: usize,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<(&str, usize), ParseError> {
    let _scope = enter_parse_scope()?;
    let bytes = input.as_bytes();
    let comments_allowed = dialect.is_posix_compatible();
    let mut depth = 1usize;
    let mut j = start;
    let mut at_word_start = true;
    // For each open `(`, whether it is part of a word (`$(`, `$((`, `<(`,
    // `>(`) rather than a grouping/subshell delimiter, the enclosing
    // parameter-expansion brace depth, and the enclosing arithmetic context to
    // restore when it closes. Closing a word-part paren leaves the scanner
    // inside that word, so an adjacent `#` is literal.
    let mut paren_frames: Vec<(bool, usize, bool)> = Vec::new();
    // Number of open `${...}` expansions in the current shell context. A
    // nested word-part substitution starts a fresh context where comments are
    // recognized independently of the enclosing modifier.
    let mut param_braces = 0usize;
    let mut in_arithmetic = false;
    // Here-document bodies queued on the current logical line, skipped in
    // order after its newline so their literal text cannot affect paren depth.
    // Each open parenthesis/substitution context keeps its own queue so a
    // newline inside a nested substitution cannot drain an enclosing queue.
    let mut heredoc_frames: Vec<Vec<(String, bool, bool)>> = vec![Vec::new()];
    while j < bytes.len() && depth > 0 {
        charge_parse_work(1)?;
        match bytes[j] {
            b'$' => {
                let look = skip_line_continuations(input, j + 1)?;
                if bytes.get(look) == Some(&b'{') {
                    param_braces += 1;
                    at_word_start = false;
                    j = look;
                } else if bytes.get(look) == Some(&b'\'') {
                    let mut k = look + 1;
                    while k < bytes.len() && bytes[k] != b'\'' {
                        charge_parse_work(1)?;
                        if bytes[k] == b'\\' {
                            k += 1;
                        }
                        k += 1;
                    }
                    if k >= bytes.len() {
                        return Err(ParseError::new("unterminated `$'...'` string", Some(j)));
                    }
                    j = k;
                    at_word_start = false;
                } else {
                    at_word_start = false;
                }
            }
            b'{' if param_braces > 0 => {
                param_braces += 1;
                at_word_start = false;
            }
            b'}' if param_braces > 0 => {
                param_braces -= 1;
                at_word_start = false;
            }
            b'<' if param_braces == 0 && !in_arithmetic => {
                let after_lt = skip_line_continuations(input, j + 1)?;
                if bytes.get(after_lt) == Some(&b'<') {
                    let after_second = skip_line_continuations(input, after_lt + 1)?;
                    match bytes.get(after_second).copied() {
                        Some(b'<') => {
                            // A here-string operator is not a here-document;
                            // consume all three angle brackets so the inner pair
                            // is not misread as one.
                            at_word_start = true;
                            j = after_second;
                        }
                        Some(b'-') => {
                            let (delim, strip_tabs, expand, after_delim) = parse_heredoc_delimiter(
                                input,
                                after_second + 1,
                                RedirectKind::HereDocStrip,
                                dialect,
                                strict_semicolons,
                            )?;
                            if let Some(frame) = heredoc_frames.last_mut() {
                                frame.push((delim, strip_tabs, expand));
                            }
                            at_word_start = false;
                            j = after_delim - 1;
                        }
                        _ => {
                            let (delim, strip_tabs, expand, after_delim) = parse_heredoc_delimiter(
                                input,
                                after_lt + 1,
                                RedirectKind::HereDoc,
                                dialect,
                                strict_semicolons,
                            )?;
                            if let Some(frame) = heredoc_frames.last_mut() {
                                frame.push((delim, strip_tabs, expand));
                            }
                            at_word_start = false;
                            j = after_delim - 1;
                        }
                    }
                } else {
                    at_word_start = true;
                }
            }
            b'(' => {
                let mut scan = j;
                let word_part = loop {
                    while scan >= 2 && bytes[scan - 2] == b'\\' && bytes[scan - 1] == b'\n' {
                        charge_parse_work(1)?;
                        scan -= 2;
                    }
                    if scan == 0 {
                        break false;
                    }
                    match bytes[scan - 1] {
                        b'$' | b'<' | b'>' => break true,
                        b'(' => {
                            charge_parse_work(1)?;
                            scan -= 1;
                        }
                        _ => break false,
                    }
                };
                if param_braces > 0 && !word_part {
                    // Plain parentheses inside a parameter-expansion modifier
                    // are literal text, not shell grouping delimiters.
                    at_word_start = false;
                } else {
                    paren_frames.push((word_part, param_braces, in_arithmetic));
                    if word_part {
                        param_braces = 0;
                    }
                    if !in_arithmetic {
                        in_arithmetic = paren_opens_arithmetic(input, j, dialect)?;
                    }
                    depth += 1;
                    heredoc_frames.push(Vec::new());
                    at_word_start = true;
                }
            }
            b')' if param_braces > 0 => {
                // A `)` inside an open `${...}` modifier is literal text.
                at_word_start = false;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    if let Some(popped) = heredoc_frames.pop() {
                        if !popped.is_empty() {
                            for entry in popped {
                                charge_parse_work(1)?;
                                if let Some(parent) = heredoc_frames.last_mut() {
                                    parent.push(entry);
                                }
                            }
                        }
                    }
                }
                let (word_part, outer_param_braces, outer_arithmetic) =
                    paren_frames.pop().unwrap_or((false, 0, false));
                param_braces = outer_param_braces;
                in_arithmetic = outer_arithmetic;
                at_word_start = !word_part;
            }
            b'#' if comments_allowed && at_word_start && param_braces == 0 => {
                while j < bytes.len() && bytes[j] != b'\n' {
                    charge_parse_work(1)?;
                    j += 1;
                }
                at_word_start = true;
                // Leave the terminating newline unconsumed so the main
                // newline transition drains any pending here-documents.
                continue;
            }
            b'\'' => {
                at_word_start = false;
                j += 1;
                while j < bytes.len() && bytes[j] != b'\'' {
                    charge_parse_work(1)?;
                    j += 1;
                }
            }
            b'"' => {
                at_word_start = false;
                j = scan_double_quoted_in_sub(input, j + 1, dialect, strict_semicolons)?;
                continue;
            }
            b'`' => {
                at_word_start = false;
                j = skip_backtick(input, j + 1)?;
                continue;
            }
            b'\n' => {
                at_word_start = true;
                let has_pending = heredoc_frames.last().is_some_and(|frame| !frame.is_empty());
                if has_pending {
                    let drained = heredoc_frames
                        .last_mut()
                        .map(std::mem::take)
                        .unwrap_or_default();
                    let mut next = j + 1;
                    for (delim, strip_tabs, expand) in drained {
                        next = skip_heredoc_body(input, next, &delim, strip_tabs, expand)?;
                    }
                    j = next;
                    continue;
                }
            }
            b'\\' => {
                if bytes.get(j + 1) == Some(&b'\n') {
                    // A line continuation is removed before tokenization and
                    // leaves the current word-boundary state unchanged.
                    j += 1;
                } else {
                    at_word_start = false;
                    j += 1;
                }
            }
            b' ' | b'\t' | b';' | b'&' | b'|' | b'<' | b'>' => {
                at_word_start = true;
            }
            _ => at_word_start = false,
        }
        j += 1;
    }
    if depth != 0 {
        return Err(ParseError::new(
            "unterminated `(...)` substitution",
            Some(start),
        ));
    }
    Ok((&input[start..j - 1], j))
}

// Read a double-quoted string, preserving embedded variables and substitutions.
fn read_double_quoted(
    input: &str,
    mut i: usize,
    dialect: ShellDialect,
    map: &mut WordSourceMap,
    strict_semicolons: bool,
) -> Result<(Vec<IrWordPart>, usize), ParseError> {
    let bytes = input.as_bytes();
    let start = i;
    let mut parts = Vec::new();
    let mut lit = String::new();

    while i < bytes.len() && bytes[i] != b'"' {
        charge_parse_work(1)?;
        match bytes[i] {
            b'\0' => return Err(ParseError::new("NUL byte is not allowed", Some(i))),
            b'$' => {
                flush_lit(&mut lit, &mut parts);
                let (part, next_i) = read_dollar(input, i, dialect, true, map, strict_semicolons)?;
                parts.push(part);
                i = next_i;
            }
            b'`' => {
                flush_lit(&mut lit, &mut parts);
                let (part, next_i) = read_backtick(input, i + 1, dialect, strict_semicolons)?;
                parts.push(part);
                i = next_i;
            }
            b'\\' => {
                let escape_start = i;
                i += 1;
                if i >= bytes.len() {
                    return Err(ParseError::new(
                        "unterminated escape in double quotes",
                        Some(i),
                    ));
                }
                if bytes[i] == b'\n' {
                    i += 1;
                    continue;
                }
                let ch = input[i..].chars().next().unwrap();
                let ch_start = i;
                let ch_end = i + ch.len_utf8();
                if !matches!(ch, '"' | '\\' | '$' | '`' | '\n') {
                    lit.push('\\');
                    map.record_char('\\', escape_start, escape_start + 1);
                    map.record_char(ch, ch_start, ch_end);
                } else {
                    map.record_char(ch, escape_start, ch_end);
                }
                lit.push(ch);
                i = ch_end;
            }
            _ => {
                let ch = input[i..].chars().next().unwrap();
                lit.push(ch);
                map.record_char(ch, i, i + ch.len_utf8());
                i += ch.len_utf8();
            }
        }
    }

    if i >= bytes.len() {
        return Err(ParseError::new(
            "unterminated double-quoted string",
            Some(start),
        ));
    }
    flush_lit(&mut lit, &mut parts);
    Ok((parts, i + 1))
}

fn decode_ansi_c(raw: &str) -> Result<String, ParseError> {
    let mut map = WordSourceMap::disabled();
    decode_ansi_c_mapped(raw, 0, &mut map)
}

fn emit_ansi_char(
    out: &mut String,
    map: &mut WordSourceMap,
    raw_base: usize,
    ch: char,
    raw_start: usize,
    raw_end: usize,
) {
    out.push(ch);
    map.record_char(ch, raw_base + raw_start, raw_base + raw_end);
}

fn decode_ansi_c_mapped(
    raw: &str,
    raw_base: usize,
    map: &mut WordSourceMap,
) -> Result<String, ParseError> {
    let mut out = String::new();
    let mut i = 0usize;
    while i < raw.len() {
        let ch = raw[i..].chars().next().unwrap();
        let ch_end = i + ch.len_utf8();
        if ch != '\\' {
            emit_ansi_char(&mut out, map, raw_base, ch, i, ch_end);
            i = ch_end;
            continue;
        }
        let escape_start = i;
        i = ch_end;
        if i >= raw.len() {
            emit_ansi_char(&mut out, map, raw_base, '\\', escape_start, i);
            break;
        }
        let escaped_start = i;
        let escaped = raw[i..].chars().next().unwrap();
        let escaped_end = i + escaped.len_utf8();
        i = escaped_end;
        match escaped {
            'a' => emit_ansi_char(&mut out, map, raw_base, '\u{07}', escape_start, escaped_end),
            'b' => emit_ansi_char(&mut out, map, raw_base, '\u{08}', escape_start, escaped_end),
            'e' | 'E' => {
                emit_ansi_char(&mut out, map, raw_base, '\u{1b}', escape_start, escaped_end)
            }
            'f' => emit_ansi_char(&mut out, map, raw_base, '\u{0c}', escape_start, escaped_end),
            'n' => emit_ansi_char(&mut out, map, raw_base, '\n', escape_start, escaped_end),
            'r' => emit_ansi_char(&mut out, map, raw_base, '\r', escape_start, escaped_end),
            't' => emit_ansi_char(&mut out, map, raw_base, '\t', escape_start, escaped_end),
            'v' => emit_ansi_char(&mut out, map, raw_base, '\u{0b}', escape_start, escaped_end),
            '\\' => emit_ansi_char(&mut out, map, raw_base, '\\', escape_start, escaped_end),
            '\'' => emit_ansi_char(&mut out, map, raw_base, '\'', escape_start, escaped_end),
            '"' => emit_ansi_char(&mut out, map, raw_base, '"', escape_start, escaped_end),
            '?' => emit_ansi_char(&mut out, map, raw_base, '?', escape_start, escaped_end),
            '\n' => {}
            'c' => {
                let Some(control) = raw[i..].chars().next() else {
                    emit_ansi_char(
                        &mut out,
                        map,
                        raw_base,
                        '\\',
                        escape_start,
                        escape_start + 1,
                    );
                    emit_ansi_char(&mut out, map, raw_base, 'c', escaped_start, escaped_end);
                    break;
                };
                i += control.len_utf8();
                // Bash consumes an escaped backslash so `\c\\` uses the
                // decoded `\\` as its control operand rather than leaving a
                // literal backslash behind.
                if control == '\\' && raw[i..].starts_with('\\') {
                    i += 1;
                }
                if !control.is_ascii() {
                    return Err(ParseError::new(
                        "non-ASCII ANSI-C byte escape is not supported",
                        None,
                    ));
                }
                // Bash maps `\cX` to the low five bits of `X` (so `\c@` is NUL
                // and `\cA` is 0x01), with `\c?` mapping to DEL.
                let value = if control == '?' {
                    0x7f
                } else {
                    (control as u8) & 0x1f
                };
                if value == 0 {
                    break;
                }
                emit_ansi_char(&mut out, map, raw_base, char::from(value), escape_start, i);
            }
            'x' => {
                if raw[i..].starts_with('{') {
                    i += 1;
                    let mut value = 0u32;
                    let mut digits = 0usize;
                    while digits < 6 {
                        let Some(digit_ch) = raw[i..].chars().next() else {
                            break;
                        };
                        let Some(digit) = digit_ch.to_digit(16) else {
                            break;
                        };
                        i += digit_ch.len_utf8();
                        value = value * 16 + digit;
                        digits += 1;
                    }
                    if digits == 0 {
                        return Err(ParseError::new(
                            "invalid ANSI-C braced hexadecimal escape",
                            None,
                        ));
                    }
                    if !raw[i..].starts_with('}') {
                        return Err(ParseError::new(
                            "invalid ANSI-C braced hexadecimal escape",
                            None,
                        ));
                    }
                    i += 1;
                    // Braced hex escapes are bytes in Bash, so keep only the low
                    // eight bits and apply the same byte policy as `\xHH`.
                    let byte = (value & 0xff) as u8;
                    if byte == 0 {
                        break;
                    }
                    if byte <= 0x7f {
                        emit_ansi_char(&mut out, map, raw_base, char::from(byte), escape_start, i);
                    } else {
                        return Err(ParseError::new(
                            "non-ASCII ANSI-C byte escape is not supported",
                            None,
                        ));
                    }
                } else {
                    let mut value = 0u32;
                    let mut digits = 0;
                    while digits < 2 {
                        let Some(digit_ch) = raw[i..].chars().next() else {
                            break;
                        };
                        let Some(digit) = digit_ch.to_digit(16) else {
                            break;
                        };
                        i += digit_ch.len_utf8();
                        value = value * 16 + digit;
                        digits += 1;
                    }
                    if digits == 0 {
                        emit_ansi_char(
                            &mut out,
                            map,
                            raw_base,
                            '\\',
                            escape_start,
                            escape_start + 1,
                        );
                        emit_ansi_char(&mut out, map, raw_base, 'x', escaped_start, escaped_end);
                    } else if value == 0 {
                        break;
                    } else if value <= 0x7f {
                        emit_ansi_char(
                            &mut out,
                            map,
                            raw_base,
                            char::from_u32(value).unwrap(),
                            escape_start,
                            i,
                        );
                    } else {
                        return Err(ParseError::new(
                            "non-ASCII ANSI-C byte escape is not supported",
                            None,
                        ));
                    }
                }
            }
            'u' | 'U' => {
                let max_digits = if escaped == 'u' { 4 } else { 8 };
                let mut value = 0u32;
                let mut digits = 0;
                while digits < max_digits {
                    let Some(digit_ch) = raw[i..].chars().next() else {
                        break;
                    };
                    let Some(digit) = digit_ch.to_digit(16) else {
                        break;
                    };
                    i += digit_ch.len_utf8();
                    value = value * 16 + digit;
                    digits += 1;
                }
                if digits == 0 {
                    emit_ansi_char(
                        &mut out,
                        map,
                        raw_base,
                        '\\',
                        escape_start,
                        escape_start + 1,
                    );
                    emit_ansi_char(&mut out, map, raw_base, escaped, escaped_start, escaped_end);
                    continue;
                }
                if value == 0 {
                    break;
                }
                if let Some(ch) = char::from_u32(value) {
                    emit_ansi_char(&mut out, map, raw_base, ch, escape_start, i);
                } else {
                    return Err(ParseError::new("invalid ANSI-C Unicode escape", None));
                }
            }
            '0'..='7' => {
                let mut value = escaped.to_digit(8).unwrap();
                let mut digits = 1;
                while digits < 3 {
                    let Some(digit_ch) = raw[i..].chars().next() else {
                        break;
                    };
                    let Some(digit) = digit_ch.to_digit(8) else {
                        break;
                    };
                    i += digit_ch.len_utf8();
                    value = value * 8 + digit;
                    digits += 1;
                }
                if value == 0 {
                    break;
                } else if value <= 0x7f {
                    emit_ansi_char(
                        &mut out,
                        map,
                        raw_base,
                        char::from_u32(value).unwrap(),
                        escape_start,
                        i,
                    );
                } else {
                    return Err(ParseError::new(
                        "non-ASCII ANSI-C byte escape is not supported",
                        None,
                    ));
                }
            }
            other => {
                emit_ansi_char(
                    &mut out,
                    map,
                    raw_base,
                    '\\',
                    escape_start,
                    escape_start + 1,
                );
                emit_ansi_char(&mut out, map, raw_base, other, escaped_start, escaped_end);
            }
        }
    }
    Ok(out)
}

fn skip_line_continuations(input: &str, mut index: usize) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    while bytes.get(index) == Some(&b'\\') && bytes.get(index + 1) == Some(&b'\n') {
        charge_parse_work(1)?;
        index += 2;
    }
    Ok(index)
}

// Skip logical horizontal whitespace: spaces, tabs, and backslash-newline
// continuations in any combination.
fn skip_horizontal_whitespace(input: &str, mut index: usize) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    loop {
        match bytes.get(index) {
            Some(b' ' | b'\t') => {
                charge_parse_work(1)?;
                index += 1;
            }
            Some(b'\\') if bytes.get(index + 1) == Some(&b'\n') => {
                charge_parse_work(1)?;
                index += 2;
            }
            _ => return Ok(index),
        }
    }
}

// Parse a `$`-prefixed construct (`$VAR`, `${...}`, `$(...)`, `$((...))`,
// `$'...'`, and Bash/Zsh `$"..."` locale-translated double quotes).
fn read_dollar(
    input: &str,
    i: usize,
    dialect: ShellDialect,
    in_double_quotes: bool,
    map: &mut WordSourceMap,
    strict_semicolons: bool,
) -> Result<(IrWordPart, usize), ParseError> {
    let bytes = input.as_bytes();
    let look = skip_line_continuations(input, i + 1)?;
    let next = bytes.get(look).copied();
    match next {
        Some(b'\'') if !in_double_quotes => {
            let start = look + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'\'' {
                charge_parse_work(1)?;
                if bytes[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j >= bytes.len() {
                return Err(ParseError::new("unterminated `$'...'` string", Some(i)));
            }
            let decoded = decode_ansi_c_mapped(&input[start..j], start, map)?;
            Ok((IrWordPart::AnsiCQuoted(decoded), j + 1))
        }
        Some(b'"') if !in_double_quotes && dialect.supports_bash_extensions() => {
            let (parts, next_i) =
                read_double_quoted(input, look + 1, dialect, map, strict_semicolons)?;
            Ok((IrWordPart::DoubleQuoted(parts), next_i))
        }
        Some(b'(') => {
            let third = skip_line_continuations(input, look + 1)?;
            if bytes.get(third) == Some(&b'(') {
                let (expr, next_i) = read_arith_cmd(input, third + 1)?;
                if expr.contains("${") {
                    return Err(ParseError::new(
                        "dynamic arithmetic expansion is not supported",
                        Some(i),
                    ));
                }
                return Ok((IrWordPart::Arithmetic(expr), next_i));
            }
            let (inner, next_i) = read_paren_sub(input, look + 1, dialect, strict_semicolons)?;
            let sub_prog = parse_script_inner(inner, dialect, strict_semicolons)
                .map_err(|e| rebase_parse_error(input, e, look + 1))?;
            Ok((IrWordPart::CommandSub(Box::new(sub_prog)), next_i))
        }
        Some(b'{') => {
            let start = look + 1;
            let (j, closed) =
                scan_braced_param(input, start, in_double_quotes, dialect, strict_semicolons)?;
            if !closed {
                return Err(ParseError::new("unterminated `${...}`", Some(i)));
            }
            let body = &input[start..j - 1];
            let (name, modifier, suffix) = parse_braced_var(
                input,
                body,
                dialect,
                start,
                in_double_quotes,
                strict_semicolons,
            )?;
            Ok((
                IrWordPart::Variable(VarExpansion {
                    name,
                    braced: true,
                    modifier,
                    suffix,
                }),
                j,
            ))
        }
        Some(c)
            if matches!(
                c,
                b'?' | b'#' | b'@' | b'*' | b'$' | b'!' | b'-' | b'0'..=b'9'
            ) =>
        {
            Ok((
                IrWordPart::Variable(VarExpansion {
                    name: (c as char).to_string(),
                    braced: false,
                    modifier: None,
                    suffix: None,
                }),
                look + 1,
            ))
        }
        Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
            let mut name = String::new();
            name.push(c as char);
            let mut j = look + 1;
            loop {
                let next = skip_line_continuations(input, j)?;
                match bytes.get(next) {
                    Some(&ch) if ch.is_ascii_alphanumeric() || ch == b'_' => {
                        charge_parse_work(1)?;
                        name.push(ch as char);
                        j = next + 1;
                    }
                    _ => break,
                }
            }
            Ok((
                IrWordPart::Variable(VarExpansion {
                    name,
                    braced: false,
                    modifier: None,
                    suffix: None,
                }),
                j,
            ))
        }
        _ => {
            map.record_char('$', i, i + 1);
            Ok((IrWordPart::Literal("$".to_string()), i + 1))
        }
    }
}

// Parse the variable name and optional modifier inside `${...}`.
fn parse_braced_var(
    input: &str,
    body: &str,
    dialect: ShellDialect,
    body_offset: usize,
    in_double_quotes: bool,
    strict_semicolons: bool,
) -> Result<(String, Option<VarModifier>, Option<String>), ParseError> {
    if body.is_empty() {
        return Err(ParseError::new("empty `${}` expansion", None));
    }
    let first = body.chars().next().unwrap();
    let bytes = body.as_bytes();
    let (name, name_end) = if first.is_ascii_alphabetic() || first == '_' {
        let mut name = String::new();
        let mut i = 0;
        loop {
            let char_index = skip_line_continuations(body, i)?;
            match bytes.get(char_index) {
                Some(&ch) if ch.is_ascii_alphanumeric() || ch == b'_' => {
                    name.push(ch as char);
                    i = char_index + 1;
                }
                _ => break,
            }
        }
        (name, i)
    } else if first.is_ascii_digit() {
        let mut name = String::new();
        let mut i = 0;
        loop {
            let char_index = skip_line_continuations(body, i)?;
            match bytes.get(char_index) {
                Some(&ch) if ch.is_ascii_digit() => {
                    name.push(ch as char);
                    i = char_index + 1;
                }
                _ => break,
            }
        }
        (name, i)
    } else if matches!(first, '@' | '*' | '#' | '?' | '$' | '!' | '-') {
        (first.to_string(), first.len_utf8())
    } else {
        (String::new(), 0)
    };
    let after_name_index = if name_end > 0 {
        skip_line_continuations(body, name_end)?
    } else {
        name_end
    };
    if name_end > 0 && after_name_index <= body.len() {
        let after_name = &body[after_name_index..];
        for (op, ctor) in [
            (
                ":-",
                VarModifier::Default as fn(Vec<IrWordPart>) -> VarModifier,
            ),
            (
                ":=",
                VarModifier::Assign as fn(Vec<IrWordPart>) -> VarModifier,
            ),
            (
                ":?",
                VarModifier::Error as fn(Vec<IrWordPart>) -> VarModifier,
            ),
            (":+", VarModifier::Alt as fn(Vec<IrWordPart>) -> VarModifier),
            (
                "-",
                VarModifier::Default as fn(Vec<IrWordPart>) -> VarModifier,
            ),
            (
                "=",
                VarModifier::Assign as fn(Vec<IrWordPart>) -> VarModifier,
            ),
            (
                "?",
                VarModifier::Error as fn(Vec<IrWordPart>) -> VarModifier,
            ),
            ("+", VarModifier::Alt as fn(Vec<IrWordPart>) -> VarModifier),
        ] {
            if let Some(rest) = after_name.strip_prefix(op) {
                let parts = parse_modifier_parts(
                    input,
                    rest,
                    dialect,
                    body_offset + after_name_index + op.len(),
                    in_double_quotes,
                    strict_semicolons,
                )?;
                return Ok((name, Some(ctor(parts)), None));
            }
        }
    }
    let tail = if name_end > 0 {
        &body[after_name_index..]
    } else {
        ""
    };
    let plain_name = name_end > 0
        && !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if plain_name
        && tail.as_bytes().first().is_some_and(|byte| {
            matches!(byte, b'/' | b'#' | b'%' | b'^' | b',' | b'@' | b':' | b'[')
        })
    {
        // Braced pattern/transform operators retain their raw suffix while the
        // parameter name stays structured for variable evidence. Rendering
        // keeps the enclosing `${...}` so embedded `/` bytes cannot be
        // mistaken for literal host/path separators.
        let mut escaped = false;
        for ch in tail.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if matches!(ch, ';' | '|' | '&' | '(' | ')' | '{' | '}') {
                return Err(ParseError::new(
                    "unsupported parameter expansion syntax",
                    None,
                ));
            }
        }
        return Ok((name, None, Some(tail.to_string())));
    }
    let fallback = if name_end > 0 {
        let mut joined = String::with_capacity(body.len());
        joined.push_str(&name);
        joined.push_str(tail);
        joined
    } else {
        body.to_string()
    };
    if fallback == "$" {
        return Ok((fallback, None, None));
    }
    if fallback.contains('$') || fallback.contains('`') {
        return Err(ParseError::new(
            "unsupported dynamic parameter expansion",
            None,
        ));
    }
    if fallback
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '(' | ')' | '{' | '}'))
    {
        return Err(ParseError::new(
            "unsupported parameter expansion syntax",
            None,
        ));
    }
    Ok((fallback, None, None))
}

// Parse a parameter-expansion modifier operand into structured word parts so
// nested variables, quotes, arithmetic, and substitutions remain visible.
fn parse_modifier_parts(
    input: &str,
    value: &str,
    dialect: ShellDialect,
    base_offset: usize,
    in_double_quotes: bool,
    strict_semicolons: bool,
) -> Result<Vec<IrWordPart>, ParseError> {
    let _scope = enter_parse_scope()?;
    let mut parts = Vec::new();
    let mut i = 0;
    while i < value.len() {
        charge_parse_work(1)?;
        let (word, next_i, _, _) =
            read_word(value, i, dialect, in_double_quotes, strict_semicolons).map_err(
                |mut err| {
                    if let Some(span) = err.span {
                        let start = span.start.saturating_add(base_offset).min(input.len());
                        let end = span
                            .end
                            .saturating_add(base_offset)
                            .min(input.len())
                            .max(start);
                        err.span = Some(crate::ir::SourceSpan::from_offsets(input, start, end));
                        err.position = Some(start);
                    } else if let Some(pos) = err.position {
                        err.position = Some(pos.saturating_add(base_offset).min(input.len()));
                    }
                    err
                },
            )?;
        if next_i == i {
            let ch = value[i..].chars().next().unwrap();
            parts.push(IrWordPart::Literal(ch.to_string()));
            i += ch.len_utf8();
        } else {
            parts.extend(word.parts);
            i = next_i;
        }
    }
    Ok(parts)
}

// Find the offset just past a backtick command substitution starting at
// `start`, honoring backslash escapes inside the substitution.
fn skip_backtick(input: &str, start: usize) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    let mut j = start;
    while j < bytes.len() && bytes[j] != b'`' {
        charge_parse_work(1)?;
        if bytes[j] == b'\\' {
            j += 1;
        }
        j += 1;
    }
    if j >= bytes.len() {
        return Err(ParseError::new(
            "unterminated backtick command substitution",
            Some(start),
        ));
    }
    Ok(j + 1)
}

// Read a backtick command substitution `` `...` `` and parse its inner program.
fn read_backtick(
    input: &str,
    start: usize,
    dialect: ShellDialect,
    strict_semicolons: bool,
) -> Result<(IrWordPart, usize), ParseError> {
    let end = skip_backtick(input, start)?;
    let inner = &input[start..end - 1];
    let sub_prog = parse_script_inner(inner, dialect, strict_semicolons)
        .map_err(|e| rebase_parse_error(input, e, start))?;
    Ok((IrWordPart::CommandSub(Box::new(sub_prog)), end))
}

// Fish rejects POSIX-only operators and unsupported Fish `(cmd)` command
// substitution. Scan outside single/double quotes (and comments) so quoted
// literals such as `echo "a && b"` are accepted.
fn fish_reject_unquoted_constructs(input: &str) -> Result<(), ParseError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let (message, len) = if bytes.get(i..i + 2) == Some(b"&&") {
            ("`&&` is not supported in Fish; use `; and` instead", 2)
        } else if bytes.get(i..i + 2) == Some(b"||") {
            ("`||` is not supported in Fish; use `; or` instead", 2)
        } else if bytes.get(i..i + 2) == Some(b"$(") {
            (
                "`$(...)` is not supported in Fish; use `(...)` command substitution",
                2,
            )
        } else if bytes.get(i..i + 2) == Some(b"<<") {
            ("here-documents are not supported in Fish", 2)
        } else if b == b'`' {
            ("backtick command substitution is not supported in Fish", 1)
        } else if b == b'(' {
            (
                "Fish `(cmd)` command substitution is not supported by the static parser",
                1,
            )
        } else {
            i += 1;
            continue;
        };
        return Err(ParseError::with_span(
            message,
            crate::ir::SourceSpan::from_offsets(input, i, i + len),
        ));
    }
    Ok(())
}

/// Frontend parser for the Fish shell dialect (`ShellDialect::Fish`).
///
/// Supports simple commands, pipelines (`|`), `and`/`or`/`;` command lists,
/// redirections (`<`, `>`, `>>`), single/double quotes, and `$VAR` expansions.
/// Rejects POSIX/Bash-only syntax (`&&`, `||`, `$(...)`, backticks, `(( ... ))`,
/// `[[ ... ]]`, here-docs) with actionable diagnostics.
fn parse_fish_script(input: &str) -> Result<IrProgram, ParseError> {
    if input.contains('\0') {
        return Err(ParseError::with_span(
            "NUL byte is not allowed",
            crate::ir::SourceSpan::from_offsets(input, 0, 1),
        ));
    }
    fish_reject_unquoted_constructs(input)?;

    // Reuse the POSIX tokenizer in strict mode for basic words, pipes, `;`, and `<`/`>`/`>>`.
    let mut tokens = tokenize(input, ShellDialect::Sh, false)?;
    // Fish command connectors `and`/`or` can follow a `;` (or newline). Map
    // the pair onto the shared list operators so the following command is
    // lowered as a separate command rather than folded into `and`'s arguments.
    let mut token_index = 0usize;
    while token_index < tokens.len() {
        let connector = match &tokens[token_index] {
            Token::Word { word, .. } => match word_literal(word) {
                Some("and") => Some(Token::AndIf),
                Some("or") => Some(Token::OrIf),
                _ => None,
            },
            _ => None,
        };
        if let Some(connector) = connector {
            if token_index > 0 && matches!(tokens[token_index - 1], Token::Semi { .. }) {
                tokens.remove(token_index - 1);
                tokens[token_index - 1] = connector;
                continue;
            }
        }
        token_index += 1;
    }
    if tokens.iter().any(|token| {
        matches!(
            token,
            Token::Redirect {
                kind: RedirectKind::StdoutClobber | RedirectKind::ReadWrite,
                ..
            }
        )
    }) {
        return Err(ParseError::new(
            "`>|` and `<>` redirections are not supported in fish",
            None,
        ));
    }
    if tokens.is_empty() {
        return Err(ParseError::with_span(
            "empty fish script",
            crate::ir::SourceSpan::from_offsets(input, 0, 0),
        ));
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        dialect: ShellDialect::Sh,
        input,
        strict_semicolons: false,
    };
    let prog = parser.parse_program(&[])?;
    if parser.pos < parser.tokens.len() {
        return Err(ParseError::new(
            format!(
                "unexpected token `{:?}` in fish script",
                parser.tokens[parser.pos]
            ),
            None,
        ));
    }
    if fish_program_has_unsupported_redirect(&prog) {
        return Err(ParseError::new(
            "`>|` and `<>` redirections are not supported in fish",
            None,
        ));
    }
    enforce_syntax_tree_depth(&prog)?;
    Ok(prog)
}

fn fish_redirects_unsupported(redirects: &[IrRedirect]) -> bool {
    redirects.iter().any(|redirect| {
        matches!(
            redirect.kind,
            RedirectKind::StdoutClobber | RedirectKind::ReadWrite
        ) || fish_word_has_unsupported_redirect(&redirect.target)
    })
}

fn fish_word_has_unsupported_redirect(word: &IrWord) -> bool {
    word.parts.iter().any(fish_part_has_unsupported_redirect)
}

fn fish_part_has_unsupported_redirect(part: &IrWordPart) -> bool {
    match part {
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::Arithmetic(_) => false,
        IrWordPart::DoubleQuoted(parts) => parts.iter().any(fish_part_has_unsupported_redirect),
        IrWordPart::Variable(variable) => variable.modifier.as_ref().is_some_and(|modifier| {
            modifier
                .parts()
                .iter()
                .any(fish_part_has_unsupported_redirect)
        }),
        IrWordPart::CommandSub(program) | IrWordPart::ProcessSub { program, .. } => {
            fish_program_has_unsupported_redirect(program)
        }
    }
}

fn fish_program_has_unsupported_redirect(program: &IrProgram) -> bool {
    program
        .statements
        .iter()
        .any(fish_statement_has_unsupported_redirect)
}

fn fish_pipeline_has_unsupported_redirect(pipeline: &IrPipeline) -> bool {
    pipeline.elements.iter().any(|element| match element {
        IrPipelineElement::Command(command) => {
            command
                .env_assignments
                .iter()
                .any(|assignment| fish_word_has_unsupported_redirect(&assignment.value))
                || command
                    .program
                    .as_ref()
                    .is_some_and(fish_word_has_unsupported_redirect)
                || command.args.iter().any(fish_word_has_unsupported_redirect)
                || fish_redirects_unsupported(&command.redirects)
        }
        IrPipelineElement::Compound { stmt, redirects } => {
            fish_statement_has_unsupported_redirect(stmt) || fish_redirects_unsupported(redirects)
        }
    })
}

fn fish_statement_has_unsupported_redirect(stmt: &IrStatement) -> bool {
    match stmt {
        IrStatement::List(list) => {
            fish_pipeline_has_unsupported_redirect(&list.first)
                || list
                    .rest
                    .iter()
                    .any(|(_, pipeline)| fish_pipeline_has_unsupported_redirect(pipeline))
        }
        IrStatement::If(ir_if) => {
            ir_if.branches.iter().any(|(condition, body)| {
                fish_program_has_unsupported_redirect(condition)
                    || fish_program_has_unsupported_redirect(body)
            }) || ir_if
                .else_branch
                .as_ref()
                .is_some_and(fish_program_has_unsupported_redirect)
        }
        IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
            ir_for
                .items
                .as_ref()
                .is_some_and(|items| items.iter().any(fish_word_has_unsupported_redirect))
                || fish_program_has_unsupported_redirect(&ir_for.body)
        }
        IrStatement::ArithmeticFor { body, .. } => fish_program_has_unsupported_redirect(body),
        IrStatement::While(lp) | IrStatement::Until(lp) => {
            fish_program_has_unsupported_redirect(&lp.condition)
                || fish_program_has_unsupported_redirect(&lp.body)
        }
        IrStatement::Repeat(rep) => {
            fish_word_has_unsupported_redirect(&rep.count)
                || fish_program_has_unsupported_redirect(&rep.body)
        }
        IrStatement::Case(ir_case) => {
            fish_word_has_unsupported_redirect(&ir_case.word)
                || ir_case.arms.iter().any(|arm| {
                    arm.patterns.iter().any(fish_word_has_unsupported_redirect)
                        || fish_program_has_unsupported_redirect(&arm.body)
                })
        }
        IrStatement::Function(func) => fish_statement_has_unsupported_redirect(&func.body),
        IrStatement::Coproc { body, .. } => fish_statement_has_unsupported_redirect(body),
        IrStatement::Trap(trap) => {
            fish_redirects_unsupported(&trap.redirects)
                || trap
                    .env_assignments
                    .iter()
                    .any(|assignment| fish_word_has_unsupported_redirect(&assignment.value))
                || match &trap.action {
                    TrapAction::Handler(program) => fish_program_has_unsupported_redirect(program),
                    TrapAction::Dynamic(word) => fish_word_has_unsupported_redirect(word),
                    TrapAction::Reset | TrapAction::Ignore | TrapAction::List => false,
                }
        }
        IrStatement::Arithmetic(_) => false,
        IrStatement::ExtendedTest(words) => words.iter().any(fish_word_has_unsupported_redirect),
        IrStatement::Subshell(program) | IrStatement::BraceGroup(program) => {
            fish_program_has_unsupported_redirect(program)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_script;
    use crate::ir::{
        DynamicKind, IrCommand, IrPipeline, IrPipelineElement, IrProgram, IrRedirect, IrStatement,
        IrWord, IrWordPart, RedirectKind, ShellDialect, VarExpansion, VarModifier,
    };

    fn first_redirect_of(program: &IrProgram) -> IrRedirect {
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Command(command) = &list.first.elements[0] else {
            panic!("expected a simple command");
        };
        command
            .redirects
            .first()
            .cloned()
            .expect("expected a redirect")
    }

    fn first_redirect(script: &str) -> IrRedirect {
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        first_redirect_of(&program)
    }

    fn first_command(program: &IrProgram) -> IrCommand {
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Command(command) = &list.first.elements[0] else {
            panic!("expected a simple command");
        };
        command.clone()
    }

    fn extended_test_words(program: &IrProgram) -> &[IrWord] {
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected a compound extended test");
        };
        let IrStatement::ExtendedTest(words) = stmt.as_ref() else {
            panic!("expected an extended test statement");
        };
        words
    }

    fn visit_pipeline_commands(pipeline: &IrPipeline, out: &mut Vec<Vec<String>>) {
        for element in &pipeline.elements {
            match element {
                IrPipelineElement::Command(command) => {
                    let mut words = Vec::new();
                    if let Some(program) = &command.program {
                        words.push(program.display_text());
                    }
                    words.extend(command.args.iter().map(|arg| arg.display_text()));
                    out.push(words);
                }
                IrPipelineElement::Compound { stmt, .. } => visit_statement_commands(stmt, out),
            }
        }
    }

    fn visit_statement_commands(stmt: &IrStatement, out: &mut Vec<Vec<String>>) {
        match stmt {
            IrStatement::List(list) => {
                visit_pipeline_commands(&list.first, out);
                for (_, pipeline) in &list.rest {
                    visit_pipeline_commands(pipeline, out);
                }
            }
            IrStatement::Subshell(program) | IrStatement::BraceGroup(program) => {
                for stmt in &program.statements {
                    visit_statement_commands(stmt, out);
                }
            }
            _ => {}
        }
    }

    fn collect_commands(program: &IrProgram) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        for stmt in &program.statements {
            visit_statement_commands(stmt, &mut out);
        }
        out
    }

    fn collect_pipeline_commands(stmt: &IrStatement, out: &mut Vec<(bool, Vec<String>)>) {
        match stmt {
            IrStatement::List(list) => {
                for pipeline in std::iter::once(&list.first)
                    .chain(list.rest.iter().map(|(_, pipeline)| pipeline))
                {
                    for element in &pipeline.elements {
                        match element {
                            IrPipelineElement::Command(command) => {
                                let mut words = Vec::new();
                                if let Some(program) = &command.program {
                                    words.push(program.display_text());
                                }
                                words.extend(command.args.iter().map(|arg| arg.display_text()));
                                out.push((pipeline.negated, words));
                            }
                            IrPipelineElement::Compound { stmt, .. } => {
                                collect_pipeline_commands(stmt, out);
                            }
                        }
                    }
                }
            }
            IrStatement::If(ir_if) => {
                for (condition, body) in &ir_if.branches {
                    collect_program_pipeline_commands(condition, out);
                    collect_program_pipeline_commands(body, out);
                }
                if let Some(else_branch) = &ir_if.else_branch {
                    collect_program_pipeline_commands(else_branch, out);
                }
            }
            IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                collect_program_pipeline_commands(&ir_for.body, out);
            }
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                collect_program_pipeline_commands(&lp.condition, out);
                collect_program_pipeline_commands(&lp.body, out);
            }
            IrStatement::Repeat(rep) => collect_program_pipeline_commands(&rep.body, out),
            IrStatement::Case(ir_case) => {
                for arm in &ir_case.arms {
                    collect_program_pipeline_commands(&arm.body, out);
                }
            }
            IrStatement::Function(func) => collect_pipeline_commands(&func.body, out),
            IrStatement::Subshell(program) | IrStatement::BraceGroup(program) => {
                collect_program_pipeline_commands(program, out);
            }
            _ => {}
        }
    }

    fn collect_program_pipeline_commands(program: &IrProgram, out: &mut Vec<(bool, Vec<String>)>) {
        for stmt in &program.statements {
            collect_pipeline_commands(stmt, out);
        }
    }

    fn visit_statement_arithmetic(stmt: &IrStatement, out: &mut Vec<String>) {
        match stmt {
            IrStatement::List(list) => {
                for pipeline in std::iter::once(&list.first)
                    .chain(list.rest.iter().map(|(_, pipeline)| pipeline))
                {
                    for element in &pipeline.elements {
                        if let IrPipelineElement::Compound { stmt, .. } = element {
                            visit_statement_arithmetic(stmt, out);
                        }
                    }
                }
            }
            IrStatement::Arithmetic(expr) => out.push(expr.clone()),
            IrStatement::Subshell(program) | IrStatement::BraceGroup(program) => {
                for stmt in &program.statements {
                    visit_statement_arithmetic(stmt, out);
                }
            }
            _ => {}
        }
    }

    fn collect_arithmetic_commands(program: &IrProgram) -> Vec<String> {
        let mut out = Vec::new();
        for stmt in &program.statements {
            visit_statement_arithmetic(stmt, &mut out);
        }
        out
    }

    #[test]
    fn heredoc_delimiter_word_continuation_is_logical() {
        let redirect = first_redirect("cat <<E\\\nOF\nhello\nEOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hello\n"));

        // The continued delimiter word is still unquoted; dynamic body parses
        // and is marked unresolved during lowering.
        let dynamic = parse_script("cat <<E\\\nOF\n$(touch marker)\nEOF\n", ShellDialect::Bash)
            .expect("dynamic heredoc body should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );
    }

    #[test]
    fn heredoc_logical_whitespace_before_delimiter_keeps_following_commands() {
        let scripts = [
            "cat <<\\\n EOF\nEOF\ntouch marker\n\n",
            "cat << \\\n EOF\nEOF\ntouch marker\n\n",
            "cat <<\\\nEOF\nEOF\ntouch marker\n\n",
            "cat << \\\n\\\n EOF\nEOF\ntouch marker\n\n",
        ];
        for script in scripts {
            let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.kind, RedirectKind::HereDoc, "{script:?}");
            assert_eq!(redirect.target.display_text(), "EOF", "{script:?}");
            assert_eq!(redirect.here_doc_body.as_deref(), Some(""), "{script:?}");
            assert_eq!(
                collect_commands(&program),
                vec![
                    vec!["cat".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ],
                "{script:?}"
            );
        }

        // `<<-` and numeric-FD heredocs share the same delimiter parsing path.
        let script = "cat <<-\\\n EOF\n\tEOF\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        let script = "cat 0<<\\\n EOF\nEOF\ntouch marker\n\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(0));
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // A missing delimiter is still rejected after consuming continuations.
        assert!(parse_script("cat <<\\\n\n", ShellDialect::Bash).is_err());
    }

    #[test]
    fn quoted_empty_heredoc_delimiters_are_preserved() {
        let scripts = [
            "cat <<\"\"\nhello\n\ntouch marker\n",
            "cat <<''\nhello\n\ntouch marker\n",
            "cat <<\\\n\"\"\nhello\n\ntouch marker\n",
        ];
        for script in scripts {
            let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.kind, RedirectKind::HereDoc, "{script:?}");
            assert_eq!(redirect.target.display_text(), "", "{script:?}");
            assert_eq!(
                redirect.here_doc_body.as_deref(),
                Some("hello\n"),
                "{script:?}"
            );
            assert_eq!(
                collect_commands(&program),
                vec![
                    vec!["cat".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ],
                "{script:?}"
            );
        }
    }

    #[test]
    fn heredoc_closing_delimiter_line_allows_continuation() {
        let redirect = first_redirect("cat <<EOF\nhello\nEO\\\nF\n");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hello\n"));

        let redirect = first_redirect("cat <<EOF\na\\\nEOF\nEOF\n");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("aEOF\n"));

        // The continued line joins the body, so it cannot terminate by itself.
        assert!(parse_script("cat <<EOF\na\\\nEOF", ShellDialect::Bash).is_err());
    }

    #[test]
    fn heredoc_quoted_delimiter_with_continuation_preserves_quotes_and_body() {
        let redirect = first_redirect("cat <<\"EO\\\nF\"\na\\\nb\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("a\\\nb\n"));
        assert!(parse_script(
            "cat <<\"EO\\\nF\"\n$(touch marker)\nEOF\n",
            ShellDialect::Bash
        )
        .is_ok());

        let redirect = first_redirect("cat <<E\\\n'OF'\n$(touch marker)\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));

        // Single quotes preserve the continuation in the delimiter itself, and a
        // quoted delimiter does not join continued closing lines.
        assert!(parse_script("cat <<'EO\\\nF'\nhi\nEOF\n", ShellDialect::Bash).is_err());
        assert!(parse_script("cat <<\"EO\\\nF\"\nhi\nEO\\\nF\n", ShellDialect::Bash).is_err());
    }

    #[test]
    fn heredoc_unquoted_body_removes_line_continuations() {
        let redirect = first_redirect("cat <<EOF\na\\\nb\nEOF\n");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("ab\n"));

        // The joined logical body is retained; lowering marks it unresolved.
        let dynamic = parse_script("cat <<EOF\n$\\\n(touch marker)\nEOF\n", ShellDialect::Bash)
            .expect("continued dynamic heredoc body should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );
    }

    #[test]
    fn heredoc_normal_cases_still_work() {
        let redirect = first_redirect("cat <<EOF\nhi\nEOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));

        let redirect = first_redirect("cat <<EOF\nhi\nEOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));

        let redirect = first_redirect("cat <<-EOF\n\thi\n\tEOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));

        let redirect = first_redirect("cat <<-EOF\n\tEO\\\nF\n");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));

        let redirect = first_redirect("cat <<'EOF'\na\\\nb\n$(touch marker)\nEOF\n");
        assert_eq!(
            redirect.here_doc_body.as_deref(),
            Some("a\\\nb\n$(touch marker)\n")
        );

        let dynamic = parse_script("cat <<EOF\n$(touch marker)\nEOF\n", ShellDialect::Bash)
            .expect("dynamic heredoc body should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );
    }

    #[test]
    fn heredoc_operators_resolve_line_continuations_logically() {
        // `<<\` newline `-EOF` is a tab-stripping here-document, so `touch marker`
        // runs after the body and the later quoted `-EOF` terminator stays local.
        let script = "cat <<\\\n-EOF\nEOF\ntouch marker\n: <<'-EOF'\n-EOF\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
                vec![":".to_string()],
            ]
        );

        let redirect = first_redirect(": <<'-EOF'\n-EOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "-EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));

        // Numeric-FD redirections resolve the same continued operators.
        let script = "cat 0<<\\\n-EOF\n\tEOF\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(0));
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // Continued `<<`, `<<<`, `>&`, and `<&` keep their existing meanings.
        let redirect = first_redirect("cat <\\\n<EOF\nhi\nEOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));

        let redirect = first_redirect("cat <\\\n<\\\n< EOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereString);

        let redirect = first_redirect("cat 2>\\\n&1\n");
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::DupOut);

        let redirect = first_redirect("cat <\\\n&0\n");
        assert_eq!(redirect.kind, RedirectKind::DupIn);
    }

    #[test]
    fn heredoc_braced_expansions_reject_executable_forms() {
        let scripts = [
            "cat 0<<EOF\n${ touch marker\n}\nEOF\n",
            "cat <<EOF\n${\ntouch marker\n}\nEOF\n",
            "cat <<EOF\n${ touch marker }\nEOF\n",
            "cat <<EOF\n${touch;}\nEOF\n",
            "cat <<EOF\n${|touch marker}\nEOF\n",
            "cat <<EOF\n${ touch marker\nEOF\n",
        ];
        for script in scripts {
            assert!(
                parse_script(script, ShellDialect::Bash).is_err(),
                "{script:?}"
            );
        }

        // Ordinary parameter expansions remain accepted in expanding bodies.
        for body in ["${HOME}", "${VAR:-fallback}", "${#VAR}"] {
            let script = format!("cat <<EOF\n{body}\nEOF\ntouch marker\n");
            let program =
                parse_script(&script, ShellDialect::Bash).expect("parameter expansion body");
            let redirect = first_redirect_of(&program);
            let expected_body = format!("{body}\n");
            assert_eq!(
                redirect.here_doc_body.as_deref(),
                Some(expected_body.as_str())
            );
            assert_eq!(
                collect_commands(&program),
                vec![
                    vec!["cat".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ]
            );
        }
    }

    #[test]
    fn continued_arithmetic_opener_falls_back_to_nested_subshell() {
        let script = "(\\\n(true); touch marker); # ))\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        assert!(
            collect_commands(&program).contains(&vec!["touch".to_string(), "marker".to_string()]),
            "{:?}",
            collect_commands(&program)
        );
        assert!(collect_arithmetic_commands(&program).is_empty());
        assert!(program.collect_dynamic_expressions().is_empty());

        // Normal arithmetic commands and expansions still parse and stay dynamic.
        let program = parse_script("((1 + 2)); echo $((3 + 4))\n", ShellDialect::Bash)
            .expect("arithmetic should parse");
        assert_eq!(
            collect_arithmetic_commands(&program),
            vec!["1 + 2".to_string()]
        );
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$((3 + 4))".to_string()]]
        );
        assert!(program
            .collect_dynamic_expressions()
            .iter()
            .any(|expr| matches!(
                &expr.kind,
                DynamicKind::ArithmeticExpansion { expr } if expr == "3 + 4"
            )));

        // Dynamic arithmetic commands remain rejected; arithmetic expansions
        // parse and are marked unresolved during lowering.
        assert!(parse_script("(($(touch marker)))\n", ShellDialect::Bash).is_err());
        assert!(parse_script("echo $(($(touch marker)))\n", ShellDialect::Bash).is_ok());
        assert!(parse_script("echo $((1); # ))\n", ShellDialect::Bash).is_err());
    }

    #[test]
    fn heredoc_empty_delimiter_requires_actual_blank_terminator_line() {
        for script in [
            "cat <<''\nhello\n",
            "cat <<\"\"\nhello\n",
            "cat <<''\n",
            "cat <<\"\"\n",
            "cat <<\\\n\"\"\nhello\n",
        ] {
            assert!(
                parse_script(script, ShellDialect::Bash).is_err(),
                "{script:?}"
            );
        }

        for script in [
            "cat <<''\nhello\n\ntouch marker\n",
            "cat <<\"\"\nhello\n\ntouch marker\n",
            "cat <<\\\n\"\"\nhello\n\ntouch marker\n",
            "cat <<$''\nhello\n\ntouch marker\n",
        ] {
            let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.target.display_text(), "", "{script:?}");
            assert_eq!(
                redirect.here_doc_body.as_deref(),
                Some("hello\n"),
                "{script:?}"
            );
            assert_eq!(
                collect_commands(&program),
                vec![
                    vec!["cat".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ],
                "{script:?}"
            );
        }

        // Non-empty delimiters still terminate at an actual line at EOF, with or
        // without a trailing newline, and fail when that line is missing.
        let redirect = first_redirect("cat <<EOF\nhi\nEOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        let redirect = first_redirect("cat <<EOF\nEOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        let redirect = first_redirect("cat <<'EOF'\nhi\nEOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        assert!(parse_script("cat <<EOF\nhi", ShellDialect::Bash).is_err());
        assert!(parse_script("cat <<EOF\nhi\nEO", ShellDialect::Bash).is_err());
        assert!(parse_script("cat <<'EOF'\nhi", ShellDialect::Bash).is_err());
    }

    #[test]
    fn arithmetic_continuation_terminates_at_logical_closing_parens() {
        // A continuation inside `))` still terminates the arithmetic expansion,
        // so `touch marker` is parsed as a separate command instead of being
        // swallowed into arithmetic up to the `))` in the comment.
        let script = "echo $\\\n((1)\\\n); touch marker; # ))\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["echo".to_string(), "$((1))".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );
        assert!(collect_arithmetic_commands(&program).is_empty());
        let dynamic = program.collect_dynamic_expressions();
        assert!(dynamic.iter().any(|expr| matches!(
            &expr.kind,
            DynamicKind::ArithmeticExpansion { expr } if expr == "1"
        )));
        assert!(!dynamic.iter().any(|expr| matches!(
            &expr.kind,
            DynamicKind::CommandSubstitution | DynamicKind::ProcessSubstitution { .. }
        )));

        // The same continuation rule applies to a plain `(( ... ))` command.
        let program = parse_script("((1)\\\n); touch marker; # ))\n", ShellDialect::Bash)
            .expect("script should parse");
        assert_eq!(collect_arithmetic_commands(&program), vec!["1".to_string()]);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );
    }

    #[test]
    fn arithmetic_continuations_and_nesting_remain_supported() {
        let program = parse_script("echo $\\\n((1 + 2))\n", ShellDialect::Bash)
            .expect("continued arithmetic expansion should parse");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$((1 + 2))".to_string()]]
        );

        let program = parse_script("echo $((1 + \\\n2))\n", ShellDialect::Bash)
            .expect("continued arithmetic content should parse");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$((1 + 2))".to_string()]]
        );

        let program = parse_script("echo $((1 + ((2))))\n", ShellDialect::Bash)
            .expect("nested arithmetic should parse");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$((1 + ((2))))".to_string()]]
        );

        let program = parse_script("((1 + 2))\n", ShellDialect::Bash)
            .expect("arithmetic command should parse");
        assert_eq!(
            collect_arithmetic_commands(&program),
            vec!["1 + 2".to_string()]
        );
    }

    #[test]
    fn heredoc_literal_delimiter_does_not_expand_parameter_syntax() {
        // Bash quote-removes the delimiter to the literal `${END-x}` and ends
        // the here-document on that line, so `touch marker` runs as a command.
        let script = "cat <<${END-x}\n${END-x}\ntouch marker\n$END\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(
            redirect.target.parts,
            vec![IrWordPart::Literal("${END-x}".to_string())]
        );
        assert!(redirect.target.is_fully_static());
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
                vec!["$END".to_string()],
            ]
        );
        assert!(!program
            .collect_dynamic_expressions()
            .iter()
            .any(|expr| expr.role == "redirect_target"));

        // Unquoted `${END-x}` keeps the body expanding, while quoted or escaped
        // parameter-like delimiters keep the body literal.
        let dynamic = parse_script(
            "cat <<${END-x}\n$(touch marker)\n${END-x}\n",
            ShellDialect::Bash,
        )
        .expect("dynamic body behind expanding delimiter should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );
        let program = parse_script(
            "cat <<'${END-x}'\n$(touch marker)\n${END-x}\n",
            ShellDialect::Bash,
        )
        .expect("quoted delimiter body should stay literal");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "${END-x}");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));
        let redirect = first_redirect("cat <<\"${END-x}\"\n$(touch marker)\n${END-x}\n");
        assert_eq!(redirect.target.display_text(), "${END-x}");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));
    }

    #[test]
    fn heredoc_delimiter_quote_removal_and_expansion_rules() {
        // Unquoted `$EOF` is a literal delimiter, not a variable expansion.
        let redirect = first_redirect("cat <<$EOF\n$HOME\n$EOF\n");
        assert_eq!(
            redirect.target.parts,
            vec![IrWordPart::Literal("$EOF".to_string())]
        );
        assert!(redirect.target.is_fully_static());
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$HOME\n"));

        // Expanding bodies accept dynamic content for lowering; quoted or escaped delimiters do not expand it.
        assert!(parse_script("cat <<$EOF\n$(touch marker)\n$EOF\n", ShellDialect::Bash).is_ok());
        let redirect = first_redirect("cat <<'$EOF'\n$(touch marker)\n$EOF\n");
        assert_eq!(redirect.target.display_text(), "$EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));
        let redirect = first_redirect("cat <<\\$EOF\n$(touch marker)\n$EOF\n");
        assert_eq!(redirect.target.display_text(), "$EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));

        // Double quotes apply Bash backslash rules to the delimiter.
        let redirect = first_redirect("cat <<\"a\\b\"\na\\b\n");
        assert_eq!(redirect.target.display_text(), "a\\b");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        let redirect = first_redirect("cat <<\"a\\$b\"\na$b\n");
        assert_eq!(redirect.target.display_text(), "a$b");
        let redirect = first_redirect("cat <<\"a\\\\b\"\na\\b\n");
        assert_eq!(redirect.target.display_text(), "a\\b");

        // Unquoted and single-quoted delimiters remove quotes and escapes.
        let redirect = first_redirect("cat <<a\\b\nab\n");
        assert_eq!(redirect.target.display_text(), "ab");
        let redirect = first_redirect("cat <<\\EOF\nhi\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        let redirect = first_redirect("cat <<'a\\b'\na\\b\n");
        assert_eq!(redirect.target.display_text(), "a\\b");
        let redirect = first_redirect("cat <<$'E\\x4fF'\nhi\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        let redirect = first_redirect("cat <<$'EOF'\nhi\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
    }

    #[test]
    fn heredoc_delimiter_quotes_inside_braced_modifiers_stay_unquoted_and_literal() {
        // Quotes inside `${...}` do not mark the outer delimiter as quoted, and
        // the literal delimiter retains them; dynamic command substitution in
        // the expanding body parses for lowering to mark unresolved.
        let dynamic = parse_script(
            "cat <<${v:-'END'}\n$(touch marker)\n${v:-'END'}\n",
            ShellDialect::Bash,
        )
        .expect("dynamic body through unquoted braced delimiter should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );
        let dynamic = parse_script(
            "cat <<${v:-'END'}\n$(touch marker)\n${v:-'END'}\n",
            ShellDialect::Bash,
        )
        .expect("dynamic body should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );

        let script = "cat <<${v:-'END'}\n$HOME\n${v:-'END'}\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash).expect("expanding braced delimiter");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "${v:-'END'}");
        assert!(redirect.target.is_fully_static());
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$HOME\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // Ordinary top-level quotes and escapes still mark the delimiter quoted
        // and undergo quote removal.
        let redirect = first_redirect("cat <<'EOF'\n$(touch marker)\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));
        let redirect = first_redirect("cat <<\\EOF\n$(touch marker)\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));
        let redirect = first_redirect("cat <<\"EOF\"\n$(touch marker)\nEOF\n");
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));

        // A quote inside a top-level quoted delimiter still undergoes quote
        // removal, matching Bash.
        let redirect = first_redirect("cat <<a${v:-'E'}b'X'\nbody\na${v:-E}bX\n");
        assert_eq!(redirect.target.display_text(), "a${v:-E}bX");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("body\n"));
        assert!(parse_script(
            "cat <<a${v:-'E'}b'X'\n$(touch marker)\na${v:-E}bX\n",
            ShellDialect::Bash
        )
        .is_ok());
    }

    #[test]
    fn heredoc_command_substitution_delimiters_are_rejected() {
        for script in [
            "cat <<$(echo 'END')\n$(touch marker)\n$(echo END)\n$(echo 'END')\n",
            "cat <<$(printf 'END')\n$(touch marker)\nEND\n",
            "cat 0<<$(printf 'END')\n$(touch marker)\nEND\n",
            "cat <<`printf 'END'`\n$(touch marker)\nEND\n",
            "cat <<$\\\n(printf 'END')\n$(touch marker)\nEND\n",
            "cat << <(echo 'END')\n$(touch marker)\n<(echo END)\n",
            "cat << >(echo 'END')\n$(touch marker)\n>(echo END)\n",
        ] {
            let err = parse_script(script, ShellDialect::Bash)
                .expect_err("command-substitution heredoc delimiter must be rejected");
            assert!(
                err.message.contains("here-document delimiter"),
                "{script:?}: {err}"
            );
        }

        // Ordinary quoted, escaped, and braced parameter-expansion delimiters
        // keep their prior quote-status behavior.
        assert!(parse_script(
            "cat <<${v:-'END'}\n$(touch marker)\n${v:-END}\n",
            ShellDialect::Bash,
        )
        .is_err());
        let script = "cat <<${v:-'END'}\n$HOME\n${v:-'END'}\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("safe expanding body with literal closing line should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$HOME\n"));
    }

    #[test]
    fn heredoc_delimiter_substitutions_are_rejected_through_quotes_and_modifiers() {
        for script in [
            "cat <<'X'$(echo END)\nbody\nX\n",
            "cat <<\"X\"$(echo END)\nbody\nX\n",
            "cat <<$(echo 'END')\n$(touch marker)\n$(echo END)\n$(echo 'END')\n",
            "cat <<${v:-$(echo END)}\nbody\n${v:-END}\n",
            "cat <<${v:-`echo END`}\nbody\n${v:-END}\n",
            "cat <<${v:-<(echo END)}\nbody\n${v:-END}\n",
            "cat <<${v:-${w:-$(echo END)}}\nbody\n${v:-END}\n",
        ] {
            let err = parse_script(script, ShellDialect::Bash)
                .expect_err("substitution in heredoc delimiter must be rejected");
            assert!(
                err.message.contains("here-document delimiter"),
                "{script:?}: {err}"
            );
        }

        // A genuinely quoted literal `$(` in the delimiter is not a
        // substitution: validation preserves the quoted part, so the body
        // stays literal and the delimiter quote-removes to `$(`.
        let script = "cat <<'$('\n$(touch marker)\n$(\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("quoted literal delimiter containing '$(' should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "$(");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // Mixed quoted literal text and a literal `$(` stays quoted.
        let script = "cat <<'$('X\n$(touch marker)\n$(X\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("mixed quoted literal delimiter should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "$(X");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));

        // Quoted literal `$(` text inside a braced modifier remains literal
        // expansion text and does not mark the outer delimiter as quoted.
        let script = "cat <<${v:-'$('}\n$HOME\n${v:-'$('}\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("quoted literal text inside braced delimiter should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "${v:-'$('}");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$HOME\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );
    }

    #[test]
    fn continued_process_substitutions_in_modifiers_and_words() {
        // Plain and backslash-newline-continued `<(`/`>(` in a parameter
        // modifier stay structured process substitutions instead of literal
        // punctuation.
        for (script, expected_output) in [
            ("echo ${v:-<(touch marker)}\n", false),
            ("echo ${v:-<\\\n(touch marker)}\n", false),
            ("echo ${v:->(touch marker)}\n", true),
            ("echo ${v:->\\\n(touch marker)}\n", true),
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("modifier process substitution should parse");
            let command = first_command(&program);
            let IrWordPart::Variable(variable) = &command.args[0].parts[0] else {
                panic!("expected variable expansion: {script:?}");
            };
            let Some(VarModifier::Default(parts)) = &variable.modifier else {
                panic!("expected default modifier: {script:?}");
            };
            assert_eq!(parts.len(), 1, "{script:?}");
            let IrWordPart::ProcessSub { is_output, program } = &parts[0] else {
                panic!("expected process substitution: {script:?}: {parts:?}");
            };
            assert_eq!(*is_output, expected_output, "{script:?}");
            assert_eq!(
                collect_commands(program),
                vec![vec!["touch".to_string(), "marker".to_string()]],
                "{script:?}"
            );
        }

        // The same logical lookahead applies to top-level words.
        for (script, expected_output) in [
            ("echo <(touch marker)\n", false),
            ("echo <\\\n(touch marker)\n", false),
            ("echo >(touch marker)\n", true),
            ("echo >\\\n(touch marker)\n", true),
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("continued process substitution should parse");
            let command = first_command(&program);
            assert_eq!(command.args.len(), 1, "{script:?}");
            let IrWordPart::ProcessSub { is_output, program } = &command.args[0].parts[0] else {
                panic!("expected process substitution: {script:?}");
            };
            assert_eq!(*is_output, expected_output, "{script:?}");
            assert_eq!(
                collect_commands(program),
                vec![vec!["touch".to_string(), "marker".to_string()]],
                "{script:?}"
            );
        }

        // Recursive here-document delimiter validation sees the nested process
        // substitution in modifiers, including across a line continuation.
        for script in [
            "cat <<${v:-<(touch marker)}\nbody\n${v:-END}\n",
            "cat <<${v:-<\\\n(touch marker)}\nbody\n${v:-END}\n",
            "cat <<${v:->(touch marker)}\nbody\n${v:-END}\n",
            "cat <<${v:->\\\n(touch marker)}\nbody\n${v:-END}\n",
        ] {
            let err = parse_script(script, ShellDialect::Bash)
                .expect_err("process substitution in here-document delimiter must be rejected");
            assert!(
                err.message.contains("here-document delimiter"),
                "{script:?}: {err}"
            );
        }

        // Benign literal modifier operands remain literal delimiters.
        for delimiter in ["${v:-END}", "${v:-a<b}"] {
            let script = format!("cat <<{delimiter}\nbody\n{delimiter}\n");
            let program = parse_script(&script, ShellDialect::Bash)
                .expect("literal modifier delimiter should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.target.display_text(), delimiter, "{script:?}");
            assert_eq!(redirect.here_doc_body.as_deref(), Some("body\n"));
        }
    }

    #[test]
    fn double_quoted_modifier_process_substitution_stays_literal() {
        let program = parse_script("echo \"${v:-<(echo hello)}\"\n", ShellDialect::Bash)
            .expect("double-quoted modifier process substitution text should parse");
        let command = first_command(&program);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$v".to_string()]]
        );
        let IrWordPart::DoubleQuoted(quoted_parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::Variable(variable) = &quoted_parts[0] else {
            panic!("expected variable expansion: {quoted_parts:?}");
        };
        let Some(VarModifier::Default(parts)) = &variable.modifier else {
            panic!("expected default modifier: {variable:?}");
        };
        let literal: String = parts
            .iter()
            .map(|part| match part {
                IrWordPart::Literal(text) => text.as_str(),
                other => panic!("expected literal modifier part, got {other:?}"),
            })
            .collect();
        assert_eq!(literal, "<(echo hello)");
        assert!(literal.contains("<(echo hello)"));
        assert!(!command.args[0].parts[0].has_command_sub());
        assert!(program.collect_dynamic_expressions().iter().all(|expr| {
            !matches!(
                &expr.kind,
                DynamicKind::CommandSubstitution | DynamicKind::ProcessSubstitution { .. }
            )
        }));

        // Command substitution inside a double-quoted modifier remains active.
        let program = parse_script("echo \"${v:-$(echo hello)}\"\n", ShellDialect::Bash)
            .expect("double-quoted modifier command substitution should parse");
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(quoted_parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::Variable(variable) = &quoted_parts[0] else {
            panic!("expected variable expansion: {quoted_parts:?}");
        };
        let Some(VarModifier::Default(parts)) = &variable.modifier else {
            panic!("expected default modifier: {variable:?}");
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        assert_eq!(
            collect_commands(inner),
            vec![vec!["echo".to_string(), "hello".to_string()]]
        );
        assert!(program
            .collect_dynamic_expressions()
            .iter()
            .any(|expr| { matches!(&expr.kind, DynamicKind::CommandSubstitution) }));
    }

    #[test]
    fn double_quoted_braced_modifier_apostrophe_is_literal() {
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Sh] {
            for (script, expected_modifier) in [
                ("echo \"${v:-don't}\"\n", "don't"),
                ("echo \"${v:-a'b}\"\n", "a'b"),
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
                let command = first_command(&program);
                assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
                assert_eq!(
                    collect_commands(&program),
                    vec![vec!["echo".to_string(), "$v".to_string()]],
                    "{dialect}: {script:?}"
                );
                let IrWordPart::DoubleQuoted(quoted_parts) = &command.args[0].parts[0] else {
                    panic!(
                        "expected double-quoted arg in {dialect}: {:?}",
                        command.args[0].parts
                    );
                };
                let IrWordPart::Variable(variable) = &quoted_parts[0] else {
                    panic!("expected variable expansion in {dialect}: {quoted_parts:?}");
                };
                assert_eq!(variable.name, "v");
                let Some(VarModifier::Default(parts)) = &variable.modifier else {
                    panic!("expected default modifier in {dialect}: {variable:?}");
                };
                let modifier_text: String = parts
                    .iter()
                    .map(|part| match part {
                        IrWordPart::Literal(text) => text.as_str(),
                        other => panic!("expected literal modifier part, got {other:?}"),
                    })
                    .collect();
                assert_eq!(modifier_text, expected_modifier, "{dialect}: {script:?}");
                assert!(program
                    .collect_dynamic_expressions()
                    .iter()
                    .any(|expr| matches!(
                        &expr.kind,
                        DynamicKind::VariableExpansion { name, has_modifier }
                            if name == "v" && *has_modifier
                    )));
            }
        }

        // Nested quotes outside double quotes and quoted braces still delimit
        // expansion content without changing brace depth.
        for (script, dialect) in [
            ("echo ${v:-'}'}\n", ShellDialect::Bash),
            ("echo \"${v:-\"}\"}\"\n", ShellDialect::Bash),
            ("echo ${v:-'}'}\n", ShellDialect::Sh),
        ] {
            parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
        }
    }

    #[test]
    fn double_quoted_braced_modifier_nested_substitution_quotes_are_independent() {
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Sh] {
            for (script, expected_command) in [
                (
                    "echo \"${v:-$(printf '%s' '}')}\"\n",
                    vec!["printf".to_string(), "%s".to_string(), "}".to_string()],
                ),
                (
                    "echo \"${v:-$(printf '%s' ') }')}\"\n",
                    vec!["printf".to_string(), "%s".to_string(), ") }".to_string()],
                ),
                (
                    "echo \"${v:-$(printf '%s' ')')}\"\n",
                    vec!["printf".to_string(), "%s".to_string(), ")".to_string()],
                ),
                (
                    "echo \"${v:-`printf '%s' '}'`}\"\n",
                    vec!["printf".to_string(), "%s".to_string(), "}".to_string()],
                ),
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
                let command = first_command(&program);
                assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
                assert_eq!(
                    collect_commands(&program),
                    vec![vec!["echo".to_string(), "$v".to_string()]],
                    "{dialect}: {script:?}"
                );
                let IrWordPart::DoubleQuoted(quoted_parts) = &command.args[0].parts[0] else {
                    panic!(
                        "expected double-quoted arg in {dialect}: {:?}",
                        command.args[0].parts
                    );
                };
                let IrWordPart::Variable(variable) = &quoted_parts[0] else {
                    panic!("expected variable expansion in {dialect}: {quoted_parts:?}");
                };
                assert_eq!(variable.name, "v", "{dialect}: {script:?}");
                let Some(VarModifier::Default(parts)) = &variable.modifier else {
                    panic!("expected default modifier in {dialect}: {variable:?}");
                };
                let IrWordPart::CommandSub(inner) = &parts[0] else {
                    panic!("expected nested command substitution in {dialect}: {parts:?}");
                };
                assert_eq!(
                    collect_commands(inner),
                    vec![expected_command],
                    "{dialect}: {script:?}"
                );
            }

            // A nested braced modifier keeps its own command substitution intact.
            let script = "echo \"${v:-${w:-$(printf '%s' '}')}}\"\n";
            let program = parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
            let command = first_command(&program);
            assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
            assert_eq!(
                collect_commands(&program),
                vec![vec!["echo".to_string(), "$v".to_string()]],
                "{dialect}: {script:?}"
            );
            let IrWordPart::DoubleQuoted(quoted_parts) = &command.args[0].parts[0] else {
                panic!(
                    "expected double-quoted arg in {dialect}: {:?}",
                    command.args[0].parts
                );
            };
            let IrWordPart::Variable(variable) = &quoted_parts[0] else {
                panic!("expected variable expansion in {dialect}: {quoted_parts:?}");
            };
            let Some(VarModifier::Default(parts)) = &variable.modifier else {
                panic!("expected default modifier in {dialect}: {variable:?}");
            };
            let IrWordPart::Variable(nested) = &parts[0] else {
                panic!("expected nested braced variable in {dialect}: {parts:?}");
            };
            assert_eq!(nested.name, "w", "{dialect}: {script:?}");
            let Some(VarModifier::Default(nested_parts)) = &nested.modifier else {
                panic!("expected nested default modifier in {dialect}: {nested:?}");
            };
            let IrWordPart::CommandSub(inner) = &nested_parts[0] else {
                panic!("expected nested command substitution in {dialect}: {nested_parts:?}");
            };
            assert_eq!(
                collect_commands(inner),
                vec![vec![
                    "printf".to_string(),
                    "%s".to_string(),
                    "}".to_string()
                ]],
                "{dialect}: {script:?}"
            );
        }
    }

    #[test]
    fn escaped_leading_dash_preserves_quoted_part() {
        let redirect = first_redirect("echo ok >&\\-report");
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "-report");
        assert_eq!(
            redirect.target.parts,
            vec![
                IrWordPart::SingleQuoted("-".to_string()),
                IrWordPart::Literal("report".to_string()),
            ]
        );

        // Escapes elsewhere still fold into literal text.
        let redirect = first_redirect("echo ok >&a\\-report");
        assert_eq!(
            redirect.target.parts,
            vec![IrWordPart::Literal("a-report".to_string())]
        );
    }

    #[test]
    fn heredoc_operator_continuation_scans_charge_work_budget() {
        let mut oversized = String::from("cat <");
        for _ in 0..(super::MAX_PARSE_WORK + 16) {
            oversized.push_str("\\\n");
        }
        oversized.push_str("<EOF\nEOF\n");
        let err = parse_script(&oversized, ShellDialect::Bash)
            .expect_err("oversized continuation sequence must exceed work budget");
        assert!(err.message.contains("work budget"), "{err}");

        let redirect = first_redirect("cat <\\\n<EOF\nhi\nEOF\n");
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
    }

    #[test]
    fn heredoc_frame_transfers_charge_work_budget() {
        let mut script = String::from("echo $(echo");
        for depth in 0..60 {
            for index in 0..1000 {
                script.push_str(&format!(" <<H{depth}_{index}"));
            }
            if depth < 59 {
                script.push_str(" $(");
            }
        }
        for _ in 0..60 {
            script.push(')');
        }
        let err = parse_script(&script, ShellDialect::Bash)
            .expect_err("nested pending heredoc transfers must charge work budget");
        assert!(err.message.contains("work budget"), "{err}");
    }

    #[test]
    fn paren_substitution_lookbehind_charges_work_budget() {
        let mut consecutive = String::from("echo $(echo ");
        consecutive.push_str(&"(".repeat(100_000));
        let mut continued = String::from("echo $(echo ");
        for _ in 0..100_000 {
            continued.push_str("\\\n(");
        }
        for (label, script) in [("consecutive", &consecutive), ("continued", &continued)] {
            let err = parse_script(script, ShellDialect::Bash)
                .expect_err("unterminated paren substitution must reject within work budget");
            assert!(
                err.message.contains("work budget"),
                "{label}: expected work budget rejection, got {err}"
            );
        }
    }

    #[test]
    fn variable_identifier_continuations_join_logical_name() {
        let program = parse_script("echo $\\\nSE\\\nCRET\n", ShellDialect::Bash)
            .expect("continued variable name should parse");
        let command = first_command(&program);
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::Variable(VarExpansion {
                name: "SECRET".to_string(),
                braced: false,
                modifier: None,
                suffix: None,
            })]
        );
        assert_eq!(command.args[0].display_text(), "$SECRET");
        let dynamic = program.collect_dynamic_expressions();
        assert_eq!(dynamic.len(), 1);
        assert!(matches!(
            &dynamic[0].kind,
            DynamicKind::VariableExpansion { name, has_modifier }
                if name == "SECRET" && !has_modifier
        ));

        // Inside double quotes the continuation also joins the identifier.
        let program = parse_script("echo \"$SE\\\nCRET\"\n", ShellDialect::Bash)
            .expect("continued double-quoted variable name should parse");
        let command = first_command(&program);
        assert_eq!(command.args[0].display_text(), "$SECRET");
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::DoubleQuoted(vec![IrWordPart::Variable(
                VarExpansion {
                    name: "SECRET".to_string(),
                    braced: false,
                    modifier: None,
                    suffix: None,
                }
            )])]
        );
    }

    #[test]
    fn dollar_forms_remain_supported() {
        let program = parse_script("echo $VAR $1 ${VAR:-x} $'hi' $", ShellDialect::Bash)
            .expect("dollar forms should parse");
        let command = first_command(&program);
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::Variable(VarExpansion {
                name: "VAR".to_string(),
                braced: false,
                modifier: None,
                suffix: None,
            })]
        );
        assert_eq!(command.args[0].display_text(), "$VAR");
        assert_eq!(
            command.args[1].parts,
            vec![IrWordPart::Variable(VarExpansion {
                name: "1".to_string(),
                braced: false,
                modifier: None,
                suffix: None,
            })]
        );
        assert_eq!(
            command.args[2].parts,
            vec![IrWordPart::Variable(VarExpansion {
                name: "VAR".to_string(),
                braced: true,
                modifier: Some(VarModifier::Default(vec![IrWordPart::Literal(
                    "x".to_string()
                )])),
                suffix: None,
            })]
        );
        assert_eq!(
            command.args[3].parts,
            vec![IrWordPart::AnsiCQuoted("hi".to_string())]
        );
        assert_eq!(
            command.args[4].parts,
            vec![IrWordPart::Literal("$".to_string())]
        );
    }

    #[test]
    fn arithmetic_parenthesis_depth_tracks_individual_parens() {
        let script = "echo $(( (\\\n(1) + 2) )); touch marker; # ))\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let commands = collect_commands(&program);
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[1], vec!["touch".to_string(), "marker".to_string()]);
        let dynamic = program.collect_dynamic_expressions();
        assert!(dynamic.iter().any(|expr| matches!(
            &expr.kind,
            DynamicKind::ArithmeticExpansion { expr } if expr == "((1) + 2)"
        )));
        assert!(!dynamic.iter().any(|expr| matches!(
            &expr.kind,
            DynamicKind::CommandSubstitution | DynamicKind::ProcessSubstitution { .. }
        )));

        // The same individual-parenthesis depth rule applies to `(( ... ))` commands.
        let script = "(( (\\\n(1) + 2) )); touch marker; # ))\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        assert_eq!(
            collect_arithmetic_commands(&program),
            vec!["((1) + 2)".to_string()]
        );
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );

        // Single balanced parentheses inside arithmetic do not consume the terminator.
        let program = parse_script("echo $(( (1) + (2) )); touch marker\n", ShellDialect::Bash)
            .expect("parenthesized arithmetic should parse");
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["echo".to_string(), "$(((1) + (2)))".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );
    }

    #[test]
    fn numeric_fd_heredocs_validate_delimiters_and_bodies() {
        let program = parse_script("cat 0<<EOF\nhi\nEOF\n", ShellDialect::Bash)
            .expect("numeric fd heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(0));
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));

        // Expanding dynamic bodies are accepted for numeric-FD heredocs too.
        let dynamic = parse_script("cat 0<<EOF\n$(touch marker)\nEOF\n", ShellDialect::Bash)
            .expect("dynamic numeric-fd heredoc should parse");
        assert_eq!(
            first_redirect_of(&dynamic).here_doc_body.as_deref(),
            Some("$(touch marker)\n")
        );

        // Quoted delimiters keep numeric-FD heredoc bodies literal.
        let program = parse_script("cat 0<<'EOF'\n$(touch marker)\nEOF\n", ShellDialect::Bash)
            .expect("quoted numeric fd heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(0));
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("$(touch marker)\n"));

        // Missing and unterminated bodies are rejected.
        assert!(parse_script("cat 0<<EOF", ShellDialect::Bash).is_err());
        assert!(parse_script("cat 0<<EOF\n", ShellDialect::Bash).is_err());
        assert!(parse_script("cat 0<<EOF\nhi\n", ShellDialect::Bash).is_err());

        // `<<-` tab stripping applies to numeric-FD heredocs.
        let program = parse_script("cat 0<<-EOF\n\thi\n\tEOF\n", ShellDialect::Bash)
            .expect("numeric fd strip heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(0));
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
    }

    #[test]
    fn heredoc_dollar_double_quote_delimiter_is_dialect_aware() {
        let script = "cat <<$\"true\"\n$true\ntouch marker\ntrue\n";
        for dialect in [ShellDialect::Sh, ShellDialect::Dash, ShellDialect::Ash] {
            let program = parse_script(script, dialect).expect("POSIX heredoc should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.target.display_text(), "$true", "{dialect}");
            assert_eq!(redirect.here_doc_body.as_deref(), Some(""), "{dialect}");
            assert_eq!(
                collect_commands(&program),
                vec![
                    vec!["cat".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                    vec!["true".to_string()],
                ],
                "{dialect}"
            );
        }
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
            let program = parse_script(script, dialect).expect("Bash heredoc should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.target.display_text(), "true", "{dialect}");
            assert_eq!(
                redirect.here_doc_body.as_deref(),
                Some("$true\ntouch marker\n"),
                "{dialect}"
            );
            assert_eq!(
                collect_commands(&program),
                vec![vec!["cat".to_string()]],
                "{dialect}"
            );
        }
    }

    #[test]
    fn heredoc_continued_ansi_c_delimiter_decodes_and_terminates() {
        let script = "cat <<$\\\n'EOF'\nhi\nEOF\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // Continued `$"..."` uses the same logical continuation lookahead.
        let script = "cat <<$\\\n\"true\"\n$true\ntouch marker\ntrue\n";
        let program = parse_script(script, ShellDialect::Bash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "true");
        assert_eq!(
            redirect.here_doc_body.as_deref(),
            Some("$true\ntouch marker\n")
        );
        let program = parse_script(script, ShellDialect::Dash).expect("script should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "$true");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert!(
            collect_commands(&program).contains(&vec!["touch".to_string(), "marker".to_string()])
        );
    }

    #[test]
    fn braced_variable_identifier_continuations_join_logical_name() {
        let program = parse_script("echo ${SE\\\nCRET}\n", ShellDialect::Bash)
            .expect("continued braced variable name should parse");
        let command = first_command(&program);
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::Variable(VarExpansion {
                name: "SECRET".to_string(),
                braced: true,
                modifier: None,
                suffix: None,
            })]
        );
        assert_eq!(command.args[0].display_text(), "$SECRET");
        let dynamic = program.collect_dynamic_expressions();
        assert!(matches!(
            &dynamic[0].kind,
            DynamicKind::VariableExpansion { name, has_modifier }
                if name == "SECRET" && !has_modifier
        ));

        let program = parse_script("echo ${SE\\\nCRET:-x}\n", ShellDialect::Bash)
            .expect("continued braced variable name with modifier should parse");
        let command = first_command(&program);
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::Variable(VarExpansion {
                name: "SECRET".to_string(),
                braced: true,
                modifier: Some(VarModifier::Default(vec![IrWordPart::Literal(
                    "x".to_string()
                )])),
                suffix: None,
            })]
        );
        assert_eq!(command.args[0].display_text(), "$SECRET");
        let dynamic = program.collect_dynamic_expressions();
        assert!(dynamic.iter().any(|expr| matches!(
            &expr.kind,
            DynamicKind::VariableExpansion { name, has_modifier }
                if name == "SECRET" && *has_modifier
        )));

        // Quoted modifier content keeps its enclosing double-quote context.
        let script = "echo \"${SE\\\nCRET:-'$(touch marker)'}\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("continued braced variable name with quoted modifier should parse");
        let dynamic = program.collect_dynamic_expressions();
        assert!(dynamic.iter().any(|expr| matches!(
            &expr.kind,
            DynamicKind::VariableExpansion { name, .. } if name == "SECRET"
        )));
        assert!(dynamic
            .iter()
            .any(|expr| matches!(expr.kind, DynamicKind::CommandSubstitution)));
    }

    #[test]
    fn arithmetic_commands_ignore_parentheses_inside_quotes() {
        for script in [
            "((echo '(('); touch marker) # ))\n",
            "((echo '(( '); touch marker) # ))\n",
            "((echo \"((\"); touch marker) # ))\n",
        ] {
            let program =
                parse_script(script, ShellDialect::Bash).expect("nested subshell should parse");
            let commands = collect_commands(&program);
            assert!(
                commands.contains(&vec!["touch".to_string(), "marker".to_string()]),
                "{script:?}: {commands:?}"
            );
            assert!(
                collect_arithmetic_commands(&program).is_empty(),
                "{script:?}"
            );
        }

        // Quoted parentheses stay opaque to depth while their quote text is preserved.
        let program = parse_script("((x = '((1))'))\n", ShellDialect::Bash)
            .expect("quoted arithmetic command should parse");
        assert_eq!(
            collect_arithmetic_commands(&program),
            vec!["x = '((1))'".to_string()]
        );

        let program = parse_script("echo $(( \"((2))\" ))\n", ShellDialect::Bash)
            .expect("quoted arithmetic expansion should parse");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$((\"((2))\"))".to_string()]]
        );

        // Normal arithmetic with parenthesized terms remains unchanged.
        let program = parse_script("((1 + (2))); echo $((3 + (4)))\n", ShellDialect::Bash)
            .expect("parenthesized arithmetic should parse");
        assert_eq!(
            collect_arithmetic_commands(&program),
            vec!["1 + (2)".to_string()]
        );
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "$((3 + (4)))".to_string()]]
        );
    }

    #[test]
    fn continued_numeric_fd_redirects_keep_following_commands() {
        let program = parse_script("2\\\n>out touch marker\n", ShellDialect::Bash)
            .expect("continued fd redirect should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::StdoutTruncate);
        assert_eq!(redirect.target.display_text(), "out");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );

        let redirect = first_redirect("2\\\n>>out touch marker\n");
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::StdoutAppend);
        assert_eq!(redirect.target.display_text(), "out");

        let redirect = first_redirect("2\\\n<in touch marker\n");
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::Stdin);
        assert_eq!(redirect.target.display_text(), "in");

        let script = "cat 2\\\n<<EOF\nhi\nEOF\ntouch marker\n";
        let program =
            parse_script(script, ShellDialect::Bash).expect("continued fd heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        let script = "cat 2\\\n<<-EOF\n\thi\n\tEOF\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("continued fd strip heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // Non-continuation numeric redirects still parse as fd redirects, while a
        // bare descriptor digit remains an ordinary argument.
        let program = parse_script("2>log touch marker\n", ShellDialect::Bash)
            .expect("ordinary fd redirect should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(2));
        assert_eq!(redirect.kind, RedirectKind::StdoutTruncate);
        assert_eq!(redirect.target.display_text(), "log");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );

        let program =
            parse_script("echo 2\n", ShellDialect::Bash).expect("argument digit should parse");
        let command = first_command(&program);
        assert_eq!(command.args[0].display_text(), "2");
        assert!(command.redirects.is_empty());
    }

    #[test]
    fn continued_pipeline_negation_skips_logical_whitespace() {
        for script in ["!\\\n touch marker\n", "!\\\n\\\n touch marker\n"] {
            let program =
                parse_script(script, ShellDialect::Bash).expect("continued negation should parse");
            let IrStatement::List(list) = &program.statements[0] else {
                panic!("expected a command list");
            };
            assert!(list.first.negated, "{script:?}");
            assert_eq!(
                collect_commands(&program),
                vec![vec!["touch".to_string(), "marker".to_string()]],
                "{script:?}"
            );
        }

        // A continued redirect boundary keeps `!` as negation and attaches the
        // redirect to the following command.
        let program = parse_script("!\\\n>log touch marker\n", ShellDialect::Bash)
            .expect("continued redirect after negation should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(list.first.negated);
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, None);
        assert_eq!(redirect.kind, RedirectKind::StdoutTruncate);
        assert_eq!(redirect.target.display_text(), "log");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );

        // Normal spaced negation remains a reserved word.
        let program =
            parse_script("! echo hi\n", ShellDialect::Bash).expect("negation should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(list.first.negated);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "hi".to_string()]]
        );

        // Without separating whitespace, `!echo` is an ordinary program word.
        let program = parse_script("!echo hi\n", ShellDialect::Bash).expect("word should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(!list.first.negated);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["!echo".to_string(), "hi".to_string()]]
        );
    }

    #[test]
    fn multi_digit_numeric_fd_redirects_parse_complete_descriptor() {
        let program = parse_script("12\\\n>log touch marker\n", ShellDialect::Bash)
            .expect("continued multi-digit fd redirect should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(12));
        assert_eq!(redirect.kind, RedirectKind::StdoutTruncate);
        assert_eq!(redirect.target.display_text(), "log");
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );

        let cases = [
            ("12>log touch marker\n", RedirectKind::StdoutTruncate, "log"),
            ("12>>log touch marker\n", RedirectKind::StdoutAppend, "log"),
            ("12<in touch marker\n", RedirectKind::Stdin, "in"),
            (
                "1\\\n2>log touch marker\n",
                RedirectKind::StdoutTruncate,
                "log",
            ),
            (
                "12\\\n>>log touch marker\n",
                RedirectKind::StdoutAppend,
                "log",
            ),
            ("12\\\n<in touch marker\n", RedirectKind::Stdin, "in"),
        ];
        for (script, kind, target) in cases {
            let program =
                parse_script(script, ShellDialect::Bash).expect("fd redirect should parse");
            let redirect = first_redirect_of(&program);
            assert_eq!(redirect.fd, Some(12), "{script:?}");
            assert_eq!(redirect.kind, kind, "{script:?}");
            assert_eq!(redirect.target.display_text(), target, "{script:?}");
            assert_eq!(
                collect_commands(&program),
                vec![vec!["touch".to_string(), "marker".to_string()]],
                "{script:?}"
            );
        }

        let script = "cat 12<<EOF\nhi\nEOF\ntouch marker\n";
        let program =
            parse_script(script, ShellDialect::Bash).expect("multi-digit fd heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(12));
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        let script = "cat 12\\\n<<-EOF\n\thi\n\tEOF\ntouch marker\n";
        let program = parse_script(script, ShellDialect::Bash)
            .expect("continued multi-digit fd strip heredoc should parse");
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.fd, Some(12));
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "EOF");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("hi\n"));
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["cat".to_string()],
                vec!["touch".to_string(), "marker".to_string()],
            ]
        );

        // Bare digit arguments stay ordinary words, and a preceding non-boundary
        // character keeps digits inside the word rather than forming an fd.
        let program =
            parse_script("echo 12\n", ShellDialect::Bash).expect("argument digits should parse");
        let command = first_command(&program);
        assert_eq!(command.args[0].display_text(), "12");
        assert!(command.redirects.is_empty());

        let program = parse_script("echo foo12>log\n", ShellDialect::Bash)
            .expect("word with trailing digits should parse");
        let command = first_command(&program);
        assert_eq!(command.args[0].display_text(), "foo12");
        assert_eq!(command.redirects.len(), 1);
        assert_eq!(command.redirects[0].fd, None);
        assert_eq!(command.redirects[0].target.display_text(), "log");

        // Descriptors that overflow u32 are rejected instead of truncating.
        for script in ["echo 4294967296>log\n", "echo 99999999999999999999>>log\n"] {
            assert!(
                parse_script(script, ShellDialect::Bash).is_err(),
                "{script:?}"
            );
        }
    }

    #[test]
    fn numeric_descriptor_prefix_before_process_substitution_is_a_word() {
        for (script, is_output) in [
            ("printf '%s' 12<(echo hi)\n", false),
            ("printf '%s' 12<\\\n(echo hi)\n", false),
            ("printf '%s' 12>(echo hi)\n", true),
            ("printf '%s' 12>\\\n(echo hi)\n", true),
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("numeric prefix before process substitution should parse as a word");
            let command = first_command(&program);
            assert!(command.redirects.is_empty(), "{script:?}");
            assert_eq!(
                command
                    .program
                    .as_ref()
                    .map(IrWord::display_text)
                    .as_deref(),
                Some("printf"),
                "{script:?}"
            );
            assert_eq!(command.args.len(), 2, "{script:?}");
            assert_eq!(command.args[0].display_text(), "%s", "{script:?}");
            let parts = &command.args[1].parts;
            assert_eq!(parts.len(), 2, "{script:?}: {parts:?}");
            assert_eq!(
                parts[0],
                IrWordPart::Literal("12".to_string()),
                "{script:?}"
            );
            let IrWordPart::ProcessSub {
                is_output: actual_output,
                program: nested,
            } = &parts[1]
            else {
                panic!("expected process substitution: {script:?}: {parts:?}");
            };
            assert_eq!(*actual_output, is_output, "{script:?}");
            assert_eq!(
                collect_commands(nested),
                vec![vec!["echo".to_string(), "hi".to_string()]],
                "{script:?}"
            );
        }
    }

    #[test]
    fn numeric_redirects_adjacent_to_compound_closes_attach_to_compound() {
        fn collect_compound_redirects(stmt: &IrStatement, out: &mut Vec<IrRedirect>) {
            match stmt {
                IrStatement::List(list) => {
                    for pipeline in std::iter::once(&list.first)
                        .chain(list.rest.iter().map(|(_, pipeline)| pipeline))
                    {
                        for element in &pipeline.elements {
                            if let IrPipelineElement::Compound { stmt, redirects } = element {
                                out.extend(redirects.iter().cloned());
                                collect_compound_redirects(stmt, out);
                            }
                        }
                    }
                }
                IrStatement::If(ir_if) => {
                    for (condition, body) in &ir_if.branches {
                        for stmt in condition.statements.iter().chain(body.statements.iter()) {
                            collect_compound_redirects(stmt, out);
                        }
                    }
                    if let Some(else_branch) = &ir_if.else_branch {
                        for stmt in &else_branch.statements {
                            collect_compound_redirects(stmt, out);
                        }
                    }
                }
                IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                    for stmt in &ir_for.body.statements {
                        collect_compound_redirects(stmt, out);
                    }
                }
                IrStatement::ArithmeticFor { body, .. } => {
                    for stmt in &body.statements {
                        collect_compound_redirects(stmt, out);
                    }
                }
                IrStatement::Repeat(rep) => {
                    for stmt in &rep.body.statements {
                        collect_compound_redirects(stmt, out);
                    }
                }
                IrStatement::While(lp) | IrStatement::Until(lp) => {
                    for stmt in lp
                        .condition
                        .statements
                        .iter()
                        .chain(lp.body.statements.iter())
                    {
                        collect_compound_redirects(stmt, out);
                    }
                }
                IrStatement::Case(ir_case) => {
                    for arm in &ir_case.arms {
                        for stmt in &arm.body.statements {
                            collect_compound_redirects(stmt, out);
                        }
                    }
                }
                IrStatement::Function(func) => collect_compound_redirects(&func.body, out),
                IrStatement::Coproc { body, .. } => collect_compound_redirects(body, out),
                IrStatement::Trap(trap) => {
                    if let crate::ir::TrapAction::Handler(prog) = &trap.action {
                        for stmt in &prog.statements {
                            collect_compound_redirects(stmt, out);
                        }
                    }
                }
                IrStatement::Subshell(program) | IrStatement::BraceGroup(program) => {
                    for stmt in &program.statements {
                        collect_compound_redirects(stmt, out);
                    }
                }
                _ => {}
            }
        }

        for dialect in [ShellDialect::Sh, ShellDialect::Bash] {
            for (script, fd, kind, target) in [
                (
                    "(echo ok)2>err",
                    Some(2),
                    RedirectKind::StdoutTruncate,
                    "err",
                ),
                (
                    "(echo ok) 2>err",
                    Some(2),
                    RedirectKind::StdoutTruncate,
                    "err",
                ),
                ("(echo ok)2>&1", Some(2), RedirectKind::DupOut, "1"),
                (
                    "(echo ok)12>>log",
                    Some(12),
                    RedirectKind::StdoutAppend,
                    "log",
                ),
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err}"));
                let mut redirects = Vec::new();
                for stmt in &program.statements {
                    collect_compound_redirects(stmt, &mut redirects);
                }
                assert_eq!(redirects.len(), 1, "{dialect}: {script:?}");
                assert_eq!(redirects[0].fd, fd, "{dialect}: {script:?}");
                assert_eq!(redirects[0].kind, kind, "{dialect}: {script:?}");
                assert_eq!(
                    redirects[0].target.display_text(),
                    target,
                    "{dialect}: {script:?}"
                );
                assert_eq!(
                    collect_commands(&program),
                    vec![vec!["echo".to_string(), "ok".to_string()]],
                    "{dialect}: {script:?}"
                );
            }
        }

        for script in [
            "( (echo ok)2>err )",
            "{ (echo ok)2>err; }",
            "if true; then (echo ok)2>err; fi",
            "for x in a; do (echo ok)2>err; done",
            "while true; do (echo ok)2>&1; done",
            "trap '(echo ok)2>err' EXIT",
            "trap '(echo ok)2>&1' EXIT",
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("{script:?}: {err}"));
            let mut redirects = Vec::new();
            for stmt in &program.statements {
                collect_compound_redirects(stmt, &mut redirects);
            }
            assert_eq!(redirects.len(), 1, "{script:?}: {redirects:?}");
            assert_eq!(redirects[0].fd, Some(2), "{script:?}");
        }

        // Adjacent statements without a separator still reject: the numeric
        // redirect attaches to the compound command instead of loosening the
        // statement-separator check.
        for script in [
            "(echo ok)2>err echo next",
            "(echo ok)2>err (echo next)",
            "trap '(echo ok)2>err echo next' EXIT",
            "trap '(echo ok)2>&1 echo next' EXIT",
        ] {
            assert!(
                parse_script(script, ShellDialect::Bash).is_err(),
                "{script:?} must still require a statement separator"
            );
        }
        for script in [
            "(echo ok)2>err; echo next",
            "trap '(echo ok)2>err; echo next' EXIT",
            "{ (echo ok)2>err; }",
        ] {
            parse_script(script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        }
    }

    #[test]
    fn duplicate_redirect_operand_digits_are_not_fd_prefixes() {
        let program = parse_script("echo hi 2>&01>out", ShellDialect::Bash)
            .expect("duplicated descriptor operand followed by redirect should parse");
        let command = first_command(&program);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "hi".to_string()]]
        );
        assert_eq!(command.redirects.len(), 2);
        assert_eq!(command.redirects[0].fd, Some(2));
        assert_eq!(command.redirects[0].kind, RedirectKind::DupOut);
        assert_eq!(command.redirects[0].target.display_text(), "01");
        assert_eq!(command.redirects[1].fd, None);
        assert_eq!(command.redirects[1].kind, RedirectKind::StdoutTruncate);
        assert_eq!(command.redirects[1].target.display_text(), "out");

        let program = parse_script("echo hi >&01>out", ShellDialect::Bash)
            .expect("bare duplicated output redirect operand should parse");
        let command = first_command(&program);
        assert_eq!(command.redirects.len(), 2);
        assert_eq!(command.redirects[0].fd, None);
        assert_eq!(command.redirects[0].kind, RedirectKind::DupOut);
        assert_eq!(command.redirects[0].target.display_text(), "01");
        assert_eq!(command.redirects[1].fd, None);
        assert_eq!(command.redirects[1].kind, RedirectKind::StdoutTruncate);
        assert_eq!(command.redirects[1].target.display_text(), "out");

        let cases = [
            ("echo hi 2>&1", Some(2), RedirectKind::DupOut, "1"),
            ("echo hi 2>&-", Some(2), RedirectKind::DupOut, "-"),
            ("echo hi 2>&file", Some(2), RedirectKind::DupOut, "file"),
            (
                "echo hi 2>file",
                Some(2),
                RedirectKind::StdoutTruncate,
                "file",
            ),
            ("echo hi 2>& 1", Some(2), RedirectKind::DupOut, "1"),
        ];
        for (script, fd, kind, target) in cases {
            let program =
                parse_script(script, ShellDialect::Bash).expect("descriptor redirect should parse");
            let command = first_command(&program);
            assert_eq!(command.redirects.len(), 1, "{script:?}");
            assert_eq!(command.redirects[0].fd, fd, "{script:?}");
            assert_eq!(command.redirects[0].kind, kind, "{script:?}");
            assert_eq!(
                command.redirects[0].target.display_text(),
                target,
                "{script:?}"
            );
        }
    }

    #[test]
    fn unquoted_dash_after_dup_redirect_splits_following_words() {
        let program = parse_script(">&-touch true\n", ShellDialect::Bash)
            .expect("descriptor close followed by adjacent command should parse");
        let command = first_command(&program);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "true".to_string()]]
        );
        assert_eq!(command.redirects.len(), 1);
        assert_eq!(command.redirects[0].fd, None);
        assert_eq!(command.redirects[0].kind, RedirectKind::DupOut);
        assert_eq!(command.redirects[0].target.display_text(), "-");
        assert_eq!(
            command.redirects[0].target.parts,
            vec![IrWordPart::Literal("-".to_string())]
        );
        assert_eq!(
            command
                .program
                .as_ref()
                .map(IrWord::display_text)
                .as_deref(),
            Some("touch")
        );
        assert_eq!(command.args.len(), 1);
        assert_eq!(command.args[0].display_text(), "true");

        let program = parse_script("2>&-file arg\n", ShellDialect::Bash)
            .expect("numeric descriptor close followed by adjacent command should parse");
        let command = first_command(&program);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["file".to_string(), "arg".to_string()]]
        );
        assert_eq!(command.redirects.len(), 1);
        assert_eq!(command.redirects[0].fd, Some(2));
        assert_eq!(command.redirects[0].kind, RedirectKind::DupOut);
        assert_eq!(command.redirects[0].target.display_text(), "-");

        let program = parse_script("echo ok >&-file\n", ShellDialect::Bash)
            .expect("adjacent word after descriptor close joins command arguments");
        let command = first_command(&program);
        assert_eq!(
            command
                .program
                .as_ref()
                .map(IrWord::display_text)
                .as_deref(),
            Some("echo")
        );
        assert_eq!(
            command
                .args
                .iter()
                .map(IrWord::display_text)
                .collect::<Vec<_>>(),
            vec!["ok".to_string(), "file".to_string()]
        );
        assert_eq!(command.redirects[0].target.display_text(), "-");

        let program = parse_script("cat <&-file\n", ShellDialect::Bash)
            .expect("input descriptor close followed by adjacent word should parse");
        let command = first_command(&program);
        assert_eq!(
            command
                .program
                .as_ref()
                .map(IrWord::display_text)
                .as_deref(),
            Some("cat")
        );
        assert_eq!(
            command
                .args
                .iter()
                .map(IrWord::display_text)
                .collect::<Vec<_>>(),
            vec!["file".to_string()]
        );
        assert_eq!(command.redirects[0].kind, RedirectKind::DupIn);
        assert_eq!(command.redirects[0].target.display_text(), "-");

        let program = parse_script("echo hi >&-01>out\n", ShellDialect::Bash)
            .expect("split close target should allow a following descriptor redirect");
        let command = first_command(&program);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["echo".to_string(), "hi".to_string()]]
        );
        assert_eq!(command.redirects.len(), 2);
        assert_eq!(command.redirects[0].kind, RedirectKind::DupOut);
        assert_eq!(command.redirects[0].target.display_text(), "-");
        assert_eq!(command.redirects[1].fd, Some(1));
        assert_eq!(command.redirects[1].kind, RedirectKind::StdoutTruncate);
        assert_eq!(command.redirects[1].target.display_text(), "out");

        // Exact close, descriptor moves, and quoted/escaped leading dashes keep
        // their existing operand structure.
        for script in ["echo ok >&-\n", "echo ok 2>&-\n"] {
            let program =
                parse_script(script, ShellDialect::Bash).expect("exact close should parse");
            let command = first_command(&program);
            assert_eq!(command.redirects.len(), 1, "{script:?}");
            assert_eq!(
                command.redirects[0].kind,
                RedirectKind::DupOut,
                "{script:?}"
            );
            assert_eq!(
                command.redirects[0].target.display_text(),
                "-",
                "{script:?}"
            );
            assert_eq!(command.args.len(), 1, "{script:?}");
            assert_eq!(command.args[0].display_text(), "ok", "{script:?}");
        }

        let redirect = first_redirect("echo ok >&2-");
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "2-");

        let redirect = first_redirect("echo ok 1>&report");
        assert_eq!(redirect.fd, Some(1));
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "report");

        let redirect = first_redirect("echo ok >&\"-report\"");
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "-report");
        assert!(matches!(
            redirect.target.parts.first(),
            Some(IrWordPart::DoubleQuoted(_))
        ));

        let redirect = first_redirect("echo ok >&\\-report");
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "-report");
        assert!(matches!(
            redirect.target.parts.first(),
            Some(IrWordPart::SingleQuoted(text)) if text == "-"
        ));
    }

    #[test]
    fn whitespace_before_unquoted_dash_after_dup_redirect_splits_following_words() {
        let cases = [
            (
                ">& -touch true\n",
                None,
                RedirectKind::DupOut,
                "touch",
                "true",
            ),
            (
                ">&\t-touch true\n",
                None,
                RedirectKind::DupOut,
                "touch",
                "true",
            ),
            (
                "2>& -file arg\n",
                Some(2),
                RedirectKind::DupOut,
                "file",
                "arg",
            ),
            ("<& -file arg\n", None, RedirectKind::DupIn, "file", "arg"),
            (
                ">& \\\n-touch true\n",
                None,
                RedirectKind::DupOut,
                "touch",
                "true",
            ),
            (
                "2>&\t\\\n-file arg\n",
                Some(2),
                RedirectKind::DupOut,
                "file",
                "arg",
            ),
        ];
        for (script, fd, kind, program_name, arg) in cases {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("horizontal whitespace before descriptor close should parse");
            let command = first_command(&program);
            assert_eq!(
                collect_commands(&program),
                vec![vec![program_name.to_string(), arg.to_string()]],
                "{script:?}"
            );
            assert_eq!(command.redirects.len(), 1, "{script:?}");
            assert_eq!(command.redirects[0].fd, fd, "{script:?}");
            assert_eq!(command.redirects[0].kind, kind, "{script:?}");
            assert_eq!(
                command.redirects[0].target.display_text(),
                "-",
                "{script:?}"
            );
            assert_eq!(
                command
                    .program
                    .as_ref()
                    .map(IrWord::display_text)
                    .as_deref(),
                Some(program_name),
                "{script:?}"
            );
            assert_eq!(command.args.len(), 1, "{script:?}");
            assert_eq!(command.args[0].display_text(), arg, "{script:?}");
        }

        // Quoted and escaped leading dashes preceded by space remain operands.
        let redirect = first_redirect("echo ok >& \"-report\"");
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "-report");
        assert!(matches!(
            redirect.target.parts.first(),
            Some(IrWordPart::DoubleQuoted(_))
        ));

        let redirect = first_redirect("echo ok >& \\-report");
        assert_eq!(redirect.kind, RedirectKind::DupOut);
        assert_eq!(redirect.target.display_text(), "-report");
        assert!(matches!(
            redirect.target.parts.first(),
            Some(IrWordPart::SingleQuoted(text)) if text == "-"
        ));
    }

    #[test]
    fn dup_redirect_dash_splitting_is_bash_specific() {
        for dialect in [
            ShellDialect::Sh,
            ShellDialect::Zsh,
            ShellDialect::Dash,
            ShellDialect::Ash,
        ] {
            for (script, target) in [
                ("echo ok >& -report\n", "-report"),
                ("echo ok >&\t-report\n", "-report"),
                ("echo ok >&2-\n", "2-"),
                ("echo ok >&-report\n", "-report"),
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err:?}"));
                let command = first_command(&program);
                assert_eq!(
                    collect_commands(&program),
                    vec![vec!["echo".to_string(), "ok".to_string()]],
                    "{dialect} {script:?}"
                );
                assert_eq!(command.redirects.len(), 1, "{dialect} {script:?}");
                assert_eq!(command.redirects[0].fd, None, "{dialect} {script:?}");
                assert_eq!(
                    command.redirects[0].kind,
                    RedirectKind::DupOut,
                    "{dialect} {script:?}"
                );
                assert_eq!(
                    command.redirects[0].target.display_text(),
                    target,
                    "{dialect} {script:?}"
                );
            }

            let program = parse_script("cat <& -file\n", dialect)
                .expect("non-Bash input descriptor operand should parse");
            let command = first_command(&program);
            assert_eq!(command.redirects.len(), 1, "{dialect}");
            assert_eq!(command.redirects[0].kind, RedirectKind::DupIn, "{dialect}");
            assert_eq!(
                command.redirects[0].target.display_text(),
                "-file",
                "{dialect}"
            );
        }
    }

    #[test]
    fn ansi_c_braced_hex_escape_decodes() {
        for script in [
            "find . $'-\\x{65}xec'\n",
            "find . $'-\\x{165}xec'\n",
            "find . $'-\\x65xec'\n",
        ] {
            let program =
                parse_script(script, ShellDialect::Bash).expect("ANSI-C quote should parse");
            let command = first_command(&program);
            assert_eq!(command.args[0].display_text(), ".", "{script:?}");
            assert_eq!(
                command.args[1].parts,
                vec![IrWordPart::AnsiCQuoted("-exec".to_string())],
                "{script:?}"
            );
            assert_eq!(command.args[1].display_text(), "-exec", "{script:?}");
        }

        // Braced hexadecimal escapes mask to the low byte, so `\x{263A}`
        // decodes to `:`. A masked NUL truncates the remaining bytes.
        let program = parse_script("echo $'\\x{9}\\x{263A}'\n", ShellDialect::Bash)
            .expect("braced hex byte escapes should parse");
        let command = first_command(&program);
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::AnsiCQuoted("\t:".to_string())]
        );

        for script in ["echo $'a\\x{0}b'\n", "echo $'a\\x{100}b'\n"] {
            let program =
                parse_script(script, ShellDialect::Bash).expect("braced NUL escape should parse");
            let command = first_command(&program);
            assert_eq!(
                command.args[0].parts,
                vec![IrWordPart::AnsiCQuoted("a".to_string())],
                "{script:?}"
            );
        }

        // Malformed braced escapes, overflow, and non-ASCII bytes are rejected.
        for script in [
            "echo $'\\x{}'\n",
            "echo $'\\x{zz}'\n",
            "echo $'\\x{65'\n",
            "echo $'\\x{1234567}'\n",
            "echo $'\\x{80}'\n",
            "echo $'\\x{1FF}'\n",
        ] {
            assert!(
                parse_script(script, ShellDialect::Bash).is_err(),
                "{script:?}"
            );
        }
    }

    #[test]
    fn ansi_c_control_escapes_decode_and_truncate_at_nul() {
        // `\c@` produces NUL, which truncates the rest of the ANSI-C word so
        // `find` receives the `-exec` predicate verbatim.
        for script in [
            "find . $'-exec\\c@ignored' echo '{}' \\;\n",
            "find . $'-exec\\x00ignored' echo '{}' \\;\n",
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("ANSI-C control escape should parse");
            let command = first_command(&program);
            assert_eq!(
                command.args[1].parts,
                vec![IrWordPart::AnsiCQuoted("-exec".to_string())],
                "{script:?}"
            );
            assert_eq!(command.args[1].display_text(), "-exec", "{script:?}");
        }

        // Other control escapes decode to their control character instead of
        // staying literal.
        for (script, expected) in [
            ("echo $'\\cA'\n", "\u{1}"),
            ("echo $'\\ca'\n", "\u{1}"),
            ("echo $'-exec\\cA'\n", "-exec\u{1}"),
            ("echo $'\\cZ'\n", "\u{1a}"),
            ("echo $'\\c['\n", "\u{1b}"),
            ("echo $'\\c?'\n", "\u{7f}"),
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("ANSI-C control escape should parse");
            let command = first_command(&program);
            assert_eq!(
                command.args[0].parts,
                vec![IrWordPart::AnsiCQuoted(expected.to_string())],
                "{script:?}"
            );
        }

        // Bash consumes both backslashes in `\c\\`, mapping the escaped
        // backslash to 0x1c instead of leaving an extra literal backslash.
        for (script, expected) in [
            ("echo $'\\c\\\\'\n", "\u{1c}"),
            ("echo $'a\\c\\\\b'\n", "a\u{1c}b"),
            ("echo $'\\c\\A'\n", "\u{1c}A"),
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .expect("ANSI-C control escape should parse");
            let command = first_command(&program);
            assert_eq!(
                command.args[0].parts,
                vec![IrWordPart::AnsiCQuoted(expected.to_string())],
                "{script:?}"
            );
            assert_eq!(command.args[0].display_text(), expected, "{script:?}");
        }

        // A trailing `\c` without a following character remains literal.
        let program = parse_script("echo $'\\c'\n", ShellDialect::Bash)
            .expect("trailing control escape prefix should parse");
        let command = first_command(&program);
        assert_eq!(
            command.args[0].parts,
            vec![IrWordPart::AnsiCQuoted("\\c".to_string())]
        );
    }

    #[test]
    fn locale_quoted_words_are_dialect_aware() {
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
            let program =
                parse_script("find . $\"-exec\"\n", dialect).expect("locale quote should parse");
            let command = first_command(&program);
            assert_eq!(
                collect_commands(&program),
                vec![vec![
                    "find".to_string(),
                    ".".to_string(),
                    "-exec".to_string()
                ]],
                "{dialect}"
            );
            assert_eq!(
                command.args[1].parts,
                vec![IrWordPart::DoubleQuoted(vec![IrWordPart::Literal(
                    "-exec".to_string()
                )])],
                "{dialect}"
            );
            assert_eq!(command.args[1].display_text(), "-exec", "{dialect}");
            // `find -exec` policy analysis compares argument display text.
            assert!(
                command.args.iter().any(|arg| arg.display_text() == "-exec"),
                "{dialect}"
            );

            // Continued forms preserve locale quoting before and inside the word.
            for script in ["find . $\\\n\"-exec\"\n", "find . $\"-ex\\\nec\"\n"] {
                let program =
                    parse_script(script, dialect).expect("continued locale quote should parse");
                assert_eq!(
                    collect_commands(&program),
                    vec![vec![
                        "find".to_string(),
                        ".".to_string(),
                        "-exec".to_string()
                    ]],
                    "{script:?} {dialect}"
                );
            }

            // Variables and command substitutions inside locale quotes stay structured.
            let program = parse_script("echo $\"$HOME\" $\"$(touch marker)\"\n", dialect)
                .expect("locale quote contents should parse");
            let command = first_command(&program);
            assert_eq!(
                command.args[0].parts,
                vec![IrWordPart::DoubleQuoted(vec![IrWordPart::Variable(
                    VarExpansion {
                        name: "HOME".to_string(),
                        braced: false,
                        modifier: None,
                        suffix: None,
                    }
                )])],
                "{dialect}"
            );
            assert!(command.args[0].has_variable(), "{dialect}");
            assert!(command.args[1].has_command_sub(), "{dialect}");
            assert!(
                matches!(
                    command.args[1].parts.as_slice(),
                    [IrWordPart::DoubleQuoted(parts)]
                        if matches!(parts.as_slice(), [IrWordPart::CommandSub(_)])
                ),
                "{dialect}"
            );
        }

        for dialect in [ShellDialect::Sh, ShellDialect::Dash, ShellDialect::Ash] {
            let program = parse_script("find . $\"-exec\"\n", dialect)
                .expect("POSIX literal dollar should parse");
            let command = first_command(&program);
            assert_eq!(command.args[1].display_text(), "$-exec", "{dialect}");
            assert_eq!(
                collect_commands(&program),
                vec![vec![
                    "find".to_string(),
                    ".".to_string(),
                    "$-exec".to_string()
                ]],
                "{dialect}"
            );
        }
    }

    #[test]
    fn case_pattern_bang_is_literal() {
        let cases = [
            (
                "case x in x|!) echo ok;; esac\n",
                0,
                vec!["x", "!"],
                vec!["echo", "ok"],
            ),
            (
                "case x in !) echo bang;; esac\n",
                0,
                vec!["!"],
                vec!["echo", "bang"],
            ),
            (
                "case x in a) echo a;; !) echo bang;; esac\n",
                1,
                vec!["!"],
                vec!["echo", "bang"],
            ),
            (
                "case x in x|!|y) echo alt;; esac\n",
                0,
                vec!["x", "!", "y"],
                vec!["echo", "alt"],
            ),
            (
                "case x in (!) echo paren;; esac\n",
                0,
                vec!["!"],
                vec!["echo", "paren"],
            ),
        ];

        for (script, arm_index, expected_patterns, expected_body) in cases {
            let program =
                parse_script(script, ShellDialect::Bash).expect("case bang pattern should parse");
            let IrStatement::List(list) = &program.statements[0] else {
                panic!("expected a command list for {script:?}");
            };
            let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
                panic!("expected a compound case statement for {script:?}");
            };
            let IrStatement::Case(ir_case) = stmt.as_ref() else {
                panic!("expected a case statement for {script:?}");
            };
            let arm = &ir_case.arms[arm_index];
            let actual_patterns = arm
                .patterns
                .iter()
                .map(|pattern| pattern.display_text())
                .collect::<Vec<_>>();
            assert_eq!(actual_patterns, expected_patterns, "{script:?}");

            let command = first_command(&arm.body);
            let mut actual_body = vec![command.program.as_ref().expect("program").display_text()];
            actual_body.extend(command.args.iter().map(|arg| arg.display_text()));
            assert_eq!(actual_body, expected_body, "{script:?}");
        }

        // A bang at command start in a case body is still pipeline negation.
        let program = parse_script("case x in x) ! echo neg;; esac\n", ShellDialect::Bash)
            .expect("negated case body should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected a compound case statement");
        };
        let IrStatement::Case(ir_case) = stmt.as_ref() else {
            panic!("expected a case statement");
        };
        let IrStatement::List(body) = &ir_case.arms[0].body.statements[0] else {
            panic!("expected a command list body");
        };
        assert!(body.first.negated);
        let command = first_command(&ir_case.arms[0].body);
        assert_eq!(
            command.program.as_ref().expect("program").display_text(),
            "echo"
        );
        assert_eq!(
            command
                .args
                .iter()
                .map(|arg| arg.display_text())
                .collect::<Vec<_>>(),
            vec!["neg".to_string()]
        );
    }

    #[test]
    fn bang_negation_preserved_in_pipelines_and_extended_tests() {
        let program =
            parse_script("! echo ok | cat\n", ShellDialect::Bash).expect("negated pipeline");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(list.first.negated);
        assert_eq!(
            collect_commands(&program),
            vec![
                vec!["echo".to_string(), "ok".to_string()],
                vec!["cat".to_string()]
            ]
        );

        let program = parse_script("[[ ! -f x ]]\n", ShellDialect::Bash)
            .expect("extended test bang should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected a compound extended test");
        };
        let IrStatement::ExtendedTest(words) = stmt.as_ref() else {
            panic!("expected an extended test statement");
        };
        assert_eq!(
            words
                .iter()
                .map(|word| word.display_text())
                .collect::<Vec<_>>(),
            vec!["!", "-f", "x"]
        );
    }

    #[test]
    fn extended_test_process_substitutions_preserve_operators() {
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
            for (script, expected_output) in [
                ("[[ -e <(touch marker) ]]\n", false),
                ("[[ -e <\\\n(touch marker) ]]\n", false),
                ("[[ -e >(touch marker) ]]\n", true),
                ("[[ -e >\\\n(touch marker) ]]\n", true),
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|e| panic!("{dialect} should parse {script:?}: {e}"));
                let words = extended_test_words(&program);
                assert_eq!(
                    words
                        .iter()
                        .map(|word| word.display_text())
                        .collect::<Vec<_>>(),
                    vec![
                        "-e".to_string(),
                        if expected_output {
                            ">(...)".to_string()
                        } else {
                            "<(...)".to_string()
                        }
                    ],
                    "{dialect}: {script:?}"
                );
                let IrWordPart::ProcessSub {
                    is_output,
                    program: inner,
                } = &words[1].parts[0]
                else {
                    panic!(
                        "expected process substitution in {dialect} {script:?}: {:?}",
                        words[1].parts
                    );
                };
                assert_eq!(*is_output, expected_output, "{dialect}: {script:?}");
                assert_eq!(
                    collect_commands(inner),
                    vec![vec!["touch".to_string(), "marker".to_string()]],
                    "{dialect}: {script:?}"
                );
                assert!(
                    program.collect_dynamic_expressions().iter().any(|expr| {
                        matches!(
                            &expr.kind,
                            DynamicKind::ProcessSubstitution { is_output: out }
                                if *out == expected_output
                        )
                    }),
                    "{dialect}: {script:?}"
                );
            }
        }

        // Extended test operators, grouping parentheses, and command
        // substitutions keep their structure around process substitutions.
        let script =
            "[[ ( -f x ) && a < b && a > b && $x =~ ^a && $(echo nested) == y && -e <(touch marker) ]]\n";
        let program = parse_script(script, ShellDialect::Bash).expect("extended test should parse");
        let words = extended_test_words(&program);
        assert_eq!(
            words
                .iter()
                .map(|word| word.display_text())
                .collect::<Vec<_>>(),
            vec![
                "(", "-f", "x", ")", "&&", "a", "<", "b", "&&", "a", ">", "b", "&&", "$x", "=~",
                "^a", "&&", "$(...)", "==", "y", "&&", "-e", "<(...)"
            ],
            "{script:?}"
        );
        let command_sub_word = words
            .iter()
            .find(|word| {
                word.parts
                    .iter()
                    .any(|part| matches!(part, IrWordPart::CommandSub(_)))
            })
            .expect("expected command substitution word");
        let IrWordPart::CommandSub(inner) = &command_sub_word.parts[0] else {
            panic!(
                "expected command substitution: {:?}",
                command_sub_word.parts
            );
        };
        assert_eq!(
            collect_commands(inner),
            vec![vec!["echo".to_string(), "nested".to_string()]],
            "{script:?}"
        );
    }

    #[test]
    fn paren_substitutions_ignore_comment_delimiters() {
        // A `)` inside a comment must not end the substitution, and commands
        // after the comment newline must remain inside the nested program.
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
            let script = "[[ -e <(true; # ) (\ntouch marker\n) ]]\n";
            let program = parse_script(script, dialect)
                .unwrap_or_else(|e| panic!("{dialect} should parse {script:?}: {e}"));
            let words = extended_test_words(&program);
            assert_eq!(
                words
                    .iter()
                    .map(|word| word.display_text())
                    .collect::<Vec<_>>(),
                vec!["-e".to_string(), "<(...)".to_string()],
                "{dialect}: {script:?}"
            );
            let IrWordPart::ProcessSub {
                is_output: false,
                program: inner,
            } = &words[1].parts[0]
            else {
                panic!(
                    "expected process substitution in {dialect}: {:?}",
                    words[1].parts
                );
            };
            assert_eq!(
                collect_commands(inner),
                vec![
                    vec!["true".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ],
                "{dialect}: {script:?}"
            );
        }

        // The same comment rule applies to command substitutions in every
        // dialect that allows shell comments, including parens in the comment.
        for dialect in [
            ShellDialect::Sh,
            ShellDialect::Bash,
            ShellDialect::Zsh,
            ShellDialect::Dash,
            ShellDialect::Ash,
        ] {
            let script = "echo $(true; # ( )\ntouch marker\n)\n";
            let program = parse_script(script, dialect)
                .unwrap_or_else(|e| panic!("{dialect} should parse {script:?}: {e}"));
            let command = first_command(&program);
            assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
            let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
                panic!(
                    "expected command substitution in {dialect}: {:?}",
                    command.args[0].parts
                );
            };
            assert_eq!(
                collect_commands(inner),
                vec![
                    vec!["true".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ],
                "{dialect}: {script:?}"
            );
        }

        // Word-internal `#`, escaped hashes, and quoted hashes do not start
        // comments, so a following `)` still closes the substitution.
        for (script, expected_inner) in [
            (
                "echo $(echo foo#)\n",
                vec![vec!["echo".to_string(), "foo#".to_string()]],
            ),
            (
                "echo $(echo \\#)\n",
                vec![vec!["echo".to_string(), "#".to_string()]],
            ),
            (
                "echo $(echo \"#)\")\n",
                vec![vec!["echo".to_string(), "#)".to_string()]],
            ),
            (
                "echo $(echo '#)')\n",
                vec![vec!["echo".to_string(), "#)".to_string()]],
            ),
            (
                "echo $(echo a$(echo b)#)\n",
                vec![vec!["echo".to_string(), "a$(...)#".to_string()]],
            ),
            (
                "echo $(echo a<(echo b)#)\n",
                vec![vec!["echo".to_string(), "a<(...)#".to_string()]],
            ),
            (
                "echo $(echo a$((1))#)\n",
                vec![vec!["echo".to_string(), "a$((1))#".to_string()]],
            ),
        ] {
            let program = parse_script(script, ShellDialect::Bash)
                .unwrap_or_else(|e| panic!("Bash should parse {script:?}: {e}"));
            let command = first_command(&program);
            let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
                panic!("expected command substitution in {script:?}");
            };
            assert_eq!(collect_commands(inner), expected_inner, "{script:?}");
        }

        // A line continuation before `#` leaves the word-boundary state intact.
        let script = "echo $(\\\n# )\ntouch marker\n)\n";
        let program =
            parse_script(script, ShellDialect::Bash).expect("continued comment should parse");
        let command = first_command(&program);
        let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
            panic!("expected command substitution");
        };
        assert_eq!(
            collect_commands(inner),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );
    }

    #[test]
    fn parameter_modifier_hashes_inside_paren_substitutions_are_literal() {
        // A `#` inside `${...}` modifier text is literal even at a word
        // boundary, so it must not comment out the closing `}` or `)`.
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Sh] {
            for (script, expected_modifier) in [
                ("echo $(echo ${v:-a #})\n", "a #"),
                ("echo $(echo ${v:- #})\n", " #"),
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|e| panic!("{dialect} should parse {script:?}: {e}"));
                let command = first_command(&program);
                assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
                let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
                    panic!("expected command substitution in {dialect}: {script:?}");
                };
                let inner_command = first_command(inner);
                assert_eq!(inner_command.args.len(), 1, "{dialect}: {script:?}");
                let IrWordPart::Variable(variable) = &inner_command.args[0].parts[0] else {
                    panic!("expected parameter expansion in {dialect}: {script:?}");
                };
                assert_eq!(variable.name, "v", "{dialect}: {script:?}");
                let Some(VarModifier::Default(parts)) = &variable.modifier else {
                    panic!("expected default modifier in {dialect}: {script:?}");
                };
                assert_eq!(
                    IrWord {
                        parts: parts.clone()
                    }
                    .display_text(),
                    expected_modifier,
                    "{dialect}: {script:?}"
                );
            }

            // Nested braced modifiers and quoted hashes remain literal while
            // their matching `}` and `)` still close.
            for script in [
                "echo $(echo ${v:-${w:-a #}})\n",
                "echo $(echo ${v:-${w:- #}})\n",
                "echo $(echo ${v:-'a #'})\n",
                "echo $(echo ${v:-\"a #\"})\n",
                "echo $(echo ${v:-'a #)'})\n",
                "echo $(echo ${v:-\"a #)\"})\n",
                "echo $(echo ${v:-'}'})\n",
                "echo $(echo ${v:-\"}\"})\n",
                "echo $(echo ${v:-a)})\n",
                "echo $(echo ${v:-a ( b #})\n",
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|e| panic!("{dialect} should parse {script:?}: {e}"));
                let command = first_command(&program);
                assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
                let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
                    panic!("expected command substitution in {dialect}: {script:?}");
                };
                let inner_command = first_command(inner);
                assert_eq!(inner_command.args.len(), 1, "{dialect}: {script:?}");
                assert!(
                    matches!(
                        inner_command.args[0].parts.as_slice(),
                        [IrWordPart::Variable(variable)]
                            if variable.name == "v" && variable.modifier.is_some()
                    ),
                    "{dialect}: {script:?}: {:?}",
                    inner_command.args[0].parts
                );
            }

            // Comments after the closed parameter expansion still skip the
            // remainder of their line inside the substitution.
            let script = "echo $(echo ${v:-a} # )\ntouch marker\n)\n";
            let program = parse_script(script, dialect)
                .unwrap_or_else(|e| panic!("{dialect} should parse {script:?}: {e}"));
            let command = first_command(&program);
            let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
                panic!("expected command substitution in {dialect}: {script:?}");
            };
            assert_eq!(
                collect_commands(inner),
                vec![
                    vec!["echo".to_string(), "$v".to_string()],
                    vec!["touch".to_string(), "marker".to_string()],
                ],
                "{dialect}: {script:?}"
            );
        }
    }

    #[test]
    fn bang_is_reserved_only_at_pipeline_start() {
        // A `!` after an argument stays an argument even before a redirect boundary.
        let program = parse_script("printf '%s' !>log\n", ShellDialect::Bash)
            .expect("non-leading bang argument should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(!list.first.negated);
        let command = first_command(&program);
        assert_eq!(
            command.program.as_ref().expect("program").display_text(),
            "printf"
        );
        assert_eq!(
            command
                .args
                .iter()
                .map(|arg| arg.display_text())
                .collect::<Vec<_>>(),
            vec!["%s".to_string(), "!".to_string()]
        );
        assert_eq!(command.redirects.len(), 1);
        assert_eq!(command.redirects[0].target.display_text(), "log");
        assert_eq!(command.redirects[0].kind, RedirectKind::StdoutTruncate);

        // At pipeline start, `!` before a redirect is still negation.
        let program = parse_script("!>log touch marker\n", ShellDialect::Bash)
            .expect("leading bang redirect should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(list.first.negated);
        assert_eq!(
            collect_commands(&program),
            vec![vec!["touch".to_string(), "marker".to_string()]]
        );
        let redirect = first_redirect_of(&program);
        assert_eq!(redirect.target.display_text(), "log");
        assert_eq!(redirect.kind, RedirectKind::StdoutTruncate);

        // A keyword-looking argument does not make a following `!` reserved.
        let program = parse_script("echo then ! foo\n", ShellDialect::Bash)
            .expect("keyword-like argument should keep bang as an argument");
        assert_eq!(
            collect_commands(&program),
            vec![vec![
                "echo".to_string(),
                "then".to_string(),
                "!".to_string(),
                "foo".to_string()
            ]]
        );

        // List and control-structure pipeline positions still reserve `!`.
        let program = parse_script("true && ! false\n", ShellDialect::Bash)
            .expect("bang after list operator should negate");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        assert!(!list.first.negated);
        assert!(list.rest[0].1.negated);

        let program = parse_script("while ! false; do true; done\n", ShellDialect::Bash)
            .expect("bang in while condition should negate");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected a compound while statement");
        };
        let IrStatement::While(loop_stmt) = stmt.as_ref() else {
            panic!("expected while statement");
        };
        let IrStatement::List(condition) = &loop_stmt.condition.statements[0] else {
            panic!("expected while condition list");
        };
        assert!(condition.first.negated);

        let program = parse_script("repeat 3 do ! echo hi; done\n", ShellDialect::Zsh)
            .expect("bang in repeat body should negate");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected a compound repeat statement");
        };
        let IrStatement::Repeat(repeat) = stmt.as_ref() else {
            panic!("expected repeat statement");
        };
        let IrStatement::List(body) = &repeat.body.statements[0] else {
            panic!("expected repeat body list");
        };
        assert!(body.first.negated);

        let program = parse_script("for x do ! true; done\n", ShellDialect::Bash)
            .expect("bang in for body should negate");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected a compound for statement");
        };
        let IrStatement::For(for_stmt) = stmt.as_ref() else {
            panic!("expected for statement");
        };
        let IrStatement::List(body) = &for_stmt.body.statements[0] else {
            panic!("expected for body list");
        };
        assert!(body.first.negated);
    }

    #[test]
    fn function_compound_bodies_reserve_bang_negation() {
        let script = "function f if ! touch marker; then echo ok; fi; f";
        let program =
            parse_script(script, ShellDialect::Bash).expect("function if body should parse");
        let mut commands = Vec::new();
        collect_program_pipeline_commands(&program, &mut commands);
        assert_eq!(
            commands,
            vec![
                (true, vec!["touch".to_string(), "marker".to_string()]),
                (false, vec!["echo".to_string(), "ok".to_string()]),
                (false, vec!["f".to_string()]),
            ],
            "{script:?}"
        );

        for body in [
            "case x in x) ! touch marker;; esac",
            "for x in a; do ! touch marker; done",
            "while ! touch marker; do echo ok; done",
            "until ! touch marker; do echo ok; done",
        ] {
            let script = format!("function f {body}; f");
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|e| panic!("{script:?}: {e}"));
            let mut commands = Vec::new();
            collect_program_pipeline_commands(&program, &mut commands);
            assert!(
                commands.contains(&(true, vec!["touch".to_string(), "marker".to_string()])),
                "{script:?}: {commands:?}"
            );
            assert!(
                commands
                    .iter()
                    .all(|(_, words)| words.first().map(String::as_str) != Some("!")),
                "{script:?}: {commands:?}"
            );
        }
    }

    #[test]
    fn repeat_lookahead_requires_adjacent_brace_group() {
        for dialect in [ShellDialect::Bash, ShellDialect::Sh] {
            for script in [
                "repeat() { echo ok; }; repeat 3; { echo done; }",
                "repeat() { echo ok; }\nrepeat 3\n{ echo done; }\n",
            ] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|e| panic!("{dialect} should accept {script:?}: {e}"));
                assert_eq!(
                    collect_commands(&program),
                    vec![
                        vec!["repeat".to_string(), "3".to_string()],
                        vec!["echo".to_string(), "done".to_string()]
                    ],
                    "{dialect} should parse the brace group independently in {script:?}"
                );
            }
            for script in [
                "repeat 3 { echo hi; }",
                "repeat \"$COUNT\" do echo hi; done",
                "repeat $COUNT do echo hi; done",
                "repeat \"$COUNT\" { echo hi; }",
                "repeat $COUNT { echo hi; }",
            ] {
                assert!(
                    parse_script(script, dialect).is_err(),
                    "{dialect} should reject repeat loop syntax in {script:?}"
                );
            }
        }

        for script in ["repeat 3 { echo hi; }", "repeat 3 do echo hi; done"] {
            let program = parse_script(script, ShellDialect::Zsh)
                .unwrap_or_else(|e| panic!("Zsh should accept {script:?}: {e}"));
            let IrStatement::List(list) = &program.statements[0] else {
                panic!("expected a command list");
            };
            let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
                panic!("expected a compound repeat statement");
            };
            let IrStatement::Repeat(repeat) = stmt.as_ref() else {
                panic!("expected repeat statement");
            };
            assert_eq!(repeat.count.display_text(), "3");
            assert_eq!(
                collect_commands(&repeat.body),
                vec![vec!["echo".to_string(), "hi".to_string()]]
            );
        }
        assert!(parse_script("repeat ; do echo; done", ShellDialect::Zsh).is_err());
    }

    #[test]
    fn heredoc_body_safeguards_reject_nul_charge_bytes_and_queue_bodies() {
        // Raw NUL is rejected globally, including quoted and unquoted heredoc bodies.
        for script in [
            "cat <<'EOF'\nbefore\0after\nEOF\n",
            "cat <<EOF\nbefore\0after\nEOF\n",
            "cat <<-EOF\n\t\0\n\tEOF\n",
            "echo ok # comment \0\n",
        ] {
            let err =
                parse_script(script, ShellDialect::Bash).expect_err("raw NUL must be rejected");
            assert!(err.message.contains("NUL"), "{script:?}: {err}");
        }

        // Quoted heredoc body bytes consume work budget consistently, so one
        // oversized physical line is rejected rather than charged as a single unit.
        let mut oversized = String::from("cat <<'EOF'\n");
        oversized.push_str(&"a".repeat(super::MAX_PARSE_WORK + 1024));
        oversized.push_str("\nEOF\n");
        let err = parse_script(&oversized, ShellDialect::Bash)
            .expect_err("oversized quoted heredoc body must exceed work budget");
        assert!(err.message.contains("work budget"), "{err}");

        // Multiple heredocs queued on one line retain delimiter/body token order.
        let count = 64usize;
        let mut script = String::from("cat");
        for idx in 0..count {
            script.push_str(&format!(" <<D{idx}"));
        }
        script.push('\n');
        for idx in 0..count {
            script.push_str(&format!("body-{idx}\nD{idx}\n"));
        }
        let program =
            parse_script(&script, ShellDialect::Bash).expect("queued heredocs should parse");
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected a command list");
        };
        let IrPipelineElement::Command(command) = &list.first.elements[0] else {
            panic!("expected a simple command");
        };
        assert_eq!(command.redirects.len(), count);
        for (idx, redirect) in command.redirects.iter().enumerate() {
            assert_eq!(redirect.target.display_text(), format!("D{idx}"));
            let expected_body = format!("body-{idx}\n");
            assert_eq!(
                redirect.here_doc_body.as_deref(),
                Some(expected_body.as_str())
            );
        }
    }

    #[test]
    fn quoted_heredoc_inside_command_substitution_preserves_body_and_closes_substitution() {
        // Literal `${` and `)` lines in a quoted here-document body must not
        // open a parameter expansion or terminate the enclosing substitution.
        let script = "echo \"$(cat <<'END'\n${\n)\nEND\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("quoted heredoc in substitution should parse: {err}"));
        let command = first_command(&program);
        assert_eq!(command.args.len(), 1);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "END");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("${\n)\n"));
        assert_eq!(collect_commands(inner), vec![vec!["cat".to_string()]]);

        // `<<-` strips leading tabs from both body lines and the delimiter.
        let script = "echo \"$(cat <<-'END'\n\t${\n\t)\n\tEND\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("tab-stripping heredoc should parse: {err}"));
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(redirect.kind, RedirectKind::HereDocStrip);
        assert_eq!(redirect.target.display_text(), "END");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("${\n)\n"));

        // Quoted body substitutions stay literal, and scanning resumes with
        // commands after the delimiter line.
        let script = "echo \"$(cat <<'END'\n${\n$(touch marker)\n)\nEND\necho nested\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("heredoc with trailing command should parse: {err}"));
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(
            redirect.here_doc_body.as_deref(),
            Some("${\n$(touch marker)\n)\n")
        );
        assert_eq!(
            collect_commands(inner),
            vec![
                vec!["cat".to_string()],
                vec!["echo".to_string(), "nested".to_string()],
            ]
        );
    }

    #[test]
    fn heredoc_inside_command_substitution_with_trailing_comment() {
        // A comment after the here-document delimiter must not consume the
        // newline that starts the body, or the pending document is skipped at
        // the wrong offset and reported as unterminated.
        let script = "echo \"$(cat <<'END' # note\nEND\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("commented heredoc should parse: {err}"));
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "END");
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(collect_commands(inner), vec![vec!["cat".to_string()]]);

        // Empty body with trailing commands after the delimiter line.
        let script = "echo \"$(cat <<'END' # note\nEND\necho nested\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("commented empty heredoc should parse: {err}"));
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(redirect.here_doc_body.as_deref(), Some(""));
        assert_eq!(
            collect_commands(inner),
            vec![
                vec!["cat".to_string()],
                vec!["echo".to_string(), "nested".to_string()],
            ]
        );

        // Literal parentheses and commands in the body cannot close the
        // enclosing substitution or become inner commands.
        let script = "echo \"$(cat <<'END' # note\n)\n(\n$(touch marker)\nEND\necho nested\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("parenthesized commented heredoc should parse: {err}"));
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(
            redirect.here_doc_body.as_deref(),
            Some(")\n(\n$(touch marker)\n")
        );
        assert_eq!(
            collect_commands(inner),
            vec![
                vec!["cat".to_string()],
                vec!["echo".to_string(), "nested".to_string()],
            ]
        );
    }

    #[test]
    fn unquoted_heredoc_inside_command_substitution_skips_body_and_validates_expansion() {
        // An expanding body with a simple parameter expansion and a literal
        // `)` line still parses and keeps the body text intact.
        let script = "echo \"$(cat <<END\n${HOME}\n)\nEND\n)\"\n";
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("unquoted heredoc in substitution should parse: {err}"));
        let command = first_command(&program);
        let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
            panic!("expected double-quoted word: {:?}", command.args[0].parts);
        };
        let IrWordPart::CommandSub(inner) = &parts[0] else {
            panic!("expected command substitution: {parts:?}");
        };
        let redirect = first_redirect_of(inner);
        assert_eq!(redirect.kind, RedirectKind::HereDoc);
        assert_eq!(redirect.target.display_text(), "END");
        assert_eq!(redirect.here_doc_body.as_deref(), Some("${HOME}\n)\n"));
        assert_eq!(collect_commands(inner), vec![vec!["cat".to_string()]]);

        // Unbalanced braced expansion in an unquoted body is still rejected;
        // command substitution parses and is marked unresolved during lowering.
        let err = parse_script("echo \"$(cat <<END\n${\nEND\n)\"\n", ShellDialect::Bash)
            .expect_err("invalid braced heredoc expansion must be rejected");
        assert!(err.message.contains("dynamic here-document"), "{err}");
        let dynamic = parse_script(
            "echo \"$(cat <<END\n$(touch marker)\nEND\n)\"\n",
            ShellDialect::Bash,
        )
        .expect("dynamic command substitution in heredoc should parse");
        assert!(collect_commands(&dynamic)
            .iter()
            .any(|cmd| cmd.first().map(String::as_str) == Some("echo")));
    }

    #[test]
    fn nested_double_quoted_substitutions_track_inner_quotes_and_parens() {
        for dialect in [ShellDialect::Bash, ShellDialect::Sh] {
            let double_quoted = "echo \"$(echo \"$(echo \")\")\")\"\n";
            let single_quoted = concat!("echo \"", "$(echo \"", "$(echo ')')", "\")\"\n",);
            for (script, expect_double_quoted) in [(double_quoted, true), (single_quoted, false)] {
                let program = parse_script(script, dialect)
                    .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
                let command = first_command(&program);
                assert_eq!(command.args.len(), 1, "{dialect}: {script:?}");
                let IrWordPart::DoubleQuoted(parts) = &command.args[0].parts[0] else {
                    panic!(
                        "expected double-quoted arg in {dialect} for {script:?}: {:?}",
                        command.args[0].parts
                    );
                };
                let IrWordPart::CommandSub(level1) = &parts[0] else {
                    panic!("expected command substitution in {dialect} for {script:?}: {parts:?}");
                };
                let level1_command = first_command(level1);
                let IrWordPart::DoubleQuoted(level1_parts) = &level1_command.args[0].parts[0]
                else {
                    panic!(
                        "expected nested double-quoted arg in {dialect} for {script:?}: {:?}",
                        level1_command.args[0].parts
                    );
                };
                let IrWordPart::CommandSub(level2) = &level1_parts[0] else {
                    panic!(
                        "expected nested command substitution in {dialect} for {script:?}: {level1_parts:?}"
                    );
                };
                let level2_command = first_command(level2);
                assert_eq!(level2_command.args.len(), 1, "{dialect}: {script:?}");
                if expect_double_quoted {
                    assert!(
                        matches!(
                            level2_command.args[0].parts.as_slice(),
                            [IrWordPart::DoubleQuoted(inner)]
                                if matches!(inner.as_slice(), [IrWordPart::Literal(text)] if text == ")")
                        ),
                        "{dialect}: {script:?}: {:?}",
                        level2_command.args[0].parts
                    );
                } else {
                    assert!(
                        matches!(
                            level2_command.args[0].parts.as_slice(),
                            [IrWordPart::SingleQuoted(text)] if text == ")"
                        ),
                        "{dialect}: {script:?}: {:?}",
                        level2_command.args[0].parts
                    );
                }
            }
        }

        // A single-quoted right parenthesis directly inside a substitution
        // does not terminate it.
        let program = parse_script("echo $(echo ')')\n", ShellDialect::Bash)
            .expect("single-quoted paren in substitution should parse");
        let command = first_command(&program);
        let IrWordPart::CommandSub(inner) = &command.args[0].parts[0] else {
            panic!("expected command substitution: {:?}", command.args[0].parts);
        };
        let inner_command = first_command(inner);
        assert_eq!(
            inner_command.args[0].parts,
            vec![IrWordPart::SingleQuoted(")".to_string())]
        );
    }

    #[test]
    fn syntax_tree_json_depth_matches_canonical_json_containers() {
        fn json_depth(json: &str) -> usize {
            let mut depth = 0usize;
            let mut max_depth = 0usize;
            let mut in_string = false;
            let mut escaped = false;
            for &byte in json.as_bytes() {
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
                        max_depth = max_depth.max(depth);
                    }
                    b'}' | b']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            max_depth
        }

        let cases = [
            ("echo hi", ShellDialect::Bash),
            (
                "coproc worker { ! touch marker; } | cat",
                ShellDialect::Bash,
            ),
            (
                "X=$(printf '%s' \"a b\") trap 'echo ok' EXIT 2>/dev/null >out",
                ShellDialect::Sh,
            ),
            (
                "for ((i=0; i<3; i++)); do if true; then echo $(cat <(echo x)); fi; done",
                ShellDialect::Bash,
            ),
            (
                "repeat 2 { case $X in a|b) echo ${Y:-z};; esac; } | cat",
                ShellDialect::Zsh,
            ),
            (
                "function f() { while [[ -n $X ]]; do echo $((1+2)); done; }; f",
                ShellDialect::Bash,
            ),
            (
                "((1 + 2)); X=$(echo a); cat <(echo b) >(cat)",
                ShellDialect::Bash,
            ),
            (
                "trap \"$CMD\" EXIT; trap - INT >out; select x in a b; do echo \"$x\"; done; until false; do echo done; done",
                ShellDialect::Bash,
            ),
            (
                "echo \"${X:-$(printf '%s' @)}\"; ( echo hi )",
                ShellDialect::Bash,
            ),
        ];
        for (script, dialect) in cases {
            let program = parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err}"));
            let expected = json_depth(&program.canonical_serialize());
            let computed = crate::ir::canonical_json_program_depth(&program);
            assert_eq!(computed, expected, "{dialect}: {script:?}");
        }
    }

    #[test]
    fn deeply_nested_double_quoted_substitutions_are_depth_bounded() {
        let levels = super::MAX_PARSE_DEPTH + 8;
        let mut script = String::from("echo ");
        for _ in 0..levels {
            script.push_str("\"$(echo ");
        }
        script.push_str("hi");
        for _ in 0..levels {
            script.push_str(")\"");
        }
        let err = parse_script(&script, ShellDialect::Bash)
            .expect_err("deeply nested double-quoted substitutions must be depth bounded");
        assert!(
            err.message.contains("depth") || err.message.contains("work budget"),
            "{err}"
        );
    }
}
