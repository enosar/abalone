//! Allocation-free complexity counts over parsed shell syntax only.
//!
//! Literal contents, flags, quoting, and argument lengths do not add complexity.
//! Here-document bodies, raw arithmetic expressions, and unstructured parameter
//! suffixes remain opaque: only their enclosing syntax is counted. Interpreter
//! payloads are not reparsed here, independently of semantic lowering.

use abalone_syntax::ir::{
    IrCommand, IrPipeline, IrPipelineElement, IrProgram, IrRedirect, IrStatement, IrWord,
    IrWordPart, RedirectKind, TrapAction,
};

/// Bounded occurrence counts from the original parsed shell program.
///
/// Every collected field is capped at 99. Execution nesting increases for
/// compound statements and command/process substitutions, not word quoting or
/// branch containers; an unnested simple command has depth zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShellComplexity {
    pub commands: u16,
    pub pipes: u16,
    pub redirects: u16,
    pub advanced_redirects: u16,
    pub expansions: u16,
    pub substitutions: u16,
    pub control_flow: u16,
    pub max_nesting: u16,
}

const COUNT_CAP: u16 = 99;

fn increment(count: &mut u16) {
    *count = count.saturating_add(1).min(COUNT_CAP);
}

pub(super) fn collect_shell_complexity(program: &IrProgram) -> ShellComplexity {
    let mut complexity = ShellComplexity::default();
    complexity.visit_program(program, 0);
    complexity
}

impl ShellComplexity {
    fn nested_depth(&mut self, depth: u16) -> u16 {
        let nested = depth.saturating_add(1).min(COUNT_CAP);
        self.max_nesting = self.max_nesting.max(nested);
        nested
    }

    fn visit_program(&mut self, program: &IrProgram, depth: u16) {
        for statement in &program.statements {
            self.visit_statement(statement, depth);
        }
    }

    fn visit_statement(&mut self, statement: &IrStatement, depth: u16) {
        let depth = match statement {
            IrStatement::List(_) | IrStatement::Arithmetic(_) | IrStatement::ExtendedTest(_) => {
                depth
            }
            IrStatement::If(_)
            | IrStatement::For(_)
            | IrStatement::Select(_)
            | IrStatement::ArithmeticFor { .. }
            | IrStatement::While(_)
            | IrStatement::Until(_)
            | IrStatement::Repeat(_)
            | IrStatement::Case(_)
            | IrStatement::Function(_)
            | IrStatement::Coproc { .. }
            | IrStatement::Trap(_)
            | IrStatement::Subshell(_)
            | IrStatement::BraceGroup(_) => {
                increment(&mut self.control_flow);
                self.nested_depth(depth)
            }
        };
        match statement {
            IrStatement::List(list) => {
                self.visit_pipeline(&list.first, depth);
                for (_, pipeline) in &list.rest {
                    self.visit_pipeline(pipeline, depth);
                }
            }
            IrStatement::If(conditional) => {
                for (condition, body) in &conditional.branches {
                    self.visit_program(condition, depth);
                    self.visit_program(body, depth);
                }
                if let Some(body) = &conditional.else_branch {
                    self.visit_program(body, depth);
                }
            }
            IrStatement::For(loop_) | IrStatement::Select(loop_) => {
                if let Some(items) = &loop_.items {
                    for item in items {
                        self.visit_word(item, depth);
                    }
                }
                self.visit_program(&loop_.body, depth);
            }
            IrStatement::ArithmeticFor {
                init,
                cond,
                step,
                body,
            } => {
                for expression in [init, cond, step] {
                    if !expression.trim().is_empty() {
                        increment(&mut self.expansions);
                    }
                }
                self.visit_program(body, depth);
            }
            IrStatement::While(loop_) | IrStatement::Until(loop_) => {
                self.visit_program(&loop_.condition, depth);
                self.visit_program(&loop_.body, depth);
            }
            IrStatement::Repeat(loop_) => {
                self.visit_word(&loop_.count, depth);
                self.visit_program(&loop_.body, depth);
            }
            IrStatement::Case(case) => {
                self.visit_word(&case.word, depth);
                for arm in &case.arms {
                    for pattern in &arm.patterns {
                        self.visit_word(pattern, depth);
                    }
                    self.visit_program(&arm.body, depth);
                }
            }
            IrStatement::Function(function) => self.visit_statement(&function.body, depth),
            IrStatement::Coproc { body, .. } => self.visit_statement(body, depth),
            IrStatement::Trap(trap) => {
                increment(&mut self.commands);
                for assignment in &trap.env_assignments {
                    self.visit_word(&assignment.value, depth);
                }
                match &trap.action {
                    TrapAction::Handler(body) => self.visit_program(body, depth),
                    TrapAction::Dynamic(word) => self.visit_word(word, depth),
                    TrapAction::Reset | TrapAction::Ignore | TrapAction::List => {}
                }
                for redirect in &trap.redirects {
                    self.visit_redirect(redirect, depth);
                }
            }
            IrStatement::Arithmetic(_) => {
                increment(&mut self.commands);
                increment(&mut self.expansions);
            }
            IrStatement::ExtendedTest(words) => {
                increment(&mut self.commands);
                for word in words {
                    self.visit_word(word, depth);
                }
            }
            IrStatement::Subshell(body) | IrStatement::BraceGroup(body) => {
                self.visit_program(body, depth);
            }
        }
    }

    fn visit_pipeline(&mut self, pipeline: &IrPipeline, depth: u16) {
        // Count actual operators, not elements or terminal empty sentinels.
        for _ in &pipeline.pipes {
            increment(&mut self.pipes);
        }
        for element in &pipeline.elements {
            match element {
                IrPipelineElement::Command(command) => self.visit_command(command, depth),
                IrPipelineElement::Compound { stmt, redirects } => {
                    self.visit_statement(stmt, depth);
                    for redirect in redirects {
                        self.visit_redirect(redirect, depth);
                    }
                }
            }
        }
    }

    fn visit_command(&mut self, command: &IrCommand, depth: u16) {
        if command.program.is_some()
            || !command.args.is_empty()
            || !command.env_assignments.is_empty()
            || !command.redirects.is_empty()
        {
            increment(&mut self.commands);
        }
        for assignment in &command.env_assignments {
            self.visit_word(&assignment.value, depth);
        }
        if let Some(program) = &command.program {
            self.visit_word(program, depth);
        }
        for argument in &command.args {
            self.visit_word(argument, depth);
        }
        for redirect in &command.redirects {
            self.visit_redirect(redirect, depth);
        }
    }

    fn visit_redirect(&mut self, redirect: &IrRedirect, depth: u16) {
        increment(&mut self.redirects);
        let advanced_kind = match redirect.kind {
            RedirectKind::Stdin | RedirectKind::StdoutTruncate | RedirectKind::StdoutAppend => {
                false
            }
            RedirectKind::StdoutClobber
            | RedirectKind::ReadWrite
            | RedirectKind::DupIn
            | RedirectKind::DupOut
            | RedirectKind::StdoutStderrTruncate
            | RedirectKind::StdoutStderrAppend
            | RedirectKind::HereString
            | RedirectKind::HereDoc
            | RedirectKind::HereDocStrip => true,
        };
        if redirect.fd.is_some_and(|fd| fd > 2) || advanced_kind {
            increment(&mut self.advanced_redirects);
        }
        self.visit_word(&redirect.target, depth);
        // here_doc_body is raw parser text, not parsed word parts. Do not scan
        // it for punctuation that merely resembles expansions/substitutions.
    }

    fn visit_word(&mut self, word: &IrWord, depth: u16) {
        self.visit_parts(&word.parts, depth);
    }

    fn visit_parts(&mut self, parts: &[IrWordPart], depth: u16) {
        for part in parts {
            match part {
                IrWordPart::Literal(_)
                | IrWordPart::SingleQuoted(_)
                | IrWordPart::AnsiCQuoted(_) => {}
                IrWordPart::DoubleQuoted(parts) => self.visit_parts(parts, depth),
                IrWordPart::Variable(variable) => {
                    increment(&mut self.expansions);
                    if let Some(modifier) = &variable.modifier {
                        self.visit_parts(modifier.parts(), depth);
                    }
                }
                IrWordPart::Arithmetic(_) => increment(&mut self.expansions),
                IrWordPart::CommandSub(program) | IrWordPart::ProcessSub { program, .. } => {
                    increment(&mut self.substitutions);
                    let nested = self.nested_depth(depth);
                    self.visit_program(program, nested);
                }
            }
        }
    }
}
