use crate::coreutils::{classify_command, CoreutilFamily};
use abalone_syntax::ir::{
    IrCommand, IrList, IrPipeline, IrPipelineElement, IrProgram, IrRedirect, IrStatement, IrWord,
    IrWordPart, RedirectKind, ShellDialect,
};

/// Layer 2 IR: Semantic intent representation lowered from Layer 1 syntax IR (`IrProgram`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentProgram {
    pub dialect: ShellDialect,
    pub intents: Vec<CommandIntent>,
    pub has_pipes: bool,
    pub has_conditionals: bool,
    pub has_subshells: bool,
    pub has_background: bool,
}

/// Semantic classification of what a command intends to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentKind {
    ReadFiles {
        targets: Vec<String>,
    },
    WriteFiles {
        targets: Vec<String>,
        append: bool,
    },
    DeleteFiles {
        targets: Vec<String>,
        recursive: bool,
        force: bool,
    },
    ChangePermissions {
        targets: Vec<String>,
        recursive: bool,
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
    pub fn as_str(&self) -> &'static str {
        match self {
            IntentKind::ReadFiles { .. } => "read_files",
            IntentKind::WriteFiles { .. } => "write_files",
            IntentKind::DeleteFiles { .. } => "delete_files",
            IntentKind::ChangePermissions { .. } => "change_permissions",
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectIntent {
    pub fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: String,
    pub is_write: bool,
}

/// Semantic effect annotated on a [`CommandIntent`] during Layer 2 lowering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    FileRead {
        paths: Vec<String>,
    },
    FileWrite {
        paths: Vec<String>,
        append: bool,
    },
    FileDelete {
        paths: Vec<String>,
        recursive: bool,
    },
    FileMetadata {
        paths: Vec<String>,
    },
    Network {
        targets: Vec<String>,
        ports: Vec<u16>,
        outbound: bool,
        listen: bool,
    },
    PortBind {
        ports: Vec<u16>,
    },
    ProcessSignal {
        targets: Vec<String>,
        signal: Option<String>,
    },
    ProcessExec {
        runner: String,
    },
    PrivilegeChange,
    EnvMutation {
        keys: Vec<String>,
    },
    SystemRead,
}

impl Effect {
    /// Return the canonical snake_case category name of this effect.
    pub fn category(&self) -> &'static str {
        match self {
            Effect::FileRead { .. } => "file_read",
            Effect::FileWrite { .. } => "file_write",
            Effect::FileDelete { .. } => "file_delete",
            Effect::FileMetadata { .. } => "file_metadata",
            Effect::Network { .. } => "network",
            Effect::PortBind { .. } => "port_bind",
            Effect::ProcessSignal { .. } => "process_signal",
            Effect::ProcessExec { .. } => "process_exec",
            Effect::PrivilegeChange => "privilege_change",
            Effect::EnvMutation { .. } => "env_mutation",
            Effect::SystemRead => "system_read",
        }
    }

    /// Human-readable description of the action this effect represents.
    pub fn describe(&self) -> String {
        match self {
            Effect::FileRead { paths } => {
                if paths.is_empty() {
                    "read file(s) / stdin".to_string()
                } else {
                    format!("read file(s): {}", paths.join(", "))
                }
            }
            Effect::FileWrite { paths, append } => {
                let mode = if *append { "append" } else { "write" };
                if paths.is_empty() {
                    format!("{mode} file(s)")
                } else {
                    format!("{mode} file(s): {}", paths.join(", "))
                }
            }
            Effect::FileDelete { paths, recursive } => {
                let rec = if *recursive { " (recursive)" } else { "" };
                if paths.is_empty() {
                    format!("delete file(s){rec}")
                } else {
                    format!("delete file(s){rec}: {}", paths.join(", "))
                }
            }
            Effect::FileMetadata { paths } => {
                if paths.is_empty() {
                    "modify file permissions/metadata".to_string()
                } else {
                    format!("modify file permissions/metadata: {}", paths.join(", "))
                }
            }
            Effect::Network {
                targets,
                ports,
                outbound,
                listen,
            } => {
                let dir = match (*outbound, *listen) {
                    (true, true) => "outbound+listen",
                    (true, false) => "outbound",
                    (false, true) => "listen",
                    (false, false) => "network",
                };
                let t = if targets.is_empty() {
                    "unspecified target".to_string()
                } else {
                    targets.join(", ")
                };
                if ports.is_empty() {
                    format!("network ({dir}) to {t}")
                } else {
                    let p_str: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
                    format!("network ({dir}) to {t} on port(s) {}", p_str.join(", "))
                }
            }
            Effect::PortBind { ports } => {
                let p_str: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
                format!("bind local port(s): {}", p_str.join(", "))
            }
            Effect::ProcessSignal { targets, signal } => {
                let sig = signal.as_deref().unwrap_or("SIGTERM");
                if targets.is_empty() {
                    format!("send signal {sig} to process(es)")
                } else {
                    format!("send signal {sig} to process(es): {}", targets.join(", "))
                }
            }
            Effect::ProcessExec { runner } => format!("execute subcommand via `{runner}`"),
            Effect::PrivilegeChange => "elevate or switch privileges".to_string(),
            Effect::EnvMutation { keys } => {
                format!("set/unset environment variable(s): {}", keys.join(", "))
            }
            Effect::SystemRead => "inspect system/process state".to_string(),
        }
    }
}

/// A single lowered command intent with extracted flags, targets, effects, and structural context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandIntent {
    pub program: String,
    pub family: CoreutilFamily,
    pub kind: IntentKind,
    pub effects: Vec<Effect>,
    pub flags: Vec<String>,
    pub positional_args: Vec<String>,
    pub env_keys: Vec<String>,
    pub redirects: Vec<RedirectIntent>,
    pub variables_used: Vec<String>,
    pub has_command_sub: bool,
    pub in_pipeline: bool,
    pub in_conditional: bool,
    pub in_subshell: bool,
    pub in_background: bool,
}

impl CommandIntent {
    /// Return deduplicated effect category names for this command.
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
    pub fn affected_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for eff in &self.effects {
            match eff {
                Effect::FileRead { paths: ps }
                | Effect::FileWrite { paths: ps, .. }
                | Effect::FileDelete { paths: ps, .. }
                | Effect::FileMetadata { paths: ps } => {
                    for p in ps {
                        if !paths.contains(p) {
                            paths.push(p.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        paths
    }

    /// Return all deduplicated network/bind port numbers targeted by this command.
    pub fn affected_ports(&self) -> Vec<u16> {
        let mut ports = Vec::new();
        for eff in &self.effects {
            match eff {
                Effect::Network { ports: ps, .. } | Effect::PortBind { ports: ps } => {
                    for &p in ps {
                        if !ports.contains(&p) {
                            ports.push(p);
                        }
                    }
                }
                _ => {}
            }
        }
        ports
    }

    /// Return all deduplicated network host or URL targets for this command.
    pub fn network_targets(&self) -> Vec<String> {
        let mut targets = Vec::new();
        for eff in &self.effects {
            if let Effect::Network { targets: ts, .. } = eff {
                for t in ts {
                    if !targets.contains(t) {
                        targets.push(t.clone());
                    }
                }
            }
        }
        targets
    }

    /// Returns `true` if this command has any network effect.
    pub fn has_network_effect(&self) -> bool {
        self.effects
            .iter()
            .any(|e| matches!(e, Effect::Network { .. }))
    }

    /// Returns `true` if this command binds a local network port.
    pub fn has_port_bind(&self) -> bool {
        self.effects
            .iter()
            .any(|e| matches!(e, Effect::PortBind { .. }))
    }

    /// Return human-readable descriptions of all actions this command will take.
    pub fn describe_actions(&self) -> Vec<String> {
        let mut actions: Vec<String> = self.effects.iter().map(Effect::describe).collect();
        if actions.is_empty() {
            actions.push(format!("run `{}` ({})", self.program, self.kind.as_str()));
        }
        actions
    }
}

/// Lower a Layer 1 syntax [`IrProgram`] into a Layer 2 [`IntentProgram`].
pub fn lower_to_intent(program: &IrProgram, dialect: ShellDialect) -> IntentProgram {
    let mut ctx = LowerCtx {
        dialect,
        intents: Vec::new(),
        has_pipes: false,
        has_conditionals: false,
        has_subshells: false,
        has_background: false,
    };
    ctx.lower_program(program, false, false, false);
    IntentProgram {
        dialect: ctx.dialect,
        intents: ctx.intents,
        has_pipes: ctx.has_pipes,
        has_conditionals: ctx.has_conditionals,
        has_subshells: ctx.has_subshells,
        has_background: ctx.has_background,
    }
}

struct LowerCtx {
    dialect: ShellDialect,
    intents: Vec<CommandIntent>,
    has_pipes: bool,
    has_conditionals: bool,
    has_subshells: bool,
    has_background: bool,
}

impl LowerCtx {
    // Lower all statements in an `IrProgram` into `CommandIntent`s.
    fn lower_program(&mut self, prog: &IrProgram, in_cond: bool, in_sub: bool, in_bg: bool) {
        for stmt in &prog.statements {
            self.lower_statement(stmt, in_cond, in_sub, in_bg);
        }
    }

    // Lower a single `IrStatement` and update structural context flags.
    fn lower_statement(&mut self, stmt: &IrStatement, in_cond: bool, in_sub: bool, in_bg: bool) {
        match stmt {
            IrStatement::List(list) => self.lower_list(list, in_cond, in_sub, in_bg),
            IrStatement::If(ir_if) => {
                self.has_conditionals = true;
                for (cond, body) in &ir_if.branches {
                    self.lower_program(cond, true, in_sub, in_bg);
                    self.lower_program(body, true, in_sub, in_bg);
                }
                if let Some(else_b) = &ir_if.else_branch {
                    self.lower_program(else_b, true, in_sub, in_bg);
                }
            }
            IrStatement::For(ir_for) => {
                self.has_conditionals = true;
                if let Some(items) = &ir_for.items {
                    for item in items {
                        self.lower_nested_subs(item, true, in_sub, in_bg);
                    }
                }
                self.lower_program(&ir_for.body, true, in_sub, in_bg);
            }
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                self.has_conditionals = true;
                self.lower_program(&lp.condition, true, in_sub, in_bg);
                self.lower_program(&lp.body, true, in_sub, in_bg);
            }
            IrStatement::Case(ir_case) => {
                self.has_conditionals = true;
                self.lower_nested_subs(&ir_case.word, true, in_sub, in_bg);
                for arm in &ir_case.arms {
                    self.lower_program(&arm.body, true, in_sub, in_bg);
                }
            }
            IrStatement::Function(func) => {
                self.lower_statement(&func.body, in_cond, in_sub, in_bg);
            }
            IrStatement::Arithmetic(_) => {
                self.has_conditionals = true;
            }
            IrStatement::ExtendedTest(words) => {
                self.has_conditionals = true;
                for w in words {
                    self.lower_nested_subs(w, true, in_sub, in_bg);
                }
            }
            IrStatement::Subshell(prog) => {
                self.has_subshells = true;
                self.lower_program(prog, in_cond, true, in_bg);
            }
            IrStatement::BraceGroup(prog) => {
                self.lower_program(prog, in_cond, in_sub, in_bg);
            }
        }
    }

    // Lower a list of pipelines joined by `&&`, `||`, `;`, or `&`.
    fn lower_list(&mut self, list: &IrList, in_cond: bool, in_sub: bool, in_bg: bool) {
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
        self.lower_pipeline(&list.first, cond, in_sub, bg);
        for (_, pl) in &list.rest {
            self.lower_pipeline(pl, cond, in_sub, bg);
        }
    }

    // Lower a pipeline of commands and compound statements.
    fn lower_pipeline(&mut self, pl: &IrPipeline, in_cond: bool, in_sub: bool, in_bg: bool) {
        let is_pipe = pl.elements.len() > 1;
        if is_pipe {
            self.has_pipes = true;
        }
        for elem in &pl.elements {
            match elem {
                IrPipelineElement::Command(cmd) => {
                    let intent = self.lower_command(cmd, is_pipe, in_cond, in_sub, in_bg);
                    self.intents.push(intent);
                }
                IrPipelineElement::Compound { stmt, .. } => {
                    self.lower_statement(stmt, in_cond, in_sub, in_bg);
                }
            }
        }
    }

    // Lower a single `IrCommand` into a `CommandIntent` with classified intent and effects.
    fn lower_command(
        &mut self,
        cmd: &IrCommand,
        in_pipeline: bool,
        in_conditional: bool,
        in_subshell: bool,
        in_background: bool,
    ) -> CommandIntent {
        let program = cmd
            .program
            .as_ref()
            .map(|p| p.display_text())
            .unwrap_or_else(|| ":assign".to_string());
        let profile = if cmd.program.is_some() {
            classify_command(&program)
        } else {
            crate::coreutils::CommandProfile {
                family: CoreutilFamily::ShellBuiltin,
                base_risk: 5,
                dangerous_flags: &[],
            }
        };
        let flags = cmd.extract_flags();
        let positional_args = extract_positional_args(&cmd.args);
        let env_keys: Vec<String> = cmd.env_assignments.iter().map(|e| e.key.clone()).collect();

        let mut variables_used = Vec::new();
        let mut has_command_sub = false;

        if let Some(prog) = &cmd.program {
            collect_word_effects(prog, &mut variables_used, &mut has_command_sub);
        }
        for env in &cmd.env_assignments {
            collect_word_effects(&env.value, &mut variables_used, &mut has_command_sub);
        }
        for arg in &cmd.args {
            collect_word_effects(arg, &mut variables_used, &mut has_command_sub);
        }

        let mut redirects = Vec::with_capacity(cmd.redirects.len());
        for r in &cmd.redirects {
            collect_word_effects(&r.target, &mut variables_used, &mut has_command_sub);
            redirects.push(lower_redirect(r));
        }

        // Also lower any nested command substitutions so their commands are visible in intents.
        if let Some(prog) = &cmd.program {
            self.lower_nested_subs(prog, in_conditional, in_subshell, in_background);
        }
        for env in &cmd.env_assignments {
            self.lower_nested_subs(&env.value, in_conditional, in_subshell, in_background);
        }
        for arg in &cmd.args {
            self.lower_nested_subs(arg, in_conditional, in_subshell, in_background);
        }

        let kind = if cmd.program.is_none() {
            IntentKind::VariableAssignment
        } else {
            classify_intent(&program, &flags, &positional_args, &redirects)
        };
        let effects = annotate_effects(
            &program,
            &kind,
            &flags,
            &positional_args,
            &env_keys,
            &redirects,
        );

        CommandIntent {
            program,
            family: profile.family,
            kind,
            effects,
            flags,
            positional_args,
            env_keys,
            redirects,
            variables_used,
            has_command_sub,
            in_pipeline,
            in_conditional,
            in_subshell,
            in_background,
        }
    }

    // Recursively lower any commands embedded inside `$(...)`, `<(...)`, or `>(...)`.
    fn lower_nested_subs(&mut self, word: &IrWord, in_cond: bool, _in_sub: bool, in_bg: bool) {
        for part in &word.parts {
            match part {
                IrWordPart::CommandSub(prog) | IrWordPart::ProcessSub { program: prog, .. } => {
                    self.lower_program(prog, in_cond, true, in_bg);
                }
                IrWordPart::DoubleQuoted(inner) => {
                    for p in inner {
                        match p {
                            IrWordPart::CommandSub(prog)
                            | IrWordPart::ProcessSub { program: prog, .. } => {
                                self.lower_program(prog, in_cond, true, in_bg);
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

// Extract non-flag positional arguments from command args, respecting `--`.
fn extract_positional_args(args: &[IrWord]) -> Vec<String> {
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
fn collect_word_effects(word: &IrWord, vars: &mut Vec<String>, has_sub: &mut bool) {
    for part in &word.parts {
        collect_part_effects(part, vars, has_sub);
    }
}

// Recursively collect variable names and substitution presence from an `IrWordPart`.
fn collect_part_effects(part: &IrWordPart, vars: &mut Vec<String>, has_sub: &mut bool) {
    match part {
        IrWordPart::Variable(v) => {
            if !vars.contains(&v.name) {
                vars.push(v.name.clone());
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
fn lower_redirect(r: &IrRedirect) -> RedirectIntent {
    let is_write = matches!(
        r.kind,
        RedirectKind::StdoutTruncate
            | RedirectKind::StdoutAppend
            | RedirectKind::StdoutStderrTruncate
            | RedirectKind::StdoutStderrAppend
    );
    RedirectIntent {
        fd: r.fd,
        kind: r.kind,
        target: r.target.display_text(),
        is_write,
    }
}

// Classify a command's semantic `IntentKind` using coreutils rules and the 500-command catalog.
fn classify_intent(
    program: &str,
    flags: &[String],
    positional: &[String],
    redirects: &[RedirectIntent],
) -> IntentKind {
    let name = program.rsplit('/').next().unwrap_or(program);

    match name {
        "sudo" | "doas" | "su" | "chroot" => IntentKind::PrivilegeEscalation,
        "eval" | "exec" | "source" | "." | "xargs" => IntentKind::ArbitraryExec {
            runner: name.to_string(),
        },
        "find"
            if flags
                .iter()
                .any(|f| matches!(f.as_str(), "-exec" | "-execdir" | "-ok")) =>
        {
            IntentKind::ArbitraryExec {
                runner: "find -exec".to_string(),
            }
        }
        "find" if flags.iter().any(|f| f == "-delete") => IntentKind::DeleteFiles {
            targets: positional.to_vec(),
            recursive: true,
            force: false,
        },
        "rm" | "unlink" | "rmdir" | "shred" => IntentKind::DeleteFiles {
            targets: positional.to_vec(),
            recursive: flags
                .iter()
                .any(|f| matches!(f.as_str(), "-r" | "-R" | "--recursive")),
            force: flags.iter().any(|f| matches!(f.as_str(), "-f" | "--force")),
        },
        "chmod" | "chown" | "chgrp" | "chflags" | "chcon" => IntentKind::ChangePermissions {
            targets: positional.to_vec(),
            recursive: flags
                .iter()
                .any(|f| matches!(f.as_str(), "-R" | "--recursive")),
        },
        "kill" | "pkill" | "killall" => IntentKind::ProcessControl {
            targets: positional.to_vec(),
            signal: flags.first().cloned(),
        },
        "sed" if flags.iter().any(|f| f == "-i" || f == "--in-place") => IntentKind::WriteFiles {
            targets: positional.to_vec(),
            append: false,
        },
        "touch" | "mkdir" | "mkfifo" | "mknod" | "cp" | "mv" | "ln" | "link" | "install"
        | "truncate" | "dd" | "tee" | "split" | "csplit" | "mktemp" => IntentKind::WriteFiles {
            targets: positional.to_vec(),
            append: name == "tee" && flags.iter().any(|f| f == "-a" || f == "--append"),
        },
        "ls" | "dir" | "vdir" | "cat" | "tac" | "head" | "tail" | "wc" | "nl" | "od" | "cksum"
        | "sum" | "stat" | "readlink" | "realpath" | "grep" | "egrep" | "fgrep" | "find"
        | "diff" | "diff3" | "sdiff" | "cmp" | "sort" | "uniq" | "cut" | "paste" | "join"
        | "comm" | "fold" | "fmt" | "pr" | "expand" | "unexpand" | "tr" | "rev" | "shuf"
        | "ptx" | "tsort" | "awk" | "gawk" | "nawk" | "sed" | "md5" | "md5sum" | "sha1"
        | "sha1sum" | "sha224sum" | "sha256" | "sha256sum" | "sha384sum" | "sha512"
        | "sha512sum" | "rmd160" | "b2sum" | "shasum" | "base64" | "base32" | "basenc"
        | "hexdump" | "hd" | "column" | "col" | "colrm" | "look" | "vis" | "unvis" | "strings"
        | "pathchk" => {
            if let Some(write_redir) = redirects.iter().find(|r| r.is_write) {
                IntentKind::WriteFiles {
                    targets: vec![write_redir.target.clone()],
                    append: matches!(
                        write_redir.kind,
                        RedirectKind::StdoutAppend | RedirectKind::StdoutStderrAppend
                    ),
                }
            } else {
                IntentKind::ReadFiles {
                    targets: positional.to_vec(),
                }
            }
        }
        "uname" | "id" | "whoami" | "groups" | "pwd" | "date" | "cal" | "ncal" | "env"
        | "printenv" | "df" | "du" | "which" | "whereis" | "whatis" | "apropos" | "type"
        | "command" | "nproc" | "hostid" | "uptime" | "w" | "who" | "users" | "last" | "pinky"
        | "logname" | "tty" | "getconf" | "pagesize" => IntentKind::SystemInspect,
        "echo" | "printf" => {
            if let Some(write_redir) = redirects.iter().find(|r| r.is_write) {
                IntentKind::WriteFiles {
                    targets: vec![write_redir.target.clone()],
                    append: matches!(
                        write_redir.kind,
                        RedirectKind::StdoutAppend | RedirectKind::StdoutStderrAppend
                    ),
                }
            } else {
                IntentKind::TextOutput
            }
        }
        "test" | "[" | "[[" | "true" | "false" | "expr" | "seq" | "jot" | "factor" => {
            IntentKind::ControlFlowCheck
        }
        _ => {
            if let Some(entry) = crate::catalog::lookup_catalog_entry(name) {
                match entry.intent {
                    crate::catalog::CatalogIntent::ReadFiles => IntentKind::ReadFiles {
                        targets: positional.to_vec(),
                    },
                    crate::catalog::CatalogIntent::WriteFiles => IntentKind::WriteFiles {
                        targets: positional.to_vec(),
                        append: false,
                    },
                    crate::catalog::CatalogIntent::DeleteFiles => IntentKind::DeleteFiles {
                        targets: positional.to_vec(),
                        recursive: flags
                            .iter()
                            .any(|f| matches!(f.as_str(), "-r" | "-R" | "--recursive")),
                        force: flags.iter().any(|f| matches!(f.as_str(), "-f" | "--force")),
                    },
                    crate::catalog::CatalogIntent::PrivilegeEscalation => {
                        IntentKind::PrivilegeEscalation
                    }
                    crate::catalog::CatalogIntent::ArbitraryExec => IntentKind::ArbitraryExec {
                        runner: name.to_string(),
                    },
                    crate::catalog::CatalogIntent::SystemInspect => IntentKind::SystemInspect,
                    crate::catalog::CatalogIntent::ExternalCommand => IntentKind::ExternalCommand,
                }
            } else {
                IntentKind::ExternalCommand
            }
        }
    }
}

// Annotate all `Effect`s (files, redirects, env, network, ports, process/privilege) for a command.
fn annotate_effects(
    program: &str,
    kind: &IntentKind,
    flags: &[String],
    positional: &[String],
    env_keys: &[String],
    redirects: &[RedirectIntent],
) -> Vec<Effect> {
    let mut effects = Vec::new();
    let name = program.rsplit('/').next().unwrap_or(program);

    // 1. Intent-driven file/process/privilege effects
    match kind {
        IntentKind::ReadFiles { targets } => {
            effects.push(Effect::FileRead {
                paths: targets.clone(),
            });
        }
        IntentKind::WriteFiles { targets, append } => {
            // Commands like `cp src dst` or `mv src dst` read earlier args and write the last.
            if matches!(name, "cp" | "mv" | "ln") && targets.len() >= 2 {
                effects.push(Effect::FileRead {
                    paths: targets[..targets.len() - 1].to_vec(),
                });
                effects.push(Effect::FileWrite {
                    paths: vec![targets[targets.len() - 1].clone()],
                    append: *append,
                });
            } else {
                effects.push(Effect::FileWrite {
                    paths: targets.clone(),
                    append: *append,
                });
            }
        }
        IntentKind::DeleteFiles {
            targets, recursive, ..
        } => {
            effects.push(Effect::FileDelete {
                paths: targets.clone(),
                recursive: *recursive,
            });
        }
        IntentKind::ChangePermissions { targets, .. } => {
            effects.push(Effect::FileMetadata {
                paths: targets.clone(),
            });
        }
        IntentKind::ProcessControl { targets, signal } => {
            effects.push(Effect::ProcessSignal {
                targets: targets.clone(),
                signal: signal.clone(),
            });
        }
        IntentKind::PrivilegeEscalation => {
            effects.push(Effect::PrivilegeChange);
            effects.push(Effect::ProcessExec {
                runner: name.to_string(),
            });
        }
        IntentKind::ArbitraryExec { runner } => {
            effects.push(Effect::ProcessExec {
                runner: runner.clone(),
            });
        }
        IntentKind::SystemInspect => {
            effects.push(Effect::SystemRead);
        }
        IntentKind::VariableAssignment => {}
        IntentKind::TextOutput | IntentKind::ControlFlowCheck | IntentKind::ExternalCommand => {}
    }

    // 2. Redirect effects
    let mut read_redirs = Vec::new();
    let mut write_redirs = Vec::new();
    let mut append_redirs = Vec::new();
    for r in redirects {
        match r.kind {
            RedirectKind::Stdin => read_redirs.push(r.target.clone()),
            RedirectKind::StdoutTruncate | RedirectKind::StdoutStderrTruncate => {
                write_redirs.push(r.target.clone())
            }
            RedirectKind::StdoutAppend | RedirectKind::StdoutStderrAppend => {
                append_redirs.push(r.target.clone())
            }
            RedirectKind::DupIn
            | RedirectKind::DupOut
            | RedirectKind::HereString
            | RedirectKind::HereDoc
            | RedirectKind::HereDocStrip => {}
        }
    }
    if !read_redirs.is_empty() {
        effects.push(Effect::FileRead { paths: read_redirs });
    }
    if !write_redirs.is_empty() {
        effects.push(Effect::FileWrite {
            paths: write_redirs,
            append: false,
        });
    }
    if !append_redirs.is_empty() {
        effects.push(Effect::FileWrite {
            paths: append_redirs,
            append: true,
        });
    }

    // 3. Env mutations
    if !env_keys.is_empty() || matches!(name, "export" | "unset") {
        let mut keys = env_keys.to_vec();
        if matches!(name, "export" | "unset") {
            for arg in positional {
                let k = arg.split('=').next().unwrap_or(arg);
                if !k.is_empty() && !keys.contains(&k.to_string()) {
                    keys.push(k.to_string());
                }
            }
        }
        if !keys.is_empty() {
            effects.push(Effect::EnvMutation { keys });
        }
    }

    // 4. Network & port-binding effects
    annotate_network_and_ports(name, flags, positional, &mut effects);

    effects
}

// Annotate `Effect::Network` and `Effect::PortBind` from tool, flags, and URL/host args.
fn annotate_network_and_ports(
    name: &str,
    flags: &[String],
    positional: &[String],
    effects: &mut Vec<Effect>,
) {
    let mut ports = extract_ports(flags, positional);
    let mut targets = Vec::new();

    for arg in positional {
        if arg.starts_with("http://")
            || arg.starts_with("https://")
            || arg.starts_with("ssh://")
            || arg.starts_with("git://")
            || arg.starts_with("s3://")
            || arg.contains('@')
        {
            targets.push(arg.clone());
        }
    }

    let catalog_entry = crate::catalog::lookup_catalog_entry(name);
    let is_catalog_network = catalog_entry.is_some_and(|e| e.network_capable);

    let is_network_tool = is_catalog_network
        || matches!(
            name,
            "ssh"
                | "scp"
                | "sftp"
                | "rsync"
                | "rclone"
                | "curl"
                | "wget"
                | "http"
                | "https"
                | "xh"
                | "nc"
                | "ncat"
                | "netcat"
                | "socat"
                | "telnet"
                | "ftp"
                | "lftp"
                | "ping"
                | "ping6"
                | "fping"
                | "traceroute"
                | "tracepath"
                | "mtr"
                | "dig"
                | "nslookup"
                | "host"
                | "whois"
                | "nmap"
                | "masscan"
                | "rustscan"
                | "tcpdump"
                | "tshark"
                | "iperf"
                | "iperf3"
                | "kubectl"
                | "helm"
                | "aws"
                | "gcloud"
                | "az"
                | "psql"
                | "mysql"
                | "redis-cli"
                | "mongosh"
                | "kcat"
        );

    let is_git_remote = name == "git"
        && positional.first().is_some_and(|sub| {
            matches!(
                sub.as_str(),
                "clone" | "fetch" | "pull" | "push" | "ls-remote"
            )
        });

    let is_pkg_remote = matches!(name, "npm" | "pnpm" | "yarn" | "pip" | "pip3" | "cargo")
        && positional
            .first()
            .is_some_and(|sub| matches!(sub.as_str(), "install" | "add" | "publish" | "update"));

    let is_listen = matches!(name, "nc" | "ncat" | "netcat")
        && flags
            .iter()
            .any(|f| matches!(f.as_str(), "-l" | "--listen"))
        || matches!(
            name,
            "uvicorn" | "gunicorn" | "redis-server" | "nginx" | "caddy"
        )
        || (matches!(name, "python" | "python3") && positional.iter().any(|a| a == "http.server"))
        || (name == "ssh"
            && flags
                .iter()
                .any(|f| matches!(f.as_str(), "-L" | "-R" | "-D")))
        || (name == "docker"
            && positional.first().is_some_and(|s| s == "run")
            && flags
                .iter()
                .any(|f| matches!(f.as_str(), "-p" | "--publish")));

    if is_network_tool || is_git_remote || is_pkg_remote || !targets.is_empty() {
        // Default well-known port from catalog or built-in table if none explicitly specified
        if ports.is_empty() {
            if let Some(p) = catalog_entry.and_then(|e| e.default_port) {
                ports.push(p);
            } else {
                match name {
                    "ssh" | "scp" | "sftp" => ports.push(22),
                    "telnet" => ports.push(23),
                    "ftp" => ports.push(21),
                    "psql" => ports.push(5432),
                    "mysql" => ports.push(3306),
                    "redis-cli" | "redis-server" => ports.push(6379),
                    _ => {}
                }
            }
        }
        if targets.is_empty() {
            // Capture host-like positional args for network tools
            for arg in positional {
                if !arg.starts_with('/') && !arg.starts_with('.') && arg.parse::<u16>().is_err() {
                    targets.push(arg.clone());
                    break;
                }
            }
        }
        effects.push(Effect::Network {
            targets,
            ports: ports.clone(),
            outbound: !is_listen,
            listen: is_listen,
        });
    }

    if is_listen && !ports.is_empty() {
        effects.push(Effect::PortBind { ports });
    }
}

// Extract explicit TCP/UDP port numbers from flags, `host:port`, and URLs.
fn extract_ports(flags: &[String], positional: &[String]) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut push_port = |p: u16| {
        if p > 0 && !ports.contains(&p) {
            ports.push(p);
        }
    };

    // Check `--port=8080`, `-p8080`, etc.
    for f in flags {
        if let Some(val) = f.strip_prefix("--port=") {
            if let Ok(p) = val.parse::<u16>() {
                push_port(p);
            }
        }
    }

    // Check positional args for `host:port`, URLs with `:port`, or standalone port numbers
    // immediately following `-p` / `--port`.
    let has_port_flag = flags
        .iter()
        .any(|f| matches!(f.as_str(), "-p" | "--port" | "-L" | "-R" | "-D"));

    for arg in positional {
        if has_port_flag {
            // Handle `8080:80` or `8080:localhost:80` or `8080`
            let first_seg = arg.split(':').next().unwrap_or(arg);
            if let Ok(p) = first_seg.parse::<u16>() {
                push_port(p);
                continue;
            }
        }
        if let Some(rest) = arg
            .strip_prefix("http://")
            .or_else(|| arg.strip_prefix("https://"))
            .or_else(|| arg.strip_prefix("ssh://"))
        {
            let host_port = rest.split('/').next().unwrap_or("");
            if let Some((_, p_str)) = host_port.rsplit_once(':') {
                if let Ok(p) = p_str.parse::<u16>() {
                    push_port(p);
                }
            }
        }
    }

    ports
}
