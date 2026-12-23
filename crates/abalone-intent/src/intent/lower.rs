use std::collections::HashSet;

use super::*;
use crate::catalog::CommandTagSet;
use crate::vocab::CommandTag;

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
    let _docker_port_budget = crate::network::docker_port_budget_guard();
    let _synthesis_budget = crate::budget::synthesis_budget_guard();
    let mut ctx = LowerCtx {
        dialect,
        hints,
        intents: Vec::new(),
        has_pipes: false,
        has_conditionals: false,
        has_subshells: false,
        has_background: false,
    };
    ctx.lower_program(program, false, false, false, false);
    IntentProgram {
        dialect: ctx.dialect,
        hints: ctx.hints,
        intents: ctx.intents,
        has_pipes: ctx.has_pipes,
        has_conditionals: ctx.has_conditionals,
        has_subshells: ctx.has_subshells,
        has_background: ctx.has_background,
    }
}

pub(super) struct LowerCtx {
    dialect: ShellDialect,
    hints: IntentHints,
    intents: Vec<CommandIntent>,
    has_pipes: bool,
    has_conditionals: bool,
    has_subshells: bool,
    has_background: bool,
}

impl LowerCtx {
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
                if let Some(items) = &ir_for.items {
                    for item in items {
                        self.lower_nested_subs(item, true, in_sub, in_bg);
                    }
                }
                self.lower_program(&ir_for.body, true, in_sub, in_bg, in_pipeline);
            }
            IrStatement::ArithmeticFor { body, .. } => {
                self.has_conditionals = true;
                self.lower_program(body, true, in_sub, in_bg, in_pipeline);
            }
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                self.has_conditionals = true;
                self.lower_program(&lp.condition, true, in_sub, in_bg, in_pipeline);
                self.lower_program(&lp.body, true, in_sub, in_bg, in_pipeline);
            }
            IrStatement::Repeat(rep) => {
                self.has_conditionals = true;
                self.lower_nested_subs(&rep.count, true, in_sub, in_bg);
                self.lower_program(&rep.body, true, in_sub, in_bg, in_pipeline);
            }
            IrStatement::Case(ir_case) => {
                self.has_conditionals = true;
                self.lower_nested_subs(&ir_case.word, true, in_sub, in_bg);
                for arm in &ir_case.arms {
                    for pattern in &arm.patterns {
                        self.lower_nested_subs(pattern, true, in_sub, in_bg);
                    }
                    self.lower_program(&arm.body, true, in_sub, in_bg, in_pipeline);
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
                for assignment in &trap.env_assignments {
                    self.lower_nested_subs(&assignment.value, true, in_sub, in_bg);
                }
                match &trap.action {
                    abalone_syntax::ir::TrapAction::Handler(prog) => {
                        let before = self.intents.len();
                        self.lower_program(prog, true, in_sub, in_bg, in_pipeline);
                        if !trap.env_assignments.is_empty() {
                            if self.intents.len() == before {
                                self.lower_trap_env_assignment_intent(
                                    &trap.env_assignments,
                                    in_pipeline,
                                    in_sub,
                                    in_bg,
                                );
                            } else {
                                self.attach_trap_env_assignment_evidence(
                                    before,
                                    &trap.env_assignments,
                                );
                            }
                        }
                    }
                    abalone_syntax::ir::TrapAction::Dynamic(w) => {
                        self.lower_dynamic_trap_handler(
                            w,
                            &trap.env_assignments,
                            in_sub,
                            in_bg,
                            in_pipeline,
                        );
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
                    }
                }
                self.lower_trailing_redirect_intents(
                    &trap.redirects,
                    in_pipeline,
                    true,
                    in_sub,
                    in_bg,
                );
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
        for elem in &pl.elements {
            match elem {
                IrPipelineElement::Command(cmd) => {
                    let intent = self.lower_command(cmd, is_pipe, in_cond, in_sub, in_bg);
                    self.intents.push(intent);
                }
                IrPipelineElement::Compound { stmt, redirects } => {
                    self.lower_statement(stmt, in_cond, in_sub, in_bg, is_pipe);
                    self.lower_trailing_redirect_intents(
                        redirects, is_pipe, in_cond, in_sub, in_bg,
                    );
                }
            }
        }
    }

    // Lower redirects attached to a compound statement or trap builtin. Only
    // effectful redirects produce a synthetic `:redirect` intent; descriptor-only
    // redirects emit no pseudo command.
    fn lower_trailing_redirect_intents(
        &mut self,
        redirects: &[IrRedirect],
        in_pipeline: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        if redirects.is_empty() {
            return;
        }
        let mut variables_used = Vec::new();
        let mut variables_seen = HashSet::new();
        let mut has_command_sub = false;
        for r in redirects {
            collect_word_effects(
                &r.target,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
            self.lower_nested_subs(&r.target, in_cond, in_sub, in_bg);
        }
        let lowered: Vec<RedirectIntent> = redirects
            .iter()
            .map(|r| lower_redirect(r, self.dialect))
            .collect();
        let intents = redirect_intents_only(&lowered);
        if !intents.is_empty() {
            let effects = effects_from_intents(":redirect", None, false, &intents, &[], &[], &[]);
            self.intents.push(CommandIntent {
                program: ":redirect".to_string(),
                family: CoreutilFamily::ShellBuiltin,
                intents,
                flavor: EnvironmentFlavor::Auto,
                delegated_program: None,
                tags: CommandTagSet::EMPTY,
                effects,
                flags: Vec::new(),
                positional_args: Vec::new(),
                env_keys: Vec::new(),
                redirects: lowered,
                variables_used,
                has_command_sub,
                in_pipeline,
                in_conditional: in_cond,
                in_subshell: in_sub,
                in_background: in_bg,
            });
        }
    }

    // Collect policy-visible evidence for leading trap prefix assignments:
    // assignment keys, variables referenced by their values, and command
    // substitution presence. Scalar values themselves are not synthesized.
    fn trap_env_assignment_evidence(
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
    ) -> (Vec<String>, Vec<String>, bool) {
        let mut env_keys = Vec::with_capacity(env_assignments.len());
        let mut variables_used = Vec::new();
        let mut variables_seen = HashSet::new();
        let mut has_command_sub = false;
        for assignment in env_assignments {
            env_keys.push(assignment.key.clone());
            collect_word_effects(
                &assignment.value,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
        }
        (env_keys, variables_used, has_command_sub)
    }

    // Attach leading trap prefix assignments to handler command intents so
    // Cedar sees the environment mutation on every handler invocation intent.
    fn attach_trap_env_assignment_evidence(
        &mut self,
        start: usize,
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
    ) {
        let (env_keys, variables_used, has_command_sub) =
            Self::trap_env_assignment_evidence(env_assignments);
        for intent in &mut self.intents[start..] {
            for key in &env_keys {
                if !intent.env_keys.contains(key) {
                    intent.env_keys.push(key.clone());
                }
            }
            if let Some(Effect::EnvMutation { keys }) = intent
                .effects
                .iter_mut()
                .find(|effect| matches!(effect, Effect::EnvMutation { .. }))
            {
                for key in &env_keys {
                    if !keys.contains(key) {
                        keys.push(key.clone());
                    }
                }
            } else if !env_keys.is_empty() {
                intent.effects.push(Effect::EnvMutation {
                    keys: env_keys.clone(),
                });
            }
            for variable in &variables_used {
                if !intent.variables_used.contains(variable) {
                    intent.variables_used.push(variable.clone());
                }
            }
            intent.has_command_sub |= has_command_sub;
        }
    }

    // Emit a policy-visible `trap` intent carrying leading prefix environment
    // assignments for actions that have no command intent to carry them.
    // Assignment keys and variable evidence are preserved without inventing
    // scalar values or execution effects.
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
        let (env_keys, variables_used, has_command_sub) =
            Self::trap_env_assignment_evidence(env_assignments);
        let intents = vec![IntentKind::VariableAssignment];
        let effects = effects_from_intents("trap", None, false, &intents, &[], &[], &env_keys);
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
        self.intents.push(CommandIntent {
            program: "trap".to_string(),
            family,
            intents,
            flavor,
            delegated_program: None,
            tags,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys,
            redirects: Vec::new(),
            variables_used,
            has_command_sub,
            in_pipeline,
            in_conditional: true,
            in_subshell: in_sub,
            in_background: in_bg,
        });
    }

    // Lower a dynamic trap handler conservatively: preserve nested substitutions
    // and emit a policy-visible arbitrary-exec + unknown-effect intent.
    fn lower_dynamic_trap_handler(
        &mut self,
        word: &IrWord,
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
        in_sub: bool,
        in_bg: bool,
        in_pipeline: bool,
    ) {
        let mut variables_used = Vec::new();
        let mut variables_seen = HashSet::new();
        let mut has_command_sub = false;
        let mut env_keys = Vec::new();
        for assignment in env_assignments {
            env_keys.push(assignment.key.clone());
            collect_word_effects(
                &assignment.value,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
        }
        collect_word_effects(
            word,
            &mut variables_used,
            &mut variables_seen,
            &mut has_command_sub,
        );
        self.lower_nested_subs(word, true, in_sub, in_bg);

        let intents = vec![IntentKind::ArbitraryExec {
            runner: "dynamic trap handler".to_string(),
        }];
        let mut effects = effects_from_intents("trap", None, false, &intents, &[], &[], &env_keys);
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
        self.intents.push(CommandIntent {
            program: "trap".to_string(),
            family,
            intents,
            flavor,
            delegated_program: None,
            tags,
            effects,
            flags: Vec::new(),
            positional_args: Vec::new(),
            env_keys,
            redirects: Vec::new(),
            variables_used,
            has_command_sub,
            in_pipeline,
            in_conditional: true,
            in_subshell: in_sub,
            in_background: in_bg,
        });
    }

    // Lower a single `IrCommand` into a `CommandIntent` with standardized intents and effects.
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
        let mut flags = cmd.extract_flags();
        let mut positional_args = extract_positional_args(&cmd.args);
        let mut raw_args: Vec<String> = cmd.args.iter().map(IrWord::display_text).collect();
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
        if cmd.program.is_some() && matches!(base_name.as_str(), "busybox" | "env") {
            if let Some(resolved) = resolve_wrappers(&base_name, &raw_args) {
                flags = resolved.flags;
                positional_args = resolved.positional;
                raw_args = resolved.raw_args;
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
                wrapper_programs = resolved.programs;
                wrapper_unknown_applet = resolved.unknown_applet.is_some();
                wrapper_installer_targets = resolved.installer_targets;
                wrapper_unresolved_runner = resolved.unresolved_runner;
            }
        }

        let mut variables_used = Vec::new();
        let mut variables_seen = HashSet::new();
        let mut has_command_sub = false;

        if let Some(prog) = &cmd.program {
            collect_word_effects(
                prog,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
        }
        for env in &cmd.env_assignments {
            collect_word_effects(
                &env.value,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
        }
        for arg in &cmd.args {
            collect_word_effects(
                arg,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
        }

        let mut redirects = Vec::with_capacity(cmd.redirects.len());
        for r in &cmd.redirects {
            collect_word_effects(
                &r.target,
                &mut variables_used,
                &mut variables_seen,
                &mut has_command_sub,
            );
            redirects.push(lower_redirect(r, self.dialect));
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
        for r in &cmd.redirects {
            self.lower_nested_subs(&r.target, in_conditional, in_subshell, in_background);
        }

        let (mut intents, mut family, flavor) = if cmd.program.is_none() {
            (
                apply_redirect_intents(vec![IntentKind::VariableAssignment], &redirects),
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
                family,
                flavor,
            )
        } else {
            let name = base_name.as_str();
            let entry = catalog::lookup_catalog_entry_with_flavor(name, self.hints.flavor);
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
                catalog::lookup_catalog_entry_with_flavor(class_name, self.hints.flavor)
            } else {
                None
            };
            let class_entry = if class_name != name {
                delegated_entry.as_ref()
            } else {
                entry.as_ref()
            };
            let intents = if let Some(targets) = wrapper_installer_targets.take() {
                apply_redirect_intents(
                    vec![IntentKind::WriteFiles {
                        targets,
                        append: false,
                    }],
                    &redirects,
                )
            } else {
                classify_intents(
                    class_name,
                    &flags,
                    &positional_args,
                    &raw_args,
                    &redirects,
                    class_entry,
                )
            };
            (intents, family, flavor)
        };
        if let Some(runner) = wrapper_unresolved_runner {
            intents =
                apply_redirect_intents(vec![IntentKind::ArbitraryExec { runner }], &redirects);
        }
        if wrapper_env_assignments
            && !env_keys.is_empty()
            && !intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::VariableAssignment))
        {
            intents.push(IntentKind::VariableAssignment);
        }
        if cmd.program.is_some() && family == CoreutilFamily::ShellBuiltin {
            let name = base_name.as_str();
            if program.contains('/') || !is_builtin_for_dialect(name, self.dialect) {
                family = CoreutilFamily::External;
            }
        }

        let effects = effects_from_intents(
            &program,
            delegated_program.as_deref(),
            wrapper_env_assignments,
            &intents,
            &flags,
            &positional_args,
            &env_keys,
        );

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

        CommandIntent {
            program,
            family,
            intents,
            flavor,
            delegated_program,
            tags,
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
            self.lower_word_part_subs(part, in_cond, in_bg);
        }
    }

    // Lower substitutions inside one word part, including modifiers and quoting.
    fn lower_word_part_subs(&mut self, part: &IrWordPart, in_cond: bool, in_bg: bool) {
        use abalone_syntax::ir::VarModifier;
        match part {
            IrWordPart::CommandSub(prog) | IrWordPart::ProcessSub { program: prog, .. } => {
                self.lower_program(prog, in_cond, true, in_bg, false);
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
}
