use std::collections::HashSet;

use super::*;
use crate::catalog::CommandTagSet;
use crate::vocab::CommandTag;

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
const TRAP_EVIDENCE_OVERFLOW_REASON: &str =
    "trap prefix assignment evidence exceeded the bounded synthesis budget";
const TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON: &str =
    "trap redirect evidence exceeded the bounded synthesis budget";
// Redirect records charge two copies of the target (record plus derived
// effects/contexts), so the largest retainable target is half the byte cap.
const REDIRECT_TARGET_MAX_BYTES: usize = TRAP_EVIDENCE_MAX_BYTES / 2;
// Only the network prefix (`/dev/tcp/`, `/dev/udp/`) needs classification for
// targets too large to retain; render a tiny bounded prefix instead of the
// full target.
const REDIRECT_TARGET_CLASSIFY_PREFIX_BYTES: usize = 16;
const TRUNCATED_REDIRECT_TARGET: &str = "<truncated redirect target>";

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

    fn charge(&mut self, target_len: usize) -> bool {
        // Charge a conservative two copies (record plus derived
        // effects/contexts) so synthetic targets cannot amplify beyond the
        // synthesis budget. A failed charge does not consume budget, allowing
        // later bounded entries to survive an oversized target or variable.
        let Some(copy_bytes) = target_len.checked_mul(2) else {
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
            || !crate::budget::consume_synthesis_budget(copy_bytes)
        {
            self.overflow = true;
            return false;
        }
        self.bytes = next_bytes;
        self.entries = next_entries;
        true
    }
}

// One coherent redirect-evidence bucket. Records stay in source order and are
// bounded by entry count, expanded target bytes, and the program synthesis
// budget; the first record of a nonempty bucket is always retained so policy
// `has_redirect`/write/kind visibility survives truncation with `Unknown`.
struct RedirectGroup {
    redirects: Vec<RedirectIntent>,
    variables_used: Vec<String>,
    variables_seen: HashSet<String>,
    has_variable: bool,
    has_command_sub: bool,
    overflow: bool,
    target_limits: RedirectEvidenceLimits,
    variable_limits: RedirectEvidenceLimits,
    // Constant-size fallback representatives retained only after the metadata
    // budget/caps are exhausted, keyed by effect/kind signature.
    overflow_signatures: Vec<(RedirectKind, bool, Option<NetworkOperation>)>,
}

impl RedirectGroup {
    fn new() -> Self {
        Self {
            redirects: Vec::new(),
            variables_used: Vec::new(),
            variables_seen: HashSet::new(),
            has_variable: false,
            has_command_sub: false,
            overflow: false,
            target_limits: RedirectEvidenceLimits::new(),
            variable_limits: RedirectEvidenceLimits::new(),
            overflow_signatures: Vec::new(),
        }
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
                self.has_variable = true;
                if !self.variables_seen.contains(variable.name.as_str()) {
                    if self.variable_limits.charge(variable.name.len()) {
                        self.variables_seen.insert(variable.name.clone());
                        self.variables_used.push(variable.name.clone());
                    } else {
                        self.overflow = true;
                    }
                }
                if let Some(modifier) = &variable.modifier {
                    for inner in modifier.parts() {
                        self.collect_part_effects(inner);
                    }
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
            IrWordPart::Literal(_)
            | IrWordPart::SingleQuoted(_)
            | IrWordPart::AnsiCQuoted(_)
            | IrWordPart::Arithmetic(_) => {}
        }
    }

    fn record(&mut self, word: &IrWord, redirect: RedirectIntent, target_truncated: bool) {
        self.collect_word_effects(word);
        let fits = !target_truncated && self.target_limits.charge(redirect.target.len());
        if fits {
            self.redirects.push(redirect);
            return;
        }
        self.overflow = true;
        if target_truncated {
            self.target_limits.overflow = true;
        }
        // Always preserve effectful redirects and the first record of a
        // bucket; overflow metadata is bounded to a marker with `Unknown`.
        let preserve = self.redirects.is_empty() || !redirect_is_effect_free(&redirect);
        if preserve {
            self.record_bounded_overflow(redirect);
        }
    }

    fn record_bounded_overflow(&mut self, mut redirect: RedirectIntent) {
        redirect.target = TRUNCATED_REDIRECT_TARGET.to_string();
        if self.target_limits.charge(redirect.target.len()) {
            self.redirects.push(redirect);
            return;
        }
        // The metadata budget/caps are exhausted; retain at most one
        // constant-size representative per effect/kind signature so effectful
        // redirects stay policy-visible without unbounded entries.
        if !redirect_is_effect_free(&redirect) {
            let signature = (redirect.kind, redirect.is_write, redirect.network_operation);
            if !self.overflow_signatures.contains(&signature) {
                self.overflow_signatures.push(signature);
                self.redirects.push(redirect);
            }
        } else if self.redirects.is_empty() {
            self.redirects.push(redirect);
        }
    }

    fn into_evidence(self) -> RedirectEvidence {
        let has_variable = self.has_variable || !self.variables_used.is_empty();
        let overflow =
            self.overflow || self.target_limits.overflow || self.variable_limits.overflow;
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
            || !crate::budget::consume_synthesis_budget(copy_bytes)
        {
            self.overflow = true;
            return false;
        }
        self.bytes = next_bytes;
        self.entries = next_entries;
        true
    }
}

fn collect_trap_word_evidence<'a>(
    word: &'a IrWord,
    evidence: &mut TrapEnvEvidence,
    limits: &mut TrapEvidenceLimits,
    vars_seen: &mut HashSet<&'a str>,
) {
    for part in &word.parts {
        collect_trap_part_evidence(part, evidence, limits, vars_seen);
    }
}

fn collect_trap_part_evidence<'a>(
    part: &'a IrWordPart,
    evidence: &mut TrapEnvEvidence,
    limits: &mut TrapEvidenceLimits,
    vars_seen: &mut HashSet<&'a str>,
) {
    match part {
        IrWordPart::Variable(variable) => {
            evidence.has_variable = true;
            if !vars_seen.contains(variable.name.as_str()) && limits.charge(variable.name.len()) {
                vars_seen.insert(variable.name.as_str());
                evidence.variables_used.push(variable.name.clone());
            }
            if let Some(modifier) = &variable.modifier {
                for inner in modifier.parts() {
                    collect_trap_part_evidence(inner, evidence, limits, vars_seen);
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
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::Arithmetic(_) => {}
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

// Redirects that create no file/network intent. Their metadata is carried as
// trap-handler evidence rather than a synthetic executable redirect command.
fn redirect_is_effect_free(redirect: &RedirectIntent) -> bool {
    redirect.network_operation.is_none()
        && matches!(
            redirect.kind,
            RedirectKind::DupIn
                | RedirectKind::DupOut
                | RedirectKind::HereString
                | RedirectKind::HereDoc
                | RedirectKind::HereDocStrip
        )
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
                let action_start = self.intents.len();
                let redirect_carrier_start;
                let redirect_carrier_end;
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
                        redirect_carrier_start = before;
                        redirect_carrier_end = self.intents.len();
                    }
                    abalone_syntax::ir::TrapAction::Dynamic(w) => {
                        // Nested substitutions lower before the dynamic trap
                        // intent; attach redirect evidence to the trap intent
                        // itself, not to a nested substitution command.
                        let trap_index = self.lower_dynamic_trap_handler(
                            w,
                            &trap.env_assignments,
                            in_sub,
                            in_bg,
                            in_pipeline,
                        );
                        redirect_carrier_start = trap_index;
                        redirect_carrier_end = trap_index + 1;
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
                        redirect_carrier_start = action_start;
                        redirect_carrier_end = self.intents.len();
                    }
                }
                let redirect_evidence = self.lower_trailing_redirect_intents(
                    &trap.redirects,
                    in_pipeline,
                    true,
                    in_sub,
                    in_bg,
                    true,
                );
                if let Some(evidence) = redirect_evidence {
                    self.attach_trap_redirect_evidence(
                        redirect_carrier_start,
                        redirect_carrier_end,
                        evidence,
                        in_pipeline,
                        in_sub,
                        in_bg,
                    );
                }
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
                    let _ = self.lower_trailing_redirect_intents(
                        redirects, is_pipe, in_cond, in_sub, in_bg, false,
                    );
                }
            }
        }
    }

    // Lower redirects attached to a compound statement or trap builtin.
    // Effectful redirects produce one synthetic `:redirect` intent. For traps
    // (`split_effect_free`), effect-free descriptor/here-string/here-document
    // redirects are returned separately so their records and dynamic evidence
    // stay on action carriers even when a write redirect also emits a synthetic
    // intent; compounds keep all redirected records on the synthetic intent.
    fn lower_trailing_redirect_intents(
        &mut self,
        redirects: &[IrRedirect],
        in_pipeline: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
        split_effect_free: bool,
    ) -> Option<RedirectEvidence> {
        if redirects.is_empty() {
            return None;
        }
        let mut effect_free = RedirectGroup::new();
        let mut effectful = RedirectGroup::new();
        let mut combined = RedirectGroup::new();
        for r in redirects {
            let (target, target_truncated) = bounded_redirect_target(&r.target);
            let lowered = lower_redirect_with_target(r, self.dialect, target);
            self.lower_nested_subs(&r.target, in_cond, in_sub, in_bg);
            if split_effect_free {
                if redirect_is_effect_free(&lowered) {
                    effect_free.record(&r.target, lowered, target_truncated);
                } else {
                    effectful.record(&r.target, lowered, target_truncated);
                }
            } else {
                combined.record(&r.target, lowered, target_truncated);
            }
        }
        if split_effect_free {
            let effectful = effectful.into_evidence();
            if !effectful.redirects.is_empty() || effectful.overflow {
                let mut intents = redirect_intents_only(&effectful.redirects);
                if intents.is_empty() && effectful.overflow {
                    intents.push(IntentKind::ControlFlowCheck);
                }
                if !intents.is_empty() {
                    self.push_synthetic_redirect_intent(
                        intents,
                        effectful,
                        in_pipeline,
                        in_cond,
                        in_sub,
                        in_bg,
                    );
                }
            }
            let effect_free = effect_free.into_evidence();
            if effect_free.redirects.is_empty() && !effect_free.overflow {
                return None;
            }
            return Some(effect_free);
        }
        let combined = combined.into_evidence();
        if combined.redirects.is_empty() && !combined.overflow {
            return None;
        }
        let mut intents = redirect_intents_only(&combined.redirects);
        if !intents.is_empty() || combined.overflow {
            if intents.is_empty() {
                intents.push(IntentKind::ControlFlowCheck);
            }
            self.push_synthetic_redirect_intent(
                intents,
                combined,
                in_pipeline,
                in_cond,
                in_sub,
                in_bg,
            );
            return None;
        }
        Some(combined)
    }

    fn push_synthetic_redirect_intent(
        &mut self,
        intents: Vec<IntentKind>,
        evidence: RedirectEvidence,
        in_pipeline: bool,
        in_cond: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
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
        let mut effects = effects_from_intents(":redirect", None, false, &intents, &[], &[], &[]);
        if overflow {
            effects.push(Effect::Unknown {
                reason: TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }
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
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            in_pipeline,
            in_conditional: in_cond,
            in_subshell: in_sub,
            in_background: in_bg,
        });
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
        let mut vars_seen: HashSet<&str> = HashSet::new();
        for assignment in env_assignments {
            if !key_limits.overflow
                && keys_seen.insert(assignment.key.as_str())
                && key_limits.charge(assignment.key.len())
            {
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

    // Attach leading trap prefix assignments once, to the first handler
    // command intent, merging input-sized key lists through hash-backed
    // membership. Other handler intents receive only a key-free env_mutation
    // marker so Cedar env_mutation policies still see the inherited mutation
    // without multiplying prefix keys across every command.
    fn attach_trap_env_assignment_evidence(
        &mut self,
        start: usize,
        env_assignments: &[abalone_syntax::ir::EnvAssignment],
    ) {
        if start >= self.intents.len() {
            return;
        }
        let TrapEnvEvidence {
            env_keys,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = Self::trap_env_assignment_evidence(env_assignments);
        {
            let intent = &mut self.intents[start];
            merge_unique_strings(&mut intent.env_keys, &env_keys);
            merge_unique_strings(&mut intent.variables_used, &variables_used);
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
        for intent in &mut self.intents[start + 1..] {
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
    // to the trap statement's action intents. Variable names and redirect
    // records are attached once to the first action intent (or a synthetic
    // trap intent when the action produced no command intent), while only
    // constant-size presence flags reach later action intents so handler size
    // cannot multiply owned redirect target strings. Overflow fails closed with
    // a static `Effect::Unknown` reason.
    fn attach_trap_redirect_evidence(
        &mut self,
        start: usize,
        end: usize,
        evidence: RedirectEvidence,
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        let RedirectEvidence {
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = evidence;
        let has_variable = has_variable || !variables_used.is_empty();
        if start >= end {
            let intents = vec![IntentKind::ControlFlowCheck];
            let mut effects = effects_from_intents("trap", None, false, &intents, &[], &[], &[]);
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
        }
        {
            let first = &mut self.intents[start];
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
        for intent in &mut self.intents[start + 1..end] {
            intent.has_variable |= has_variable;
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
        let evidence = Self::trap_env_assignment_evidence(env_assignments);
        self.push_trap_env_assignment_intent(evidence, in_pipeline, in_sub, in_bg);
    }

    fn push_trap_env_assignment_intent(
        &mut self,
        evidence: TrapEnvEvidence,
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        let TrapEnvEvidence {
            env_keys,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = evidence;
        let has_variable = has_variable || !variables_used.is_empty();
        let intents = vec![IntentKind::VariableAssignment];
        let mut effects = effects_from_intents("trap", None, false, &intents, &[], &[], &env_keys);
        if !effects
            .iter()
            .any(|effect| matches!(effect, Effect::EnvMutation { .. }))
        {
            effects.push(Effect::EnvMutation { keys: Vec::new() });
        }
        if overflow {
            effects.push(Effect::Unknown {
                reason: TRAP_EVIDENCE_OVERFLOW_REASON.to_string(),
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
            has_variable,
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
    ) -> usize {
        let TrapEnvEvidence {
            env_keys,
            mut variables_used,
            has_variable: env_has_variable,
            mut has_command_sub,
            overflow,
        } = Self::trap_env_assignment_evidence(env_assignments);
        let mut variables_seen: HashSet<String> = variables_used.iter().cloned().collect();
        collect_word_effects(
            word,
            &mut variables_used,
            &mut variables_seen,
            &mut has_command_sub,
        );
        let has_variable = env_has_variable || !variables_used.is_empty();
        self.lower_nested_subs(word, true, in_sub, in_bg);

        let intents = vec![IntentKind::ArbitraryExec {
            runner: "dynamic trap handler".to_string(),
        }];
        let mut effects = effects_from_intents("trap", None, false, &intents, &[], &[], &env_keys);
        if !env_assignments.is_empty()
            && !effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. }))
        {
            effects.push(Effect::EnvMutation { keys: Vec::new() });
        }
        effects.push(Effect::Unknown {
            reason: "dynamic trap handler is not statically resolvable".to_string(),
        });
        if overflow {
            effects.push(Effect::Unknown {
                reason: TRAP_EVIDENCE_OVERFLOW_REASON.to_string(),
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
        let trap_index = self.intents.len();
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
    ) -> CommandIntent {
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

        let (mut intents, mut family, flavor) = if redirect_only {
            let mut intents = redirect_intents_only(&redirects);
            if intents.is_empty() {
                // Descriptor-only, here-string, or here-document redirects have
                // no file effects; keep a non-executing synthetic marker.
                intents.push(IntentKind::ControlFlowCheck);
            }
            (
                intents,
                CoreutilFamily::ShellBuiltin,
                EnvironmentFlavor::Auto,
            )
        } else if cmd.program.is_none() {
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

        let has_variable = !variables_used.is_empty();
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
            has_variable,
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
