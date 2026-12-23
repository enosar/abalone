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

struct RedirectCarrier {
    start: usize,
    end: usize,
    depth: Option<usize>,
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

    fn reserve_local(&mut self, target_len: usize) -> Option<usize> {
        // Charge a conservative two copies (record plus derived
        // effects/contexts) so synthetic targets cannot amplify beyond the
        // synthesis budget. A failed charge does not consume local state,
        // allowing later bounded entries to survive an oversized target or
        // variable.
        let copy_bytes = target_len.checked_mul(2)?;
        let next_bytes = self.bytes.checked_add(copy_bytes)?;
        let next_entries = self.entries.checked_add(1)?;
        if next_entries > TRAP_EVIDENCE_MAX_ENTRIES || next_bytes > TRAP_EVIDENCE_MAX_BYTES {
            self.overflow = true;
            return None;
        }
        Some(copy_bytes)
    }

    fn commit_local(&mut self, copy_bytes: usize) {
        // `reserve_local` already validated the addition and entry limit.
        self.bytes += copy_bytes;
        self.entries += 1;
    }

    fn charge(&mut self, target_len: usize) -> bool {
        let Some(copy_bytes) = self.reserve_local(target_len) else {
            return false;
        };
        if !crate::budget::try_consume_synthesis_budget(copy_bytes) {
            self.overflow = true;
            return false;
        }
        self.commit_local(copy_bytes);
        true
    }

    fn charge_local(&mut self, target_len: usize) -> bool {
        let Some(copy_bytes) = self.reserve_local(target_len) else {
            return false;
        };
        self.commit_local(copy_bytes);
        true
    }

    fn charge_global(&mut self, target_len: usize) -> bool {
        let Some(copy_bytes) = target_len.checked_mul(2) else {
            self.overflow = true;
            return false;
        };
        if !crate::budget::try_consume_synthesis_budget(copy_bytes) {
            self.overflow = true;
            return false;
        }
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
    // Effect-free metadata (here-strings, here-documents, descriptor-only
    // redirects) and effectful redirects keep independent target budgets so a
    // saturating here-string cannot evict a subsequent known write/read/network
    // target.
    metadata_target_limits: RedirectEvidenceLimits,
    effectful_target_limits: RedirectEvidenceLimits,
    variable_limits: RedirectEvidenceLimits,
    // Combined compound redirects retain metadata only when the compound also
    // emits effectful evidence or overflows. Charge metadata against the
    // aggregate budget after effectful records have claimed their share, and
    // skip aggregate charges entirely when the collected evidence is discarded.
    defer_metadata_budget: bool,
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
            metadata_target_limits: RedirectEvidenceLimits::new(),
            effectful_target_limits: RedirectEvidenceLimits::new(),
            variable_limits: RedirectEvidenceLimits::new(),
            defer_metadata_budget: false,
            overflow_signatures: Vec::new(),
        }
    }

    fn new_deferred_metadata() -> Self {
        Self {
            defer_metadata_budget: true,
            ..Self::new()
        }
    }

    fn target_limits(&mut self, effect_free: bool) -> &mut RedirectEvidenceLimits {
        if effect_free {
            &mut self.metadata_target_limits
        } else {
            &mut self.effectful_target_limits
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
                    let fits = if self.defer_metadata_budget {
                        self.variable_limits.charge_local(variable.name.len())
                    } else {
                        self.variable_limits.charge(variable.name.len())
                    };
                    if fits {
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
        let effect_free = redirect_is_effect_free(&redirect);
        let deferred_metadata = self.defer_metadata_budget && effect_free;
        let fits = if target_truncated {
            self.target_limits(effect_free).overflow = true;
            false
        } else if deferred_metadata {
            self.target_limits(effect_free)
                .charge_local(redirect.target.len())
        } else {
            self.target_limits(effect_free)
                .charge(redirect.target.len())
        };
        if fits {
            self.redirects.push(redirect);
            return;
        }
        self.overflow = true;
        // Always preserve effectful redirects and the first record of a
        // bucket; overflow metadata is bounded to a marker with `Unknown`.
        let preserve = self.redirects.is_empty() || !effect_free;
        if preserve {
            self.record_bounded_overflow(redirect, effect_free);
        }
    }

    fn record_bounded_overflow(&mut self, mut redirect: RedirectIntent, effect_free: bool) {
        redirect.target = TRUNCATED_REDIRECT_TARGET.to_string();
        let deferred_metadata = self.defer_metadata_budget && effect_free;
        let fits = if deferred_metadata {
            self.target_limits(effect_free)
                .charge_local(redirect.target.len())
        } else {
            self.target_limits(effect_free)
                .charge(redirect.target.len())
        };
        if fits {
            self.redirects.push(redirect);
            return;
        }
        // The metadata budget/caps are exhausted; retain at most one
        // constant-size representative per effect/kind signature so effectful
        // redirects stay policy-visible without unbounded entries.
        if !effect_free {
            let signature = (redirect.kind, redirect.is_write, redirect.network_operation);
            if !self.overflow_signatures.contains(&signature) {
                self.overflow_signatures.push(signature);
                self.redirects.push(redirect);
            }
        } else if self.redirects.is_empty() {
            self.redirects.push(redirect);
        }
    }

    // Charge aggregate budget for deferred metadata only once the combined
    // compound evidence is actually retained. Effectful records already
    // claimed their budget while recording, so metadata cannot starve known
    // writes/reads/network evidence; metadata that does not fit is dropped (or
    // collapsed to the bounded first-record marker).
    fn finalize_deferred_metadata_budget(&mut self) {
        if !self.defer_metadata_budget {
            return;
        }
        let variables = std::mem::take(&mut self.variables_used);
        for name in variables {
            if self.variable_limits.charge_global(name.len()) {
                self.variables_used.push(name);
            } else {
                self.overflow = true;
            }
        }
        let redirects = std::mem::take(&mut self.redirects);
        let mut kept = Vec::with_capacity(redirects.len());
        for mut redirect in redirects {
            if !redirect_is_effect_free(&redirect) {
                kept.push(redirect);
                continue;
            }
            if self
                .metadata_target_limits
                .charge_global(redirect.target.len())
            {
                kept.push(redirect);
                continue;
            }
            self.overflow = true;
            if kept.is_empty() {
                redirect.target = TRUNCATED_REDIRECT_TARGET.to_string();
                let _ = self
                    .metadata_target_limits
                    .charge_global(redirect.target.len());
                kept.push(redirect);
            }
        }
        self.redirects = kept;
    }

    fn has_overflow(&self) -> bool {
        self.overflow
            || self.metadata_target_limits.overflow
            || self.effectful_target_limits.overflow
            || self.variable_limits.overflow
    }

    fn into_evidence(self) -> RedirectEvidence {
        let has_variable = self.has_variable || !self.variables_used.is_empty();
        let overflow = self.overflow
            || self.metadata_target_limits.overflow
            || self.effectful_target_limits.overflow
            || self.variable_limits.overflow;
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
            || !crate::budget::try_consume_synthesis_budget(copy_bytes)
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
        intent_substitution_depths: Vec::new(),
        substitution_depth: 0,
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
    // Parallel to `intents`: the nested-substitution lowering depth at which
    // each intent was produced. Handler-program commands are lowered at the
    // trap's depth while substitution commands are lowered one level deeper.
    intent_substitution_depths: Vec<usize>,
    substitution_depth: usize,
    has_pipes: bool,
    has_conditionals: bool,
    has_subshells: bool,
    has_background: bool,
}

impl LowerCtx {
    fn push_intent(&mut self, intent: CommandIntent) {
        self.intent_substitution_depths
            .push(self.substitution_depth);
        self.intents.push(intent);
    }

    fn first_intent_at_depth(&self, start: usize, end: usize, depth: usize) -> Option<usize> {
        (start..end).find(|&index| self.intent_substitution_depths[index] == depth)
    }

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
                let mut handler_without_carrier = false;
                let mut deferred_trap_env = None;
                let redirect_carrier = match &trap.action {
                    abalone_syntax::ir::TrapAction::Handler(prog) => {
                        let handler_depth = self.substitution_depth;
                        let before = self.intents.len();
                        self.lower_program(prog, true, in_sub, in_bg, in_pipeline);
                        let handler_end = self.intents.len();
                        match self.first_intent_at_depth(before, handler_end, handler_depth) {
                            Some(carrier) => {
                                if !trap.env_assignments.is_empty() {
                                    self.attach_trap_env_assignment_evidence(
                                        carrier,
                                        handler_depth,
                                        &trap.env_assignments,
                                    );
                                }
                            }
                            None => {
                                handler_without_carrier = true;
                                if !trap.env_assignments.is_empty() {
                                    deferred_trap_env = Some(Self::trap_env_assignment_evidence(
                                        &trap.env_assignments,
                                    ));
                                }
                            }
                        }
                        RedirectCarrier {
                            start: before,
                            end: handler_end,
                            depth: Some(handler_depth),
                        }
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
                        RedirectCarrier {
                            start: trap_index,
                            end: trap_index + 1,
                            depth: None,
                        }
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
                        RedirectCarrier {
                            start: action_start,
                            end: self.intents.len(),
                            depth: None,
                        }
                    }
                };
                let redirect_evidence = self.lower_trailing_redirect_intents(
                    &trap.redirects,
                    in_pipeline,
                    true,
                    in_sub,
                    in_bg,
                    true,
                );
                match redirect_evidence {
                    Some(evidence) if handler_without_carrier => {
                        self.push_trap_synthetic_evidence_intent(
                            deferred_trap_env,
                            Some(evidence),
                            in_pipeline,
                            in_sub,
                            in_bg,
                        );
                    }
                    Some(evidence) => {
                        self.attach_trap_redirect_evidence(
                            redirect_carrier,
                            evidence,
                            in_pipeline,
                            in_sub,
                            in_bg,
                        );
                    }
                    None if handler_without_carrier => {
                        if let Some(env) = deferred_trap_env {
                            self.push_trap_synthetic_evidence_intent(
                                Some(env),
                                None,
                                in_pipeline,
                                in_sub,
                                in_bg,
                            );
                        }
                    }
                    None => {}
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
                    self.push_intent(intent);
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
        // Defer metadata (targets and variables) until effectful targets
        // have claimed the shared synthesis budget, so saturating here-strings
        // or variable names cannot evict known write/read/network targets.
        // Effectful targets themselves still charge immediately.
        let mut effect_free = RedirectGroup::new_deferred_metadata();
        let mut effectful = RedirectGroup::new_deferred_metadata();
        let mut combined = RedirectGroup::new_deferred_metadata();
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
            effectful.finalize_deferred_metadata_budget();
            effect_free.finalize_deferred_metadata_budget();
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
        if combined.redirects.is_empty() && !combined.has_overflow() {
            return None;
        }
        let mut intents = redirect_intents_only(&combined.redirects);
        if !intents.is_empty() || combined.has_overflow() {
            combined.finalize_deferred_metadata_budget();
            if intents.is_empty() {
                intents.push(IntentKind::ControlFlowCheck);
            }
            let combined = combined.into_evidence();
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
        Some(combined.into_evidence())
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
        self.push_intent(CommandIntent {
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
            if !keys_seen.contains(assignment.key.as_str())
                && key_limits.charge(assignment.key.len())
            {
                keys_seen.insert(assignment.key.as_str());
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

    // Attach leading trap prefix assignments once, to the first handler-depth
    // command intent, merging input-sized key lists through hash-backed
    // membership. Other handler-depth intents receive only a key-free
    // env_mutation marker so Cedar env_mutation policies still see the
    // inherited mutation without multiplying prefix keys across every command.
    // Nested substitution intents are lowered at a deeper substitution depth
    // and never inherit handler prefix evidence.
    fn attach_trap_env_assignment_evidence(
        &mut self,
        start: usize,
        handler_depth: usize,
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
        for index in start + 1..self.intents.len() {
            if self.intent_substitution_depths[index] != handler_depth {
                continue;
            }
            let intent = &mut self.intents[index];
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
    // to the trap statement's action intents. For static handlers the carrier
    // is the first command intent produced by the handler program itself, not a
    // nested substitution lowered while preparing its arguments; dynamic
    // handlers attach to the `trap` intent. Variable names and redirect records
    // attach once, while only constant-size presence flags reach later handler
    // command intents so handler size cannot multiply owned redirect target
    // strings and nested substitution intents stay unaffected. Overflow fails
    // closed with a static `Effect::Unknown` reason.
    fn attach_trap_redirect_evidence(
        &mut self,
        carrier_range: RedirectCarrier,
        evidence: RedirectEvidence,
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        let RedirectCarrier {
            start,
            end,
            depth: carrier_depth,
        } = carrier_range;
        let RedirectEvidence {
            redirects,
            variables_used,
            has_variable,
            has_command_sub,
            overflow,
        } = evidence;
        let has_variable = has_variable || !variables_used.is_empty();
        let carrier = match carrier_depth {
            Some(depth) => self.first_intent_at_depth(start, end, depth),
            None => (start < end).then_some(start),
        };
        let Some(carrier) = carrier else {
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
            self.push_intent(CommandIntent {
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
        };
        {
            let first = &mut self.intents[carrier];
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
        for index in start..end {
            if index == carrier {
                continue;
            }
            let matches_depth =
                carrier_depth.is_none_or(|depth| self.intent_substitution_depths[index] == depth);
            if !matches_depth {
                continue;
            }
            let intent = &mut self.intents[index];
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
        self.push_trap_synthetic_evidence_intent(Some(evidence), None, in_pipeline, in_sub, in_bg);
    }

    // Emit one policy-visible `trap` intent carrying prefix environment
    // assignment evidence and/or effect-free redirect metadata for trap
    // actions that have no handler-depth command intent to carry them. Both
    // kinds of evidence stay on the same intent so Cedar sees the inherited
    // env mutation together with the redirect metadata, with unknown and
    // presence flags merged coherently.
    fn push_trap_synthetic_evidence_intent(
        &mut self,
        env_evidence: Option<TrapEnvEvidence>,
        redirect_evidence: Option<RedirectEvidence>,
        in_pipeline: bool,
        in_sub: bool,
        in_bg: bool,
    ) {
        if env_evidence.is_none() && redirect_evidence.is_none() {
            return;
        }
        let has_env = env_evidence.is_some();
        let mut env_keys = Vec::new();
        let mut variables_used = Vec::new();
        let mut has_variable = false;
        let mut has_command_sub = false;
        let mut redirects = Vec::new();
        let mut unknown_reasons = Vec::new();
        if let Some(env) = env_evidence {
            env_keys = env.env_keys;
            merge_unique_strings(&mut variables_used, &env.variables_used);
            has_variable |= env.has_variable;
            has_command_sub |= env.has_command_sub;
            if env.overflow {
                unknown_reasons.push(TRAP_EVIDENCE_OVERFLOW_REASON.to_string());
            }
        }
        if let Some(redirect) = redirect_evidence {
            merge_unique_strings(&mut variables_used, &redirect.variables_used);
            has_variable |= redirect.has_variable;
            has_command_sub |= redirect.has_command_sub;
            redirects = redirect.redirects;
            if redirect.overflow {
                unknown_reasons.push(TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string());
            }
        }
        let has_variable = has_variable || !variables_used.is_empty();
        let intents = if has_env {
            vec![IntentKind::VariableAssignment]
        } else {
            vec![IntentKind::ControlFlowCheck]
        };
        let mut effects = effects_from_intents("trap", None, false, &intents, &[], &[], &env_keys);
        if has_env
            && !effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. }))
        {
            effects.push(Effect::EnvMutation { keys: Vec::new() });
        }
        for reason in unknown_reasons {
            effects.push(Effect::Unknown { reason });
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
        self.push_intent(CommandIntent {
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
            redirects,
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
        self.push_intent(CommandIntent {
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

        let variables_used;
        let mut has_command_sub;
        let has_variable;
        let mut redirects;
        let mut redirect_only_overflow = false;

        if redirect_only {
            // Redirect-only commands have no program/args/env words; collect
            // redirect targets and variable evidence through the bounded
            // redirect collector instead of retaining unbounded strings.
            let mut group = RedirectGroup::new_deferred_metadata();
            for r in &cmd.redirects {
                let (target, target_truncated) = bounded_redirect_target(&r.target);
                let lowered = lower_redirect_with_target(r, self.dialect, target);
                group.record(&r.target, lowered, target_truncated);
            }
            group.finalize_deferred_metadata_budget();
            let evidence = group.into_evidence();
            redirects = evidence.redirects;
            variables_used = evidence.variables_used;
            has_command_sub = evidence.has_command_sub;
            has_variable = evidence.has_variable;
            redirect_only_overflow = evidence.overflow;
        } else {
            let mut collected_variables = Vec::new();
            let mut variables_seen = HashSet::new();
            has_command_sub = false;

            if let Some(prog) = &cmd.program {
                collect_word_effects(
                    prog,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
            }
            for env in &cmd.env_assignments {
                collect_word_effects(
                    &env.value,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
            }
            for arg in &cmd.args {
                collect_word_effects(
                    arg,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
            }

            redirects = Vec::with_capacity(cmd.redirects.len());
            for r in &cmd.redirects {
                collect_word_effects(
                    &r.target,
                    &mut collected_variables,
                    &mut variables_seen,
                    &mut has_command_sub,
                );
                redirects.push(lower_redirect(r, self.dialect));
            }
            has_variable = !collected_variables.is_empty();
            variables_used = collected_variables;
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

        let mut effects = effects_from_intents(
            &program,
            delegated_program.as_deref(),
            wrapper_env_assignments,
            &intents,
            &flags,
            &positional_args,
            &env_keys,
        );
        if redirect_only_overflow {
            effects.push(Effect::Unknown {
                reason: TRAP_REDIRECT_EVIDENCE_OVERFLOW_REASON.to_string(),
            });
        }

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
                self.substitution_depth += 1;
                self.lower_program(prog, in_cond, true, in_bg, false);
                self.substitution_depth -= 1;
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
