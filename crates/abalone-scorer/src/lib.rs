//! Deterministic risk scoring for `abalone` Intent IR.

use abalone_intent::coreutils::{classify_command, unmodeled_external_profile, CoreutilFamily};
use abalone_intent::intent::{CommandIntent, Effect, IntentKind, IntentProgram};

mod axes;
mod complexity;
mod targets;

pub use axes::{RiskAxes, RiskAxis};

/// Qualitative risk tier corresponding to a 0–99 numeric score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    /// 0..=24
    Low,
    /// 25..=49
    Medium,
    /// 50..=74
    High,
    /// 75..=99
    Critical,
}

impl RiskLevel {
    /// Map a numeric `0..=99` risk score to its qualitative [`RiskLevel`].
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=24 => RiskLevel::Low,
            25..=49 => RiskLevel::Medium,
            50..=74 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    }
}

/// Retained static IR evidence responsible for a risk observation.
///
/// Indices refer to the supplied [`IntentProgram`], never runtime events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskEvidence {
    Command {
        command_index: usize,
    },
    Effect {
        command_index: usize,
        effect_index: usize,
    },
    Redirect {
        command_index: usize,
        redirect_index: usize,
    },
    Syntax,
    CanonicalGraph,
}

/// One observed contribution to an axis, not an additive headline contribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskFactor {
    pub category: String,
    /// Observed weight before command selection and axis capping.
    pub points: u8,
    pub reason: String,
    pub axis: RiskAxis,
    /// Applied axis points; zero for a losing command or an already capped axis.
    pub applied_points: u8,
    pub evidence: RiskEvidence,
}

/// Risk assessment for a shell script/command, bounded to `0..=99`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskScore {
    score: u8,
    axes: RiskAxes,
    pub level: RiskLevel,
    pub factors: Vec<RiskFactor>,
}

impl RiskScore {
    /// Return the numeric risk score clamped to `0..=99`.
    #[must_use]
    pub fn score(&self) -> u8 {
        self.score
    }

    /// Return the five independently bounded risk dimensions.
    #[must_use]
    pub fn axes(&self) -> &RiskAxes {
        &self.axes
    }

    #[must_use]
    pub fn axis_score(&self, axis: RiskAxis) -> u8 {
        self.axes.get(axis)
    }
}

impl std::fmt::Display for RiskLevel {
    // Format RiskLevel as a lowercase tier label.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        };
        f.write_str(label)
    }
}

impl std::fmt::Display for RiskScore {
    // Format RiskScore as `<score>/99 (<level>)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/99 ({})", self.score, self.level)
    }
}

/// Deterministically score an [`IntentProgram`] on a `0..=99` risk scale.
#[must_use]
pub fn score_intent_program(intent_prog: &IntentProgram) -> RiskScore {
    let mut scores = [0u8; 5];
    let mut winners = [None; 5];
    let mut factors = Vec::new();

    // Commands compete independently on each axis; ties retain the first.
    for (command_index, intent) in intent_prog.intents.iter().enumerate() {
        let command_scores = score_command_intent(intent, command_index, &mut factors);
        for axis in RiskAxis::ALL {
            let index = axis.index();
            if command_scores[index] > scores[index] {
                scores[index] = command_scores[index];
                winners[index] = Some(command_index);
            }
        }
    }
    for factor in &mut factors {
        let command_index = match factor.evidence {
            RiskEvidence::Command { command_index }
            | RiskEvidence::Effect { command_index, .. }
            | RiskEvidence::Redirect { command_index, .. } => command_index,
            RiskEvidence::Syntax | RiskEvidence::CanonicalGraph => continue,
        };
        if winners[factor.axis.index()] != Some(command_index) {
            factor.applied_points = 0;
        }
    }

    complexity::score_complexity(intent_prog, &mut scores, &mut factors);
    for (present, category, points, reason) in [
        (intent_prog.has_pipes, "pipe", 5, "uses pipeline"),
        (
            intent_prog.has_conditionals,
            "conditional",
            5,
            "uses conditional control flow",
        ),
        (intent_prog.has_subshells, "subshell", 10, "spawns subshell"),
        (
            intent_prog.has_background,
            "background",
            15,
            "runs command in background (`&`)",
        ),
    ] {
        if present {
            add_factor(
                &mut scores,
                &mut factors,
                RiskAxis::DangerousComposition,
                RiskEvidence::Syntax,
                category,
                points,
                reason.to_string(),
            );
        }
    }
    targets::score_targets(intent_prog, &mut scores, &mut factors);
    if intent_prog.canonical.incomplete {
        add_factor(
            &mut scores,
            &mut factors,
            RiskAxis::Uncertainty,
            RiskEvidence::CanonicalGraph,
            "incomplete_graph",
            20,
            "canonical analysis is incomplete".to_string(),
        );
    }

    let axes = RiskAxes::new(scores);
    let score = axes.overall_score();
    RiskScore {
        score,
        axes,
        level: RiskLevel::from_score(score),
        factors,
    }
}

fn add_factor(
    scores: &mut [u8; 5],
    factors: &mut Vec<RiskFactor>,
    axis: RiskAxis,
    evidence: RiskEvidence,
    category: &str,
    points: u8,
    reason: String,
) {
    let score = &mut scores[axis.index()];
    let applied_points = points.min(99 - *score);
    *score += applied_points;
    factors.push(RiskFactor {
        category: category.to_string(),
        points,
        reason,
        axis,
        applied_points,
        evidence,
    });
}

// Compute independently capped command subtotals and retain every observation.
fn score_command_intent(
    intent: &CommandIntent,
    command_index: usize,
    factors: &mut Vec<RiskFactor>,
) -> [u8; 5] {
    let scoring_program = intent
        .delegated_program
        .as_deref()
        .unwrap_or(&intent.program);
    let synthetic_marker = intent.family == CoreutilFamily::ShellBuiltin
        && intent.delegated_program.is_none()
        && (matches!(intent.program.as_str(), ":assign" | ":redirect")
            || (intent.program == ":pipeline"
                && !intent.intents.is_empty()
                && intent
                    .intents
                    .iter()
                    .all(|kind| matches!(kind, IntentKind::ControlFlowCheck))));
    let profile = if synthetic_marker {
        abalone_intent::coreutils::CommandProfile {
            family: CoreutilFamily::ShellBuiltin,
            base_risk: 2,
            dangerous_flags: &[],
        }
    } else {
        let profile = classify_command(scoring_program);
        if profile.family == CoreutilFamily::ShellBuiltin
            && intent
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ExternalCommand))
        {
            unmodeled_external_profile()
        } else {
            profile
        }
    };
    let base_axis = match intent.primary_intent() {
        Some(
            IntentKind::ReadFiles { .. }
            | IntentKind::NetworkSend { .. }
            | IntentKind::NetworkReceive { .. }
            | IntentKind::DnsResolve { .. }
            | IntentKind::NetworkListen { .. },
        ) => RiskAxis::Disclosure,
        Some(IntentKind::ArbitraryExec { .. } | IntentKind::ExternalCommand) | None => {
            RiskAxis::Uncertainty
        }
        // Legacy intrinsic-impact baseline, not proof of concrete damage.
        _ => RiskAxis::Damage,
    };
    let mut scores = [0u8; 5];
    let evidence = RiskEvidence::Command { command_index };
    let program_name = abalone_intent::display_program_label(&intent.program);
    let reason = if intent.delegated_program.is_some() {
        format!(
            "`{program_name} -> {}` ({}, intent: {})",
            abalone_intent::display_program_label(scoring_program),
            intent.family.as_str(),
            intent.primary_intent_name()
        )
    } else {
        format!(
            "`{program_name}` ({}, intent: {})",
            intent.family.as_str(),
            intent.primary_intent_name()
        )
    };
    add_factor(
        &mut scores,
        factors,
        base_axis,
        evidence,
        "command",
        profile.base_risk,
        reason,
    );

    let mut delete_recursive_escalated = false;
    let mut delete_force_escalated = false;
    let mut exec_escalated = false;
    let mut privilege_escalated = false;
    for kind in &intent.intents {
        match kind {
            IntentKind::DeleteFiles {
                recursive, force, ..
            } => {
                if *recursive && !delete_recursive_escalated {
                    add_factor(
                        &mut scores,
                        factors,
                        RiskAxis::Damage,
                        evidence,
                        "flag",
                        15,
                        format!("recursive deletion in `{program_name}`"),
                    );
                    delete_recursive_escalated = true;
                }
                if *force && !delete_force_escalated {
                    add_factor(
                        &mut scores,
                        factors,
                        RiskAxis::Damage,
                        evidence,
                        "flag",
                        10,
                        format!("forced deletion in `{program_name}`"),
                    );
                    delete_force_escalated = true;
                }
            }
            IntentKind::ArbitraryExec { runner } if !exec_escalated => {
                add_factor(
                    &mut scores,
                    factors,
                    RiskAxis::Uncertainty,
                    evidence,
                    "arbitrary_exec",
                    25,
                    format!(
                        "arbitrary command execution via `{}`",
                        abalone_intent::display_program_label(runner)
                    ),
                );
                exec_escalated = true;
            }
            IntentKind::PrivilegeEscalation if !privilege_escalated => {
                add_factor(
                    &mut scores,
                    factors,
                    RiskAxis::Damage,
                    evidence,
                    "privilege",
                    10,
                    format!("privilege escalation via `{program_name}`"),
                );
                privilege_escalated = true;
            }
            _ => {}
        }
    }
    for flag in &intent.flags {
        if profile.dangerous_flags.contains(&flag.as_str()) {
            add_factor(
                &mut scores,
                factors,
                base_axis,
                evidence,
                "dangerous_flag",
                8,
                format!("sensitive flag `{flag}` on `{program_name}`"),
            );
        }
    }
    if intent.has_variable || !intent.variables_used.is_empty() {
        let mut reason = "variable expansion".to_string();
        if !intent.variables_used.is_empty() {
            reason.push_str(" (");
            for (index, variable) in intent.variables_used.iter().enumerate() {
                if index != 0 {
                    reason.push_str(", ");
                }
                reason.push_str(variable);
            }
            reason.push(')');
        }
        add_factor(
            &mut scores,
            factors,
            RiskAxis::Uncertainty,
            evidence,
            "variable",
            8,
            reason,
        );
    }
    if intent.has_command_sub {
        add_factor(
            &mut scores,
            factors,
            RiskAxis::DangerousComposition,
            evidence,
            "command_substitution",
            25,
            format!("command substitution in `{program_name}`"),
        );
    }
    if let Some(effect_index) = intent
        .effects
        .iter()
        .position(|effect| matches!(effect, Effect::Network { .. }))
    {
        add_factor(
            &mut scores,
            factors,
            RiskAxis::Disclosure,
            RiskEvidence::Effect {
                command_index,
                effect_index,
            },
            "network",
            10,
            format!("network activity on `{program_name}`"),
        );
    }
    if let Some(effect_index) = intent
        .effects
        .iter()
        .position(|effect| matches!(effect, Effect::PortBind { .. }))
    {
        add_factor(
            &mut scores,
            factors,
            RiskAxis::Disclosure,
            RiskEvidence::Effect {
                command_index,
                effect_index,
            },
            "port_bind",
            15,
            format!("binds network port(s) on `{program_name}`"),
        );
    }
    if let Some(redirect_index) = intent
        .redirects
        .iter()
        .position(|redirect| redirect.is_write)
    {
        add_factor(
            &mut scores,
            factors,
            RiskAxis::Damage,
            RiskEvidence::Redirect {
                command_index,
                redirect_index,
            },
            "redirect_write",
            12,
            format!("file write redirection on `{program_name}`"),
        );
    }
    if let Some(effect_index) = intent
        .effects
        .iter()
        .position(|effect| matches!(effect, Effect::Unknown { .. }))
    {
        add_factor(
            &mut scores,
            factors,
            RiskAxis::Uncertainty,
            RiskEvidence::Effect {
                command_index,
                effect_index,
            },
            "unknown_effect",
            15,
            "command has an unresolved effect".to_string(),
        );
    }
    scores
}
