//! Deterministic risk scoring for `abalone` Intent IR.

use abalone_intent::coreutils::{classify_command, unmodeled_external_profile, CoreutilFamily};
use abalone_intent::intent::{CommandIntent, IntentKind, IntentProgram};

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

/// Individual contribution to the overall risk score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskFactor {
    pub category: String,
    pub points: u8,
    pub reason: String,
}

/// Risk assessment for a shell script/command, bounded to `0..=99`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskScore {
    score: u8,
    pub level: RiskLevel,
    pub factors: Vec<RiskFactor>,
}

impl RiskScore {
    /// Return the numeric risk score clamped to `0..=99`.
    #[must_use]
    pub fn score(&self) -> u8 {
        self.score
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
    let mut total: u16 = 0;
    let mut factors = Vec::new();

    if intent_prog.intents.is_empty() {
        return RiskScore {
            score: 0,
            level: RiskLevel::Low,
            factors,
        };
    }

    // Take the highest command base risk, plus additive structural/flag risks.
    let mut max_cmd_risk: u16 = 0;

    for intent in &intent_prog.intents {
        let cmd_risk = score_command_intent(intent, &mut factors);
        if cmd_risk > max_cmd_risk {
            max_cmd_risk = cmd_risk;
        }
    }

    total = total.saturating_add(max_cmd_risk).min(99);

    // Multi-command complexity penalty
    if intent_prog.intents.len() > 1 {
        let extra = ((intent_prog.intents.len() - 1) * 3).min(15) as u8;
        total = total.saturating_add(u16::from(extra)).min(99);
        factors.push(RiskFactor {
            category: "complexity".to_string(),
            points: extra,
            reason: format!("{} commands in script", intent_prog.intents.len()),
        });
    }

    if intent_prog.has_pipes {
        total = total.saturating_add(5).min(99);
        factors.push(RiskFactor {
            category: "pipe".to_string(),
            points: 5,
            reason: "uses pipeline".to_string(),
        });
    }

    if intent_prog.has_conditionals {
        total = total.saturating_add(5).min(99);
        factors.push(RiskFactor {
            category: "conditional".to_string(),
            points: 5,
            reason: "uses conditional control flow".to_string(),
        });
    }

    if intent_prog.has_subshells {
        total = total.saturating_add(10).min(99);
        factors.push(RiskFactor {
            category: "subshell".to_string(),
            points: 10,
            reason: "spawns subshell".to_string(),
        });
    }

    if intent_prog.has_background {
        total = total.saturating_add(15).min(99);
        factors.push(RiskFactor {
            category: "background".to_string(),
            points: 15,
            reason: "runs command in background (`&`)".to_string(),
        });
    }

    let clamped = total.min(99) as u8;
    RiskScore {
        score: clamped,
        level: RiskLevel::from_score(clamped),
        factors,
    }
}

// Compute the risk contribution (0..=99) for a single lowered command intent.
fn score_command_intent(intent: &CommandIntent, factors: &mut Vec<RiskFactor>) -> u16 {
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
    let mut risk = u16::from(profile.base_risk);

    let program_name = abalone_intent::display_program_label(&intent.program);
    let program_label = if intent.delegated_program.is_some() {
        format!(
            "{} -> {}",
            program_name,
            abalone_intent::display_program_label(scoring_program)
        )
    } else {
        program_name.to_string()
    };
    factors.push(RiskFactor {
        category: "command".to_string(),
        points: profile.base_risk,
        reason: format!(
            "`{program_label}` ({}, intent: {})",
            intent.family.as_str(),
            intent.primary_intent_name()
        ),
    });

    // Intent-specific escalations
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
                    risk = risk.saturating_add(15).min(99);
                    factors.push(RiskFactor {
                        category: "flag".to_string(),
                        points: 15,
                        reason: format!("recursive deletion in `{program_name}`"),
                    });
                    delete_recursive_escalated = true;
                }
                if *force && !delete_force_escalated {
                    risk = risk.saturating_add(10).min(99);
                    factors.push(RiskFactor {
                        category: "flag".to_string(),
                        points: 10,
                        reason: format!("forced deletion in `{program_name}`"),
                    });
                    delete_force_escalated = true;
                }
            }
            IntentKind::ArbitraryExec { runner } if !exec_escalated => {
                risk = risk.saturating_add(25).min(99);
                factors.push(RiskFactor {
                    category: "arbitrary_exec".to_string(),
                    points: 25,
                    reason: format!("arbitrary command execution via `{runner}`"),
                });
                exec_escalated = true;
            }
            IntentKind::PrivilegeEscalation if !privilege_escalated => {
                risk = risk.saturating_add(10).min(99);
                factors.push(RiskFactor {
                    category: "privilege".to_string(),
                    points: 10,
                    reason: format!("privilege escalation via `{program_name}`"),
                });
                privilege_escalated = true;
            }
            _ => {}
        }
    }

    // Dangerous flag check from coreutils profile
    for flag in &intent.flags {
        if profile.dangerous_flags.contains(&flag.as_str()) {
            risk = risk.saturating_add(8).min(99);
            factors.push(RiskFactor {
                category: "dangerous_flag".to_string(),
                points: 8,
                reason: format!("sensitive flag `{flag}` on `{program_name}`"),
            });
        }
    }

    // Variables & command substitutions
    if intent.has_variable || !intent.variables_used.is_empty() {
        risk = risk.saturating_add(8).min(99);
        let reason = if intent.variables_used.is_empty() {
            "variable expansion".to_string()
        } else {
            format!("variable expansion ({})", intent.variables_used.join(", "))
        };
        factors.push(RiskFactor {
            category: "variable".to_string(),
            points: 8,
            reason,
        });
    }

    if intent.has_command_sub {
        risk = risk.saturating_add(25).min(99);
        factors.push(RiskFactor {
            category: "command_substitution".to_string(),
            points: 25,
            reason: format!("command substitution in `{program_name}`"),
        });
    }

    // Network & port-binding effects
    if intent.has_network_effect() {
        risk = risk.saturating_add(10).min(99);
        factors.push(RiskFactor {
            category: "network".to_string(),
            points: 10,
            reason: format!("network activity on `{program_name}`"),
        });
    }

    if intent.has_port_bind() {
        risk = risk.saturating_add(15).min(99);
        factors.push(RiskFactor {
            category: "port_bind".to_string(),
            points: 15,
            reason: format!("binds network port(s) on `{program_name}`"),
        });
    }

    // Write redirects
    if intent.redirects.iter().any(|r| r.is_write) {
        risk = risk.saturating_add(12).min(99);
        factors.push(RiskFactor {
            category: "redirect_write".to_string(),
            points: 12,
            reason: format!("file write redirection on `{program_name}`"),
        });
    }

    risk.min(99)
}
