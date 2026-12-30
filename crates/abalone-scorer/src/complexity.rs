use abalone_intent::intent::IntentProgram;

use crate::{add_factor, RiskAxis, RiskEvidence, RiskFactor};

// Counts are capped before multiplying, including for caller-constructed IR.
fn charge(count: u16, weight: u16, cap: u16) -> u8 {
    (count.min(99) * weight).min(cap) as u8
}

pub(super) fn score_complexity(
    program: &IntentProgram,
    scores: &mut [u8; 5],
    factors: &mut Vec<RiskFactor>,
) {
    let counts = &program.complexity;
    // Keep the old conservative command count when lowering adds semantic
    // carriers or discovers commands inside a literal interpreter payload.
    let commands = program.intents.len().max(usize::from(counts.commands));
    let mut add = |count, weight, cap, category: &str, label: &str| {
        let points = charge(count, weight, cap);
        if points != 0 {
            add_factor(
                scores,
                factors,
                RiskAxis::DangerousComposition,
                RiskEvidence::Syntax,
                category,
                points,
                format!("{count} {label}"),
            );
        }
    };
    add(
        commands.saturating_sub(1).min(99) as u16,
        3,
        30,
        "complexity",
        "additional commands in script",
    );
    add(
        counts.pipes.saturating_sub(1),
        3,
        12,
        "complexity_pipe",
        "pipeline connectors beyond the first",
    );
    add(
        counts.redirects,
        3,
        15,
        "complexity_redirect",
        "redirections",
    );
    add(
        counts.advanced_redirects,
        5,
        15,
        "complexity_descriptor",
        "advanced redirections (descriptor plumbing, combined streams, or inline input)",
    );
    add(
        counts.expansions,
        2,
        12,
        "complexity_expansion",
        "parameter or arithmetic expansions",
    );
    add(
        counts.substitutions,
        5,
        20,
        "complexity_substitution",
        "command or process substitutions",
    );
    add(
        counts.control_flow,
        4,
        20,
        "complexity_control_flow",
        "compound shell constructs",
    );
    add(
        counts.max_nesting.saturating_sub(1),
        4,
        16,
        "complexity_nesting",
        "shell nesting levels beyond the first",
    );
}
