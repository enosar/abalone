use abalone_intent::intent::{Effect, IntentProgram};

use crate::RiskFactor;

// Counts are capped before multiplying, including for caller-constructed IR.
fn charge(count: u16, weight: u16, cap: u16) -> u8 {
    (count.min(99) * weight).min(cap) as u8
}

pub(super) fn score_complexity(program: &IntentProgram, factors: &mut Vec<RiskFactor>) -> u16 {
    let counts = &program.complexity;
    // Keep the old conservative command count when lowering adds semantic
    // carriers or discovers commands inside a literal interpreter payload.
    let commands = program.intents.len().max(usize::from(counts.commands));
    let mut total = 0u16;
    let mut add = |count, weight, cap, category: &str, label: &str| {
        let points = charge(count, weight, cap);
        if points != 0 {
            total += u16::from(points);
            factors.push(RiskFactor {
                category: category.to_string(),
                points,
                reason: format!("{count} {label}"),
            });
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

    let mut device_points = 0;
    for intent in &program.intents {
        for effect in &intent.effects {
            let paths = match effect {
                Effect::FileRead { paths }
                | Effect::FileWrite { paths, .. }
                | Effect::FileDelete { paths, .. }
                | Effect::FileMetadata { paths } => paths,
                _ => continue,
            };
            for path in paths {
                device_points = device_points.max(device_charge(path));
            }
        }
        // Shell network devices can lower to Network instead of file effects.
        for redirect in &intent.redirects {
            device_points = device_points.max(device_charge(&redirect.target));
        }
    }
    if device_points != 0 {
        total += u16::from(device_points);
        factors.push(RiskFactor {
            category: "device".to_string(),
            points: device_points,
            reason: "accesses unusual /dev paths (device or indirect I/O)".to_string(),
        });
    }
    total
}

// Inspect actual file/redirect operands, never literal output text. Components
// handle repeated slashes and `.` without allocating or consulting the host.
// Parent traversal below /dev stays conservatively device-like: aliases and
// symlinks cannot be resolved by this static checker.
fn device_charge(path: &str) -> u8 {
    if !path.starts_with('/') {
        return 0;
    }
    let mut parts = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".");
    if parts.next() != Some("dev") {
        return 0;
    }
    match parts.next() {
        Some("null") if parts.next().is_none() => 0,
        Some("tcp" | "udp" | "fd" | "stdin" | "stdout" | "stderr") => 20,
        _ => 15,
    }
}
