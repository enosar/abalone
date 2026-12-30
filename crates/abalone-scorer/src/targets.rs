use abalone_intent::intent::{Effect, IntentProgram};

use crate::{add_factor, RiskAxis, RiskEvidence, RiskFactor};

#[derive(Clone, Copy)]
enum TargetClass {
    Device,
    IndirectDevice,
    Credential,
    Repository,
    System,
    Root,
}

impl TargetClass {
    fn points(self) -> u8 {
        match self {
            Self::Device => 15,
            Self::IndirectDevice | Self::Repository => 20,
            Self::System => 25,
            Self::Credential | Self::Root => 35,
        }
    }

    fn category(self) -> &'static str {
        match self {
            Self::Device | Self::IndirectDevice => "device",
            _ => "target_sensitivity",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Device | Self::IndirectDevice => {
                "accesses unusual /dev paths (device or indirect I/O)"
            }
            Self::Credential => {
                "accesses a statically recognized credential or secret configuration path"
            }
            Self::Repository => "accesses repository metadata",
            Self::System => "accesses system configuration or boot paths",
            Self::Root => "targets the filesystem root",
        }
    }
}

pub(super) fn score_targets(
    program: &IntentProgram,
    scores: &mut [u8; 5],
    factors: &mut Vec<RiskFactor>,
) {
    let mut highest: Option<(TargetClass, RiskEvidence)> = None;
    let mut observe = |path: &str, evidence| {
        if let Some(class) = classify(path) {
            if highest.is_none_or(|(previous, _)| class.points() > previous.points()) {
                highest = Some((class, evidence));
            }
        }
    };
    for (command_index, intent) in program.intents.iter().enumerate() {
        for (effect_index, effect) in intent.effects.iter().enumerate() {
            let paths = match effect {
                Effect::FileRead { paths }
                | Effect::FileWrite { paths, .. }
                | Effect::FileDelete { paths, .. }
                | Effect::FileMetadata { paths } => paths,
                _ => continue,
            };
            for path in paths {
                observe(
                    path,
                    RiskEvidence::Effect {
                        command_index,
                        effect_index,
                    },
                );
            }
        }
        // Special network devices may lower to Network instead of file effects.
        for (redirect_index, redirect) in intent.redirects.iter().enumerate() {
            observe(
                &redirect.target,
                RiskEvidence::Redirect {
                    command_index,
                    redirect_index,
                },
            );
        }
    }
    if let Some((class, evidence)) = highest {
        add_factor(
            scores,
            factors,
            RiskAxis::TargetSensitivity,
            evidence,
            class.category(),
            class.points(),
            class.reason().to_string(),
        );
    }
}

// Deliberately bounded lexical recognition, not secret detection or filesystem
// resolution. Ignore empty and dot components, but never resolve away `..`:
// sensitivity already observed before parent traversal is retained.
fn classify(path: &str) -> Option<TargetClass> {
    let absolute = path.starts_with('/');
    let parts = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".");
    let mut prefix = parts.clone();
    let Some(first) = prefix.next() else {
        return absolute.then_some(TargetClass::Root);
    };
    let second = prefix.next();
    let mut class = if absolute {
        match first {
            "dev" => match second {
                Some("null") if prefix.next().is_none() => None,
                Some("tcp" | "udp" | "fd" | "stdin" | "stdout" | "stderr") => {
                    Some(TargetClass::IndirectDevice)
                }
                _ => Some(TargetClass::Device),
            },
            "etc" if matches!(second, Some("shadow" | "gshadow")) => Some(TargetClass::Credential),
            "etc" | "boot" => Some(TargetClass::System),
            _ => None,
        }
    } else {
        None
    };
    let mut last = first;
    let mut saw_env = false;
    for part in parts {
        last = part;
        if matches!(part, ".ssh" | ".aws" | ".kube" | ".gnupg") || (part == ".." && saw_env) {
            return Some(TargetClass::Credential);
        }
        if part == ".git" && class.is_none_or(|value| value.points() < 20) {
            class = Some(TargetClass::Repository);
        }
        saw_env |= part == ".env" || part.starts_with(".env.");
    }
    if last == ".env" || last.starts_with(".env.") {
        return Some(TargetClass::Credential);
    }
    class
}
