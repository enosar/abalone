//! Grouped command specifications for the Layer 2 catalog, split into bounded
//! modules.

use crate::catalog::Spec;

macro_rules! entries {
    ($risk:expr, $intents:expr, $port:expr, $danger:expr; $($name:literal),+ $(,)?) => {
        &[
            $(
                Spec {
                    name: $name,
                    base_risk: $risk,
                    intents: $intents,
                    default_port: $port,
                    dangerous_flags: $danger,
                }
            ),+
        ]
    };
}

mod core;
mod network;
mod system;
mod tools;

pub(crate) fn lookup_spec(name: &str) -> Option<Spec> {
    for groups in [core::GROUPS, network::GROUPS, tools::GROUPS, system::GROUPS] {
        for group in groups {
            for spec in *group {
                if spec.name == name {
                    return Some(*spec);
                }
            }
        }
    }
    None
}

pub(crate) fn all_names() -> Vec<&'static str> {
    let mut names = Vec::new();
    for module in [core::GROUPS, network::GROUPS, tools::GROUPS, system::GROUPS] {
        for group in module {
            for spec in *group {
                if !names.contains(&spec.name) {
                    names.push(spec.name);
                }
            }
        }
    }
    names
}

#[cfg(test)]
pub(crate) fn all_groups() -> Vec<&'static [Spec]> {
    let mut groups = Vec::new();
    for module in [core::GROUPS, network::GROUPS, tools::GROUPS, system::GROUPS] {
        groups.extend_from_slice(module);
    }
    groups
}
