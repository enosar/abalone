use std::collections::BTreeSet;

use abalone::catalog::{
    lookup_catalog_entry, SHELL_ASH_BUILTINS, SHELL_BASH_BUILTINS, SHELL_BUILTINS,
    SHELL_SH_BUILTINS, SHELL_ZSH_BUILTINS, TOP_250_COMMANDS,
};

const TOP_RISK_MANIFEST: &str =
    include_str!("../tools/qemu-harness/vm/generators/top_risk_commands.txt");
const VM_COVERAGE: &str = include_str!("../tools/qemu-harness/COVERAGE.md");

#[test]
fn top_risk_manifest_matches_catalog_top_quartile() {
    let manifest: Vec<&str> = TOP_RISK_MANIFEST
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(manifest.len(), 63, "top quartile of 250 is 63 commands");

    let mut ranked: Vec<(usize, &str, u8)> = TOP_250_COMMANDS
        .iter()
        .enumerate()
        .map(|(index, &name)| {
            let risk = lookup_catalog_entry(name)
                .unwrap_or_else(|| panic!("missing catalog entry for `{name}`"))
                .base_risk;
            (index, name, risk)
        })
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let expected: Vec<&str> = ranked
        .iter()
        .take(manifest.len())
        .map(|(_, name, _)| *name)
        .collect();
    assert_eq!(
        manifest, expected,
        "top-risk manifest must be base_risk descending with catalog-order ties"
    );
}

#[test]
fn top_risk_manifest_is_documented_in_vm_coverage() {
    for name in TOP_RISK_MANIFEST
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let row = format!("| `{name}` |");
        assert!(
            VM_COVERAGE.contains(&row),
            "top-risk command `{name}` has no row in tools/qemu-harness/COVERAGE.md"
        );
    }
}

#[test]
fn builtin_dialect_sets_cover_every_catalog_builtin() {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for list in [
        SHELL_SH_BUILTINS,
        SHELL_ASH_BUILTINS,
        SHELL_BASH_BUILTINS,
        SHELL_ZSH_BUILTINS,
    ] {
        seen.extend(list.iter().copied());
    }
    seen.extend(["echo", "printf"]);
    let missing: Vec<&str> = SHELL_BUILTINS
        .iter()
        .copied()
        .filter(|name| !seen.contains(name))
        .collect();
    assert!(
        missing.is_empty(),
        "builtin dialect sets miss catalog builtins: {missing:?}"
    );
    assert_eq!(SHELL_BUILTINS.len(), 119);
}
