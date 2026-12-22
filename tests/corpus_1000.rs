use abalone::catalog::TOP_150_COMMANDS;
use abalone::{
    lower_to_intent, parse_script, score_intent_program, Abalone, ShellDialect, ValidationSpec,
};

fn build_1000_corpus() -> Vec<(ShellDialect, String)> {
    let mut cases = Vec::with_capacity(1000);
    let dialects = [ShellDialect::Sh, ShellDialect::Bash, ShellDialect::Zsh];

    // 1. 150 commands covering every single tool in TOP_150_COMMANDS with realistic flags/args
    for (idx, cmd) in TOP_150_COMMANDS.iter().enumerate() {
        let dialect = dialects[idx % 3];
        let script = match idx % 5 {
            0 => format!("{cmd} --help"),
            1 => format!("{cmd} --version -v"),
            2 => format!("{cmd} -n 10 --output \"result_{idx}.txt\""),
            3 => format!("LANG=C {cmd} --flag=value \"arg with spaces {idx}\""),
            _ => format!("{cmd} -abc input_{idx}.dat"),
        };
        cases.push((dialect, script));
    }

    // 2. 500 pipelines of varying lengths (2 to 4 stages) combining coreutils + non-coreutils
    let stages_a = [
        "cat access.log",
        "rg -n \"ERROR\" src/",
        "git log --oneline -n 50",
        "ps aux",
        "kubectl get pods -A",
        "docker ps --format json",
        "journalctl -u sshd -n 100",
        "find . -type f -name '*.rs'",
        "curl -sS https://example.com/data.json",
        "aws s3 ls s3://my-bucket",
    ];
    let stages_b = [
        "grep -i warn",
        "jq '.items[] | .name'",
        "awk '{print $1, $2}'",
        "sed 's/foo/bar/g'",
        "sort -u",
        "head -n 20",
        "tail -n 15",
        "cut -d',' -f1,3",
        "tr '[:lower:]' '[:upper:]'",
        "wc -l",
    ];
    for i in 0..500 {
        let dialect = dialects[i % 3];
        let a = stages_a[i % stages_a.len()];
        let b = stages_b[(i / 10) % stages_b.len()];
        let c = stages_b[(i + 3) % stages_b.len()];
        let script = if i % 3 == 0 {
            format!("{a} | {b} | {c} | wc -l")
        } else {
            format!("{a} | {b}")
        };
        cases.push((dialect, script));
    }

    // 3. 150 conditional scripts (`if/elif/else/fi`, `&&`, `||`, `[ ... ]`, `[[ ... ]]`)
    for i in 0..150 {
        let dialect = dialects[i % 3];
        let script = match i % 5 {
            0 => format!(
                "if [ -f \"config_{i}.toml\" ]; then cat \"config_{i}.toml\"; else echo \"missing\"; fi"
            ),
            1 => "if git status --porcelain | grep -q '.'; then git diff --stat; elif cargo check; then echo ok; else exit_code=$?; fi".to_string(),
            2 => format!("cargo test --package pkg_{i} && cargo clippy || echo \"failed_{i}\""),
            3 => format!("mkdir -p \"build/{i}\" && cp src/main.rs \"build/{i}/main.rs\""),
            _ => format!(
                "if test -d \"$HOME/proj_{i}\"; then ls -la \"$HOME/proj_{i}\"; fi"
            ),
        };
        cases.push((dialect, script));
    }

    // 4. 100 variable-heavy & redirection scripts (`$VAR`, `${VAR:-default}`, `>`, `>>`, `2>&1`, `&>`, `<<<`)
    for i in 0..100 {
        let dialect = dialects[i % 3];
        let script = match (i % 4, dialect) {
            (0, _) => format!("echo \"user=${{USER:-anon}} idx={i}\" > \"out_{i}.log\" 2>&1"),
            (1, _) => {
                format!("ssh -i \"$HOME/.ssh/id_ed25519\" deploy@host_{i} uname -a >> ssh_{i}.log")
            }
            (2, ShellDialect::Bash | ShellDialect::Zsh) => {
                format!("jq '.status' <<< '{{\"status\":\"ok\",\"id\":{i}}}' &> \"jq_{i}.out\"")
            }
            (2, ShellDialect::Sh) => {
                format!("printf '%s\\n' \"$PATH\" > \"path_{i}.txt\"")
            }
            _ => format!(
                "ENV=prod_${{STAGE:-dev}} python3 script_{i}.py < \"in_{i}.txt\" > \"out_{i}.txt\""
            ),
        };
        cases.push((dialect, script));
    }

    // 5. 100 multi-statement, subshell, brace-group, and command-substitution scripts
    for i in 0..100 {
        let dialect = dialects[i % 3];
        let script = match i % 4 {
            0 => format!("( cd \"dir_{i}\" && ls -la ); echo done_{i}"),
            1 => format!("{{ uname -s; id -u; date +%Y-%m-%d; }} > \"sys_{i}.txt\""),
            2 => format!("echo \"rev=$(git rev-parse --short HEAD)\" \"host=`hostname`\" > \"meta_{i}.txt\""),
            _ => format!(
                "tar -czf \"archive_{i}.tar.gz\" src/ && sha256sum \"archive_{i}.tar.gz\" > \"archive_{i}.sha256\""
            ),
        };
        cases.push((dialect, script));
    }

    assert_eq!(cases.len(), 1000);
    cases
}

#[test]
fn top_150_catalog_has_150_unique_entries() {
    let mut set = std::collections::HashSet::new();
    for c in TOP_150_COMMANDS {
        assert!(set.insert(c), "duplicate command in TOP_150_COMMANDS: {c}");
        let entry = abalone::catalog::lookup_catalog_entry(c)
            .unwrap_or_else(|| panic!("missing catalog entry for `{c}`"));
        assert!(
            !entry.common_flags.is_empty(),
            "missing common_flags for `{c}`"
        );
        assert!(!entry.intents.is_empty(), "missing intents for `{c}`");
    }
    assert_eq!(set.len(), 150);
}

#[test]
fn corpus_1000_parses_lowers_scores_and_validates() {
    let corpus = build_1000_corpus();

    // Permissive Cedar policy for syntax/IR/safety-check verification
    let permissive = Abalone::from_cedar_policy(
        r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        "#,
    )
    .expect("valid cedar");

    // Strict Cedar policy blocking Layer 1 subshells/background AND Layer 2 dangerous intents
    let strict = Abalone::new(
        ValidationSpec::from_policy(
            r#"
            permit(principal, action == Abalone::Action::"execute", resource) when {
                context.risk_score < 70
            };
            forbid(principal, action == Abalone::Action::"syntax", resource) when {
                context.has_subshell || context.has_background
            };
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                ["delete_files", "privilege_escalation", "arbitrary_exec"].contains(context.intent)
            };
            "#,
        )
        .with_max_risk_score(75),
    )
    .expect("valid strict cedar");

    for (idx, (dialect, script)) in corpus.iter().enumerate() {
        let syntax_ir = parse_script(script, *dialect)
            .unwrap_or_else(|e| panic!("case {idx} ({dialect:?}) failed to parse `{script}`: {e}"));
        let intent_ir = lower_to_intent(&syntax_ir, *dialect);
        assert!(
            !intent_ir.intents.is_empty(),
            "case {idx} produced empty intent IR"
        );

        let risk = score_intent_program(&intent_ir);
        assert!(
            risk.score() <= 99,
            "case {idx} risk out of bounds: {}",
            risk.score()
        );

        let result = permissive
            .check(script, *dialect)
            .unwrap_or_else(|e| panic!("case {idx} failed permissive check: {e}"));
        assert!(
            result.allowed,
            "case {idx} rejected by permissive policy: {:?}",
            result.violations
        );

        // Strict policy must still succeed cleanly without panicking (may allow or deny)
        let _strict_res = strict.check(script, *dialect).unwrap();
    }

    // Verify Layer 1 Cedar syntax blocking works on subshells & backgrounding
    let subshell_check = strict.check("( ls -la )", ShellDialect::Bash).unwrap();
    assert!(!subshell_check.allowed);
    assert!(subshell_check
        .violations
        .iter()
        .any(|v| v.rule == "cedar_syntax_deny"));
}
