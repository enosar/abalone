use abalone::{
    lower_to_intent, lower_to_intent_with_hints, parse_script, score_intent_program, Abalone,
    EnvironmentFlavor, IntentHints, RiskAxis, RiskScore, ShellDialect, ValidationSpec,
};

fn score(script: &str, dialect: ShellDialect) -> RiskScore {
    let syntax =
        parse_script(script, dialect).unwrap_or_else(|error| panic!("{script:?}: {error}"));
    score_intent_program(&lower_to_intent(&syntax, dialect))
}

fn increasing(scripts: &[&str], dialect: ShellDialect) {
    for pair in scripts.windows(2) {
        let before = score(pair[0], dialect);
        let after = score(pair[1], dialect);
        assert!(
            after.score() > before.score(),
            "{:?} ({before:?}) should score below {:?} ({after:?})",
            pair[0],
            pair[1]
        );
    }
}

#[test]
fn simple_commands_and_quoted_shell_lookalikes_keep_their_base_risk() {
    for dialect in [ShellDialect::Sh, ShellDialect::Bash, ShellDialect::Zsh] {
        for script in [
            "ls",
            "ls -la -- .",
            "ls 'a long ordinary filename with spaces'",
            "LC_ALL=C ls -la",
            "/bin/ls -la",
            "env LC_ALL=C ls -la",
            "busybox ls -la",
        ] {
            let syntax = parse_script(script, dialect).unwrap();
            for flavor in [
                EnvironmentFlavor::Gnu,
                EnvironmentFlavor::Bsd,
                EnvironmentFlavor::BusyBox,
            ] {
                let intent = lower_to_intent_with_hints(
                    &syntax,
                    dialect,
                    IntentHints::new().with_flavor(flavor),
                );
                let risk = score_intent_program(&intent);
                assert_eq!(
                    risk.score(),
                    abalone::coreutils::classify_command("ls").base_risk,
                    "{script}"
                );
                assert!(
                    risk.factors
                        .iter()
                        .all(|factor| !factor.category.starts_with("complexity")),
                    "{script}: {risk:?}"
                );
            }
        }
        assert_eq!(
            score(
                "printf '$(printf x); $HOME > /dev/tcp/example.com/443'",
                dialect
            ),
            score("printf x", dialect),
            "literal output must not be mistaken for active shell syntax"
        );
    }
}

#[test]
fn repeated_shell_constructs_raise_risk_instead_of_only_setting_presence_flags() {
    for dialect in [ShellDialect::Sh, ShellDialect::Bash, ShellDialect::Zsh] {
        increasing(
            &["printf x", "printf x < input", "printf x < input < other"],
            dialect,
        );
        increasing(
            &[
                "printf x > out",
                "printf x > out 2>&1",
                "printf x > out 2>&1 3>&1",
            ],
            dialect,
        );
        increasing(
            &[
                "printf x",
                "printf \"$A\"",
                "printf \"$A$B\"",
                "printf \"$A$B$A\"",
            ],
            dialect,
        );
        increasing(
            &[
                "printf x",
                "printf 'x'; printf 'x'",
                "printf 'x'; printf 'x'; printf 'x'",
            ],
            dialect,
        );
        increasing(
            &["printf x", "printf x | cat", "printf x | cat | cat"],
            dialect,
        );
        increasing(
            &["printf x", "{ printf x; }", "{ { printf x; }; }"],
            dialect,
        );
        increasing(
            &[
                "printf x",
                "printf \"$(printf x)\"",
                "printf \"$(printf x)$(printf x)\"",
            ],
            dialect,
        );
        increasing(
            &[
                "printf \"$(printf x)$(printf x)\"",
                "printf \"$(printf \"$(printf x)\")\"",
            ],
            dialect,
        );
    }
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        increasing(
            &[
                "cat input",
                "cat <(printf x)",
                "cat <(printf x) <(printf x)",
            ],
            dialect,
        );
        increasing(
            &["printf \"$((1+1))\"", "printf \"$((1+1))$((2+2))\""],
            dialect,
        );
    }
}

#[test]
fn unusual_devices_raise_risk_but_null_and_literal_output_are_not_devices() {
    for dialect in [ShellDialect::Sh, ShellDialect::Bash, ShellDialect::Zsh] {
        let ordinary = score("cat input", dialect);
        assert_eq!(score("cat /dev/null", dialect).score(), ordinary.score());
        for script in [
            "cat /dev/zero",
            "cat /dev/urandom",
            "cat /dev/sda",
            "cat //dev/./zero",
        ] {
            let risk = score(script, dialect);
            assert_eq!(
                risk.axis_score(RiskAxis::TargetSensitivity),
                15,
                "{script}: {risk:?}"
            );
            assert!(risk.score() > ordinary.score(), "{script}: {risk:?}");
        }
        let indirect = score("cat /dev/fd/3", dialect);
        assert_eq!(indirect.axis_score(RiskAxis::TargetSensitivity), 20);
        assert!(indirect.score() > score("cat /dev/zero", dialect).score());
        assert_eq!(
            score("cat /dev/fd/3 /dev/fd/4", dialect).score(),
            indirect.score()
        );
        let output = score("printf '/dev/tcp/example.com/443'", dialect);
        assert_eq!(output.score(), score("printf x", dialect).score());
        assert_eq!(
            score("cat /device/not-a-device", dialect).score(),
            ordinary.score()
        );
    }
    for script in [
        "printf x > /dev/tcp/example.com/443",
        "printf x > /dev/udp/192.0.2.1/53",
    ] {
        let risk = score(script, ShellDialect::Bash);
        assert!(
            risk.factors
                .iter()
                .any(|factor| factor.category == "device" && factor.points == 20),
            "{script}: {risk:?}"
        );
        assert!(
            risk.factors
                .iter()
                .any(|factor| factor.category == "network"),
            "{script}: {risk:?}"
        );
    }
}

#[test]
fn complexity_is_bounded_and_preserves_semantic_danger() {
    let script = "{ printf \"$A\" > out 2>&1 | cat; }; ".repeat(150);
    let risk = score(&script, ShellDialect::Bash);
    assert_eq!(risk.score(), 99);
    assert_eq!(risk, score(&script, ShellDialect::Bash));
    let single_redirect = score("printf x > out", ShellDialect::Bash);
    assert!(single_redirect
        .factors
        .iter()
        .any(|factor| factor.category == "redirect_write" && factor.points == 12));
    let destructive = score("rm -rf /tmp/example", ShellDialect::Sh);
    assert_eq!(destructive.score(), 99);
    assert_eq!(
        score("rm -rf /tmp/example; printf x", ShellDialect::Sh).score(),
        99
    );
}

#[test]
fn complexity_thresholds_agree_across_score_check_and_evaluate() {
    let simple = "printf x";
    let complex = "printf x < input < other";
    let threshold = score(simple, ShellDialect::Sh).score();
    let engine = Abalone::new(
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_max_risk_score(threshold),
    )
    .unwrap();
    for (script, allowed) in [(simple, true), (complex, false)] {
        let risk = engine.score(script, ShellDialect::Sh).unwrap();
        let checked = engine.check(script, ShellDialect::Sh).unwrap();
        let evaluated = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_eq!(checked.allowed, allowed, "{script}");
        assert_eq!(evaluated.allowed, allowed, "{script}");
        assert_eq!(checked.risk, risk);
        assert_eq!(evaluated.risk, risk);
        assert_eq!(
            checked
                .violations
                .iter()
                .any(|violation| violation.rule == "risk_threshold"),
            !allowed
        );
        assert_eq!(
            evaluated
                .reasons
                .iter()
                .any(|reason| reason.code.as_str() == "risk_threshold"),
            !allowed
        );
    }
    let engine = Abalone::new(
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_max_risk_score(score(complex, ShellDialect::Sh).score()),
    )
    .unwrap();
    assert!(engine.check(complex, ShellDialect::Sh).unwrap().allowed);
    assert!(engine.evaluate(complex, ShellDialect::Sh).unwrap().allowed);
    let forbid = Abalone::from_cedar_policy(
        "permit(principal, action, resource); forbid(principal, action == Abalone::Action::\"execute\", resource);",
    ).unwrap();
    assert!(!forbid.check(simple, ShellDialect::Sh).unwrap().allowed);
    assert!(!forbid.evaluate(simple, ShellDialect::Sh).unwrap().allowed);
}
