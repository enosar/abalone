use abalone::{
    classify_command, lower_to_intent, parse_script, score_intent_program, Abalone, Effect,
    IntentProgram, RiskAxes, RiskAxis, RiskEvidence, RiskScore, ShellDialect, ValidationSpec,
};

fn lower(script: &str) -> IntentProgram {
    let syntax = parse_script(script, ShellDialect::Bash)
        .unwrap_or_else(|error| panic!("{script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Bash)
}

fn score(script: &str) -> RiskScore {
    score_intent_program(&lower(script))
}

fn assert_accounting(risk: &RiskScore) {
    for axis in RiskAxis::ALL {
        let applied: u16 = risk
            .factors
            .iter()
            .filter(|factor| factor.axis == axis)
            .map(|factor| u16::from(factor.applied_points))
            .sum();
        assert_eq!(
            applied,
            u16::from(risk.axis_score(axis)),
            "{axis:?}: {risk:?}"
        );
    }
    assert!(risk
        .factors
        .iter()
        .all(|factor| factor.applied_points <= factor.points));
    assert_eq!(risk.score(), risk.axes().overall_score());
}

#[test]
fn saturating_accumulation_uses_all_axes_and_rounds_only_at_the_end() {
    for (axes, expected) in [
        ([0, 0, 0, 0, 0], 0),
        ([60, 40, 0, 0, 0], 76),
        ([40, 40, 40, 40, 40], 92),
        ([33, 33, 0, 0, 0], 55),
        ([1, 1, 0, 0, 0], 2),
        ([98, 1, 0, 0, 0], 99),
        ([99, 99, 99, 99, 99], 99),
    ] {
        assert_eq!(RiskAxes::new(axes).overall_score(), expected, "{axes:?}");
    }
    for position in 0..5 {
        for value in 0..=99 {
            let mut axes = [0; 5];
            axes[position] = value;
            assert_eq!(RiskAxes::new(axes).overall_score(), value, "{axes:?}");
        }
        let mut axes = [0; 5];
        axes[position] = u8::MAX;
        assert_eq!(RiskAxes::new(axes).overall_score(), 99);
    }
}

#[test]
fn headline_risk_is_monotone_bounded_and_axis_order_independent() {
    for seed in 0..100u16 {
        let original = [
            (seed % 100) as u8,
            ((seed * 7) % 100) as u8,
            ((seed * 13) % 100) as u8,
            ((seed * 17) % 100) as u8,
            ((seed * 23) % 100) as u8,
        ];
        let baseline = RiskAxes::new(original).overall_score();
        assert!(baseline >= *original.iter().max().unwrap());
        assert!(baseline <= 99);
        for position in 0..5 {
            let mut previous = baseline;
            for value in original[position]..=99 {
                let mut raised = original;
                raised[position] = value;
                let next = RiskAxes::new(raised).overall_score();
                assert!(next >= previous, "{original:?} -> {raised:?}");
                previous = next;
            }
            for other in 0..5 {
                let mut swapped = original;
                swapped.swap(position, other);
                assert_eq!(RiskAxes::new(swapped).overall_score(), baseline);
            }
        }
    }
}

#[test]
fn independent_command_risks_survive_per_axis_command_maxima() {
    let read = score("cat input");
    let write = score("touch output");
    let both = score("cat input; touch output");
    assert_eq!(
        read.axis_score(RiskAxis::Disclosure),
        classify_command("cat").base_risk
    );
    assert_eq!(
        write.axis_score(RiskAxis::Damage),
        classify_command("touch").base_risk
    );
    assert_eq!(
        both.axis_score(RiskAxis::Disclosure),
        read.axis_score(RiskAxis::Disclosure)
    );
    assert_eq!(
        both.axis_score(RiskAxis::Damage),
        write.axis_score(RiskAxis::Damage)
    );
    assert!(both.score() > read.score().max(write.score()));
    assert_eq!(both.axis_score(RiskAxis::DangerousComposition), 3);
    assert_accounting(&both);

    let repeated = score("cat input; cat other");
    let read_factors: Vec<_> = repeated
        .factors
        .iter()
        .filter(|factor| factor.axis == RiskAxis::Disclosure && factor.category == "command")
        .collect();
    assert_eq!(
        read_factors[0].applied_points,
        classify_command("cat").base_risk
    );
    assert_eq!(read_factors[1].applied_points, 0);
    assert_eq!(read_factors[1].points, classify_command("cat").base_risk);
    assert_accounting(&repeated);
}

#[test]
fn unresolved_analysis_is_uncertainty_not_merely_shell_complexity() {
    let program = lower("unmodeled-tool");
    let risk = score_intent_program(&program);
    assert!(risk.factors.iter().any(|factor| {
        factor.axis == RiskAxis::Uncertainty && factor.points == 15 &&
        matches!(factor.evidence, RiskEvidence::Effect { command_index, effect_index }
            if matches!(program.intents[command_index].effects[effect_index], Effect::Unknown { .. }))
    }));
    assert_eq!(risk.axis_score(RiskAxis::DangerousComposition), 0);
    assert_accounting(&risk);

    let known = lower("printf x");
    let mut incomplete = known.clone();
    incomplete.canonical.incomplete = true;
    let complete_risk = score_intent_program(&known);
    let incomplete_risk = score_intent_program(&incomplete);
    assert_eq!(complete_risk.axis_score(RiskAxis::Uncertainty), 0);
    assert_eq!(incomplete_risk.axis_score(RiskAxis::Uncertainty), 20);
    assert!(incomplete_risk.score() > complete_risk.score());
    assert!(incomplete_risk.factors.iter().any(|factor| {
        factor.axis == RiskAxis::Uncertainty
            && factor.applied_points == 20
            && matches!(factor.evidence, RiskEvidence::CanonicalGraph)
    }));
    assert_accounting(&incomplete_risk);

    let syntax = score("printf x | cat | cat");
    assert_eq!(syntax.axis_score(RiskAxis::Uncertainty), 0);
    assert!(syntax
        .factors
        .iter()
        .filter(|factor| { factor.category.starts_with("complexity") || factor.category == "pipe" })
        .all(|factor| factor.axis == RiskAxis::DangerousComposition));
}

#[test]
fn sensitive_targets_are_classified_from_effects_not_literal_output() {
    for (script, expected) in [
        ("cat input", 0),
        ("cat .ssh/id_ed25519", 35),
        ("cat .aws/credentials", 35),
        ("cat .kube/config", 35),
        ("cat .gnupg/private-keys-v1.d/key", 35),
        ("cat .env", 35),
        ("cat .env.local", 35),
        ("cat .environment", 0),
        ("cat .git/config", 20),
        ("cat //etc/./hosts", 25),
        ("cat /etc/shadow", 35),
        ("cat /boot/config", 25),
        ("cat /", 35),
        ("cat /dev/null", 0),
        ("cat /dev/zero", 15),
        ("cat /dev/fd/3", 20),
        ("printf '.ssh/id_ed25519 /etc/shadow .env /dev/fd/3'", 0),
    ] {
        let program = lower(script);
        let risk = score_intent_program(&program);
        assert_eq!(
            risk.axis_score(RiskAxis::TargetSensitivity),
            expected,
            "{script}: {risk:?}"
        );
        assert_accounting(&risk);
        for factor in risk
            .factors
            .iter()
            .filter(|factor| factor.axis == RiskAxis::TargetSensitivity)
        {
            match factor.evidence {
                RiskEvidence::Effect {
                    command_index,
                    effect_index,
                } => assert!(matches!(
                    program.intents[command_index].effects[effect_index],
                    Effect::FileRead { .. }
                        | Effect::FileWrite { .. }
                        | Effect::FileDelete { .. }
                        | Effect::FileMetadata { .. }
                )),
                _ => panic!("target evidence must identify a file effect or redirect: {factor:?}"),
            }
        }
    }
    let once = score("cat .ssh/id_ed25519");
    let repeated = score("cat .ssh/id_ed25519 .aws/credentials .git/config");
    assert_eq!(
        repeated.axis_score(RiskAxis::TargetSensitivity),
        once.axis_score(RiskAxis::TargetSensitivity)
    );
    let network_program = lower("printf x > /dev/tcp/example.com/443");
    let network_device = score_intent_program(&network_program);
    assert_eq!(network_device.axis_score(RiskAxis::TargetSensitivity), 20);
    assert!(network_device.factors.iter().any(|factor| {
        factor.axis == RiskAxis::TargetSensitivity
            && matches!(factor.evidence, RiskEvidence::Redirect { command_index, redirect_index }
            if network_program.intents[command_index].redirects[redirect_index].target
                == "/dev/tcp/example.com/443")
    }));
    assert_accounting(&network_device);
}

#[test]
fn evidence_and_applied_points_explain_capping_and_do_not_copy_secret_values() {
    let script = format!("curl {}https://example.com", "-k ".repeat(30));
    let risk = score(&script);
    assert_eq!(risk.score(), 99);
    assert_eq!(risk.axis_score(RiskAxis::Disclosure), 99);
    assert!(risk
        .factors
        .iter()
        .any(|factor| factor.points == 8 && factor.applied_points == 0));
    assert_accounting(&risk);
    let confidential = score("env TOKEN=private-marker-value printf x");
    assert!(confidential
        .factors
        .iter()
        .all(|factor| !factor.reason.contains("private-marker-value")));
    assert_eq!(
        confidential,
        score("env TOKEN=private-marker-value printf x")
    );
}

#[test]
fn unified_score_drives_cedar_thresholds_and_both_facade_decisions() {
    let script = "cat .ssh/id_ed25519 > output";
    let risk = score(script);
    assert!(risk.score() > risk.axes().iter().map(|(_, value)| value).max().unwrap());
    for threshold in [risk.score() - 1, risk.score()] {
        let policy = format!(
            "permit(principal, action == Abalone::Action::\"syntax\", resource); permit(principal, action == Abalone::Action::\"execute\", resource) when {{ context.risk_score == {} }};",
            risk.score()
        );
        let engine =
            Abalone::new(ValidationSpec::from_policy(&policy).with_max_risk_score(threshold))
                .unwrap();
        let checked = engine.check(script, ShellDialect::Bash).unwrap();
        let evaluated = engine.evaluate(script, ShellDialect::Bash).unwrap();
        let expected = threshold == risk.score();
        assert_eq!(checked.allowed, expected);
        assert_eq!(evaluated.allowed, expected);
        assert_eq!(checked.risk, risk);
        assert_eq!(evaluated.risk, risk);
        assert_eq!(engine.score(script, ShellDialect::Bash).unwrap(), risk);
    }
    let forbid_unknown = Abalone::from_cedar_policy(
        "permit(principal, action, resource); forbid(principal, action == Abalone::Action::\"execute\", resource) when { context.has_unknown };",
    ).unwrap();
    assert!(
        !forbid_unknown
            .check("unmodeled-tool", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
    assert!(
        !forbid_unknown
            .evaluate("unmodeled-tool", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
}
