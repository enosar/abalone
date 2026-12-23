use std::str::FromStr;

use abalone::{
    lower_to_intent, parse_script, Abalone, Effect, IntentKind, IrPipelineElement, IrProgram,
    IrRedirect, IrStatement, RedirectKind, ShellDialect, TrapAction, ValidationSpec,
};

fn first_compound_statement(program: &IrProgram) -> &IrStatement {
    let IrStatement::List(list) = &program.statements[0] else {
        panic!(
            "expected top-level list statement, got {:?}",
            program.statements[0]
        );
    };
    let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
        panic!(
            "expected compound pipeline element, got {:?}",
            list.first.elements[0]
        );
    };
    stmt
}

fn trap_parts(program: &IrProgram) -> (TrapAction, Vec<String>) {
    match first_compound_statement(program) {
        IrStatement::Trap(trap) => (trap.action.clone(), trap.signals.clone()),
        other => panic!("expected trap statement, got {other:?}"),
    }
}

fn round_trip(program: &IrProgram, dialect: ShellDialect) {
    let json = program.canonical_serialize();
    let decoded = IrProgram::from_canonical_json(&json).expect("canonical IR JSON decodes");
    assert_eq!(program, &decoded);
    assert!(!json.is_empty());
    let _ = dialect;
}

#[test]
fn ksh_and_mksh_dialects_parse_and_gate_extensions() {
    for (text, dialect) in [("ksh", ShellDialect::Ksh), ("mksh", ShellDialect::Mksh)] {
        assert_eq!(dialect.as_str(), text);
        assert_eq!(dialect.to_string(), text);
        assert_eq!(
            ShellDialect::from_str(&text.to_uppercase()).unwrap(),
            dialect
        );
        assert!(dialect.is_posix_compatible());
        assert!(dialect.supports_posix_functions());
        assert!(dialect.supports_variables());
        assert!(dialect.supports_conditionals());
        assert!(dialect.supports_loops());
        assert!(dialect.supports_bash_extensions());
        assert!(dialect.supports_function_keyword());
        assert!(dialect.supports_extended_test());
        assert!(dialect.supports_arithmetic_commands());
        assert!(dialect.supports_process_substitution());
        assert!(dialect.supports_here_strings());
        assert!(dialect.supports_select());
        assert!(!dialect.supports_repeat());
    }
    assert_eq!("ksh93".parse::<ShellDialect>().unwrap(), ShellDialect::Ksh);

    let extended = r#"
        function f() { [[ -f x ]] && (( count += 1 )); }
        select pick in a b; do echo "$pick"; done
        cat <<< hi
        cat <(printf hi)
        for (( i=0; i<3; i++ )); do echo $i; done
        coproc worker { echo hi; }
    "#;
    for dialect in [
        ShellDialect::Bash,
        ShellDialect::Zsh,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
    ] {
        let program = parse_script(extended, dialect)
            .unwrap_or_else(|err| panic!("{dialect} should parse extensions: {err}"));
        round_trip(&program, dialect);
    }

    for dialect in [ShellDialect::Sh, ShellDialect::Dash, ShellDialect::Ash] {
        assert!(!dialect.supports_bash_extensions());
        assert!(!dialect.supports_select());
        for script in [
            "function f { echo hi; }",
            "[[ -f x ]]",
            "cat <<< hi",
            "cat <(echo hi)",
            "select x in a b; do echo \"$x\"; done",
            "for (( i=0; i<3; i++ )); do echo hi; done",
            "coproc { echo hi; }",
            "coproc worker { echo hi; }",
        ] {
            assert!(
                parse_script(script, dialect).is_err(),
                "{dialect} should reject `{script}`"
            );
        }
    }

    for dialect in [ShellDialect::Bash, ShellDialect::Ksh, ShellDialect::Mksh] {
        assert!(
            parse_script("repeat 3 do echo hi; done", dialect).is_err(),
            "{dialect} should reject zsh repeat"
        );
    }
    assert!(parse_script("repeat 3 do echo hi; done", ShellDialect::Zsh).is_ok());
}

#[test]
fn arithmetic_for_loop_parses_collects_dynamic_and_lowers() {
    let script = "for (( i=0; i<3; i++ )); do echo $i; done";
    for dialect in [
        ShellDialect::Bash,
        ShellDialect::Zsh,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
    ] {
        let program = parse_script(script, dialect).unwrap();
        let IrStatement::ArithmeticFor {
            init,
            cond,
            step,
            body,
        } = first_compound_statement(&program)
        else {
            panic!("{dialect} did not produce ArithmeticFor");
        };
        assert_eq!(init, "i=0");
        assert_eq!(cond, "i<3");
        assert_eq!(step, "i++");
        assert!(!body.statements.is_empty());

        let dynamic = program.collect_dynamic_expressions();
        let roles: Vec<&str> = dynamic.iter().map(|d| d.role.as_str()).collect();
        assert!(roles.contains(&"arith_for_init"), "{roles:?}");
        assert!(roles.contains(&"arith_for_cond"), "{roles:?}");
        assert!(roles.contains(&"arith_for_step"), "{roles:?}");
        assert!(roles.contains(&"arg"), "{roles:?}");

        let lowered = lower_to_intent(&program, dialect);
        assert!(lowered.has_conditionals);
        let echo = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "echo")
            .expect("loop body command should lower");
        assert!(echo.in_conditional);

        round_trip(&program, dialect);
    }

    let invalid = parse_script("for (( i=0; i<3 )); do echo hi; done", ShellDialect::Bash);
    assert!(invalid.is_err());
    for dialect in [ShellDialect::Sh, ShellDialect::Dash, ShellDialect::Ash] {
        assert!(parse_script(script, dialect).is_err());
    }
}

#[test]
fn coproc_forms_parse_and_lower_as_background_subshells() {
    let cases = [
        ("coproc echo hi", None),
        ("coproc { echo hi; }", None),
        ("coproc worker { echo hi; }", Some("worker")),
        ("coproc worker ( echo hi )", Some("worker")),
    ];
    for (script, expected_name) in cases {
        for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Ksh] {
            let program = parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} failed to parse `{script}`: {err}"));
            let IrStatement::Coproc { name, body } = first_compound_statement(&program) else {
                panic!("{dialect} did not produce Coproc for `{script}`");
            };
            assert_eq!(name.as_deref(), expected_name, "{dialect}: {script}");
            assert!(
                !matches!(**body, IrStatement::List(ref list) if list.first.elements.is_empty())
            );

            let lowered = lower_to_intent(&program, dialect);
            assert!(lowered.has_background, "{dialect}: {script}");
            let echo = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "echo")
                .unwrap_or_else(|| panic!("{dialect} missing lowered echo for `{script}`"));
            assert!(echo.in_background, "{dialect}: {script}");
            assert!(echo.in_subshell, "{dialect}: {script}");

            round_trip(&program, dialect);
        }
    }
}

#[test]
fn trap_statements_parse_all_actions_and_lower_nested_handlers() {
    let static_program = parse_script("trap 'rm -f /tmp/lock' EXIT INT", ShellDialect::Sh).unwrap();
    let (action, signals) = trap_parts(&static_program);
    assert_eq!(signals, vec!["EXIT".to_string(), "INT".to_string()]);
    match action {
        TrapAction::Handler(handler) => {
            assert!(!handler.statements.is_empty());
        }
        other => panic!("expected Handler, got {other:?}"),
    }
    let lowered = lower_to_intent(&static_program, ShellDialect::Sh);
    assert!(lowered.has_conditionals);
    let rm = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "rm")
        .expect("trap handler command should lower");
    assert!(rm.in_conditional);
    assert!(rm
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::FileDelete { .. })));
    round_trip(&static_program, ShellDialect::Sh);

    let double_dash = parse_script("trap -- 'echo cleanup' INT", ShellDialect::Sh).unwrap();
    let (action, signals) = trap_parts(&double_dash);
    assert!(matches!(action, TrapAction::Handler(_)));
    assert_eq!(signals, vec!["INT".to_string()]);
    round_trip(&double_dash, ShellDialect::Sh);

    let dynamic_program = parse_script("trap \"$CLEANUP\" EXIT", ShellDialect::Sh).unwrap();
    let (action, signals) = trap_parts(&dynamic_program);
    assert!(matches!(action, TrapAction::Dynamic(_)));
    assert_eq!(signals, vec!["EXIT".to_string()]);
    let dynamic = dynamic_program.collect_dynamic_expressions();
    assert!(dynamic.iter().any(|expr| expr.role == "trap_handler"));
    let lowered = lower_to_intent(&dynamic_program, ShellDialect::Sh);
    assert!(lowered.has_conditionals);
    round_trip(&dynamic_program, ShellDialect::Sh);

    let nested_program = parse_script("trap \"$(echo cleanup)\" EXIT", ShellDialect::Sh).unwrap();
    let (action, _) = trap_parts(&nested_program);
    assert!(matches!(action, TrapAction::Dynamic(_)));
    let lowered = lower_to_intent(&nested_program, ShellDialect::Sh);
    let echo = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("dynamic trap handler substitution should lower");
    assert!(echo.in_conditional);
    round_trip(&nested_program, ShellDialect::Sh);

    for script in ["trap '' INT", "trap \"\" INT"] {
        let program = parse_script(script, ShellDialect::Sh).unwrap();
        let (action, signals) = trap_parts(&program);
        assert!(matches!(action, TrapAction::Ignore), "{script}");
        assert_eq!(signals, vec!["INT".to_string()]);
        round_trip(&program, ShellDialect::Sh);
    }

    let reset = parse_script("trap - EXIT", ShellDialect::Sh).unwrap();
    let (action, signals) = trap_parts(&reset);
    assert!(matches!(action, TrapAction::Reset));
    assert_eq!(signals, vec!["EXIT".to_string()]);
    round_trip(&reset, ShellDialect::Sh);

    for (script, expected_signals) in [("trap", Vec::<String>::new()), ("trap -l", Vec::new())] {
        let program = parse_script(script, ShellDialect::Sh).unwrap();
        let (action, signals) = trap_parts(&program);
        assert!(matches!(action, TrapAction::List), "{script}");
        assert_eq!(signals, expected_signals);
        round_trip(&program, ShellDialect::Sh);
    }
    let list_p = parse_script("trap -p EXIT", ShellDialect::Sh).unwrap();
    let (action, signals) = trap_parts(&list_p);
    assert!(matches!(action, TrapAction::List));
    assert_eq!(signals, vec!["EXIT".to_string()]);
    round_trip(&list_p, ShellDialect::Sh);

    let bash_handler = parse_script("trap '[[ -f x ]]' EXIT", ShellDialect::Bash).unwrap();
    assert!(matches!(
        trap_parts(&bash_handler).0,
        TrapAction::Handler(_)
    ));
    assert!(parse_script("trap '[[ -f x ]]' EXIT", ShellDialect::Sh).is_err());
}

#[test]
fn stray_reserved_keywords_are_rejected_at_command_position() {
    for keyword in ["then", "elif", "else", "fi", "do", "done", "esac", "}"] {
        let err = parse_script(keyword, ShellDialect::Bash).unwrap_err();
        assert!(
            err.message.contains("unexpected reserved keyword"),
            "{keyword}: {}",
            err.message
        );
        let after = parse_script(&format!("echo hi; {keyword}"), ShellDialect::Bash).unwrap_err();
        assert!(
            after.message.contains("unexpected reserved keyword"),
            "{keyword}: {}",
            after.message
        );
    }
    assert!(parse_script("echo then done fi", ShellDialect::Bash).is_ok());
}

#[test]
fn cedar_syntax_features_and_dialect_names_expose_new_constructs() {
    let script = r#"
        for (( i=0; i<3; i++ )); do echo hi; done
        coproc worker { echo hi; }
        trap 'if true; then echo hi; fi' EXIT
        trap "$CLEANUP" EXIT
    "#;
    for (dialect, name) in [(ShellDialect::Ksh, "ksh"), (ShellDialect::Mksh, "mksh")] {
        let policy = format!(
            r#"
            permit(principal, action == Abalone::Action::"syntax", resource) when {{
                context.dialect == "{name}" &&
                context.has_loop &&
                context.has_arithmetic &&
                context.has_background &&
                context.has_if &&
                context.has_variable
            }};
            permit(principal, action == Abalone::Action::"execute", resource);
            "#
        );
        let engine =
            Abalone::new(ValidationSpec::from_policy(policy).with_require_syntax_permit(true))
                .unwrap();
        let result = engine.check(script, dialect).unwrap();
        assert!(result.allowed, "{name}: {:?}", result.violations);

        let wrong_dialect = engine
            .check(
                script,
                if dialect == ShellDialect::Ksh {
                    ShellDialect::Mksh
                } else {
                    ShellDialect::Ksh
                },
            )
            .unwrap();
        assert!(
            !wrong_dialect.allowed,
            "{name} policy should reject other dialect"
        );
    }

    let inert_trap_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource) when {
            !context.has_if &&
            !context.has_loop &&
            !context.has_arithmetic &&
            !context.has_background &&
            !context.has_variable
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(
        ValidationSpec::from_policy(inert_trap_policy).with_require_syntax_permit(true),
    )
    .unwrap();
    let result = engine
        .check("trap - EXIT; trap '' INT; trap -p EXIT", ShellDialect::Ksh)
        .unwrap();
    assert!(result.allowed, "{:?}", result.violations);
}

fn trap_redirects(program: &IrProgram) -> Vec<IrRedirect> {
    match first_compound_statement(program) {
        IrStatement::Trap(trap) => trap.redirects.clone(),
        other => panic!("expected trap statement, got {other:?}"),
    }
}

#[test]
fn coproc_parse_recursion_is_bounded() {
    let script = format!("{}echo hi", "coproc ".repeat(200));
    let err = parse_script(&script, ShellDialect::Bash)
        .expect_err("deep recursive coprocess input must fail within parser scope budget");
    assert!(
        err.message
            .contains("maximum parser nesting depth exceeded"),
        "{err}"
    );
}

#[test]
fn trap_dynamic_signal_operands_fail_closed() {
    for script in [
        "trap '' \"$(printf INT)\"",
        "trap -p \"$(printf INT)\"",
        "trap \"$CMD\" \"$SIG\"",
        "trap 2 \"$(printf 15)\"",
    ] {
        let err = parse_script(script, ShellDialect::Sh)
            .expect_err("dynamic trap signal operand must be rejected");
        assert!(
            err.message.contains("dynamic trap signal"),
            "{script:?}: {err}"
        );
    }
    for script in [
        "trap '' INT",
        "trap - EXIT",
        "trap -p EXIT",
        "trap 'echo ok' INT",
    ] {
        parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("static trap form {script:?} should parse: {err}"));
    }
}

#[test]
fn dynamic_trap_handlers_emit_policy_visible_unknown_intents() {
    let script = "trap \"$CLEANUP\" EXIT";
    let program = parse_script(script, ShellDialect::Sh).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Sh);
    let trap_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("dynamic trap handler must emit a policy-visible intent");
    assert!(matches!(
        trap_intent.primary_intent(),
        Some(IntentKind::ArbitraryExec { .. })
    ));
    assert!(trap_intent.has_unknown());
    assert!(trap_intent.in_conditional);
    assert!(trap_intent.variables_used.contains(&"CLEANUP".to_string()));
    assert!(trap_intent.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("dynamic trap handler")
    )));

    let nested = parse_script("trap \"$(echo cleanup)\" EXIT", ShellDialect::Sh).unwrap();
    let lowered_nested = lower_to_intent(&nested, ShellDialect::Sh);
    assert!(lowered_nested
        .intents
        .iter()
        .any(|intent| intent.program == "echo"));
    assert!(lowered_nested
        .intents
        .iter()
        .any(|intent| intent.program == "trap" && intent.has_unknown()));

    for condition in [
        "!context.intents.contains(\"arbitrary_exec\") && !context.has_unknown",
        "!context.has_unknown",
        "!context.intents.contains(\"arbitrary_exec\")",
    ] {
        let policy = format!(
            r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource) when {{
                {condition}
            }};
            "#
        );
        let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "policy condition `{condition}` must deny dynamic trap handler"
        );
        assert!(result
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));
    }
}

#[test]
fn trap_redirects_preserve_handler_and_lower_redirect_effects() {
    for script in [
        "trap 2>/dev/null 'echo cleanup' EXIT",
        "trap 'echo cleanup' 2>/dev/null EXIT",
        "trap 'echo cleanup' EXIT 2>/dev/null",
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(matches!(action, TrapAction::Handler(_)), "{script:?}");
        assert_eq!(signals, vec!["EXIT".to_string()], "{script:?}");
        let redirects = trap_redirects(&program);
        assert_eq!(redirects.len(), 1, "{script:?}");
        assert_eq!(redirects[0].fd, Some(2), "{script:?}");
        assert_eq!(
            redirects[0].kind,
            RedirectKind::StdoutTruncate,
            "{script:?}"
        );
        assert_eq!(
            redirects[0].target.display_text(),
            "/dev/null",
            "{script:?}"
        );
        round_trip(&program, ShellDialect::Sh);

        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let handler = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "echo")
            .unwrap_or_else(|| panic!("{script:?} should lower handler command"));
        assert_eq!(handler.positional_args, vec!["cleanup".to_string()]);
        assert!(handler.in_conditional);
        assert!(
            !lowered
                .intents
                .iter()
                .any(|intent| intent.program.contains("cleanup")),
            "{script:?} leaked handler text into a program name"
        );
        let redirect_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| panic!("{script:?} should lower write redirect"));
        assert!(redirect_intent.intents.iter().any(|kind| matches!(
            kind,
            IntentKind::WriteFiles { targets, append }
                if !append && targets == &vec!["/dev/null".to_string()]
        )));
    }

    // Descriptor-only redirects produce no synthetic command.
    let descriptor_program =
        parse_script("trap 2>&1 'echo cleanup' EXIT", ShellDialect::Sh).unwrap();
    let redirects = trap_redirects(&descriptor_program);
    assert_eq!(redirects.len(), 1);
    assert_eq!(redirects[0].fd, Some(2));
    assert_eq!(redirects[0].kind, RedirectKind::DupOut);
    assert_eq!(redirects[0].target.display_text(), "1");
    let lowered = lower_to_intent(&descriptor_program, ShellDialect::Sh);
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.program == "echo"));
    assert!(!lowered
        .intents
        .iter()
        .any(|intent| intent.program == ":redirect"));
}

#[test]
fn coproc_compound_bodies_preserve_pipeline_negation_and_headers() {
    let cases = [
        ("coproc { ! echo hi; }", None, "context.has_brace_group"),
        (
            "coproc worker { ! echo hi; }",
            Some("worker"),
            "context.has_brace_group",
        ),
        ("coproc if ! true; then echo hi; fi", None, "context.has_if"),
        (
            "coproc worker if ! true; then echo hi; fi",
            Some("worker"),
            "context.has_if",
        ),
        ("coproc ( ! echo hi )", None, "context.has_subshell"),
        (
            "coproc worker ( ! echo hi )",
            Some("worker"),
            "context.has_subshell",
        ),
    ];
    for (script, expected_name, feature_guard) in cases {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("coproc body {script:?} should parse: {err}"));
        let IrStatement::Coproc { name, .. } = first_compound_statement(&program) else {
            panic!("{script:?} did not produce Coproc");
        };
        assert_eq!(name.as_deref(), expected_name, "{script:?}");
        round_trip(&program, ShellDialect::Bash);

        let policy = format!(
            r#"
            permit(principal, action == Abalone::Action::"syntax", resource) when {{
                context.has_negation && {feature_guard}
            }};
            permit(principal, action == Abalone::Action::"execute", resource);
            "#
        );
        let engine =
            Abalone::new(ValidationSpec::from_policy(policy).with_require_syntax_permit(true))
                .unwrap();
        let result = engine.check(script, ShellDialect::Bash).unwrap();
        assert!(
            result.allowed,
            "{script:?} should tokenize body negation/header: {:?}",
            result.violations
        );
    }
}

#[test]
fn coproc_headers_are_rejected_outside_supported_dialects() {
    for dialect in [ShellDialect::Sh, ShellDialect::Dash, ShellDialect::Ash] {
        for script in [
            "coproc echo hi",
            "coproc { echo hi; }",
            "coproc worker { echo hi; }",
        ] {
            let err = parse_script(script, dialect)
                .expect_err("non-bash-extension dialect must reject coproc header");
            assert!(
                err.message.contains("`coproc` is not supported"),
                "{dialect} {script:?}: {err}"
            );
        }
        assert!(parse_script("echo coproc hi", dialect).is_ok());
        assert!(parse_script("coproc() { echo hi; }", dialect).is_ok());
    }
    for dialect in [
        ShellDialect::Bash,
        ShellDialect::Zsh,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
    ] {
        for script in [
            "coproc echo hi",
            "coproc { echo hi; }",
            "coproc worker { echo hi; }",
        ] {
            parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} should accept {script:?}: {err}"));
        }
    }
}

#[test]
fn arithmetic_for_requires_exactly_three_top_level_clauses() {
    for script in [
        "for ((i=0; i<3; i++)); do echo hi; done",
        "for ((;;)); do echo hi; done",
        "for ((i=0; (i<3); i++)); do echo hi; done",
    ] {
        parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("valid arithmetic for {script:?}: {err}"));
    }
    for script in [
        "for ((i=0; i<3; i++; extra)); do echo hi; done",
        "for ((i=0; i<3)); do echo hi; done",
        "for ((i=0';'j<3';'i++)); do echo hi; done",
        "for ((i=0\\;j<3\\;i++)); do echo hi; done",
    ] {
        assert!(
            parse_script(script, ShellDialect::Bash).is_err(),
            "invalid arithmetic for {script:?} must reject"
        );
    }
}

#[test]
fn escaped_reserved_words_are_literal_commands() {
    for (script, expected_program) in [("\\done arg", "done"), ("\\} arg", "}")] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("escaped reserved word {script:?}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let command = &lowered.intents[0];
        assert_eq!(command.program, expected_program, "{script:?}");
        assert_eq!(command.positional_args, vec!["arg".to_string()]);
        assert_eq!(program.collect_dynamic_expressions().len(), 0, "{script:?}");
    }
    for keyword in ["done", "}"] {
        let err = parse_script(keyword, ShellDialect::Bash)
            .expect_err("bare reserved keyword must still be rejected");
        assert!(err.message.contains("unexpected reserved keyword"), "{err}");
    }
}

#[test]
fn coproc_name_lookahead_ignores_quoted_compound_keywords() {
    let cases = [
        ("coproc echo 'if'", "echo", "if"),
        ("coproc echo \"for\"", "echo", "for"),
        ("coproc worker 'while'", "worker", "while"),
        ("coproc worker \"case\"", "worker", "case"),
    ];
    for (script, expected_program, expected_arg) in cases {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let IrStatement::Coproc { name, .. } = first_compound_statement(&program) else {
            panic!("{script:?} did not produce Coproc");
        };
        assert_eq!(
            name, &None,
            "{script:?} quoted word must not start a compound"
        );
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let command = lowered
            .intents
            .iter()
            .find(|intent| intent.program == expected_program)
            .unwrap_or_else(|| panic!("{script:?} should lower {expected_program}"));
        assert_eq!(command.positional_args, vec![expected_arg.to_string()]);
        assert!(command.in_background && command.in_subshell);
    }
}

#[test]
fn coproc_body_stops_at_pipeline_boundary() {
    for (script, body_programs) in [
        ("coproc echo hi | cat", vec!["echo", "cat"]),
        ("coproc { a; b; } | cat", vec!["a", "b", "cat"]),
        ("coproc worker { a; b; } | cat", vec!["a", "b", "cat"]),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected top-level list for {script:?}");
        };
        assert_eq!(
            list.first.elements.len(),
            2,
            "{script:?}: outer pipeline expects coproc and cat"
        );
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected coproc compound element for {script:?}");
        };
        assert!(
            matches!(stmt.as_ref(), IrStatement::Coproc { .. }),
            "{script:?}"
        );
        let IrPipelineElement::Command(cat) = &list.first.elements[1] else {
            panic!("expected trailing cat command for {script:?}");
        };
        assert_eq!(
            cat.program.as_ref().map(|p| p.display_text()).as_deref(),
            Some("cat"),
            "{script:?}"
        );

        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(lowered.has_pipes, "{script:?}");
        for name in body_programs {
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == name)
                .unwrap_or_else(|| panic!("{script:?} missing {name}"));
            if name == "cat" {
                assert!(
                    !intent.in_background,
                    "{script:?}: cat must not be backgrounded by coproc"
                );
                assert!(
                    !intent.in_subshell,
                    "{script:?}: cat must not be inside coproc subshell"
                );
                assert!(intent.in_pipeline, "{script:?}");
            } else {
                assert!(
                    intent.in_background,
                    "{script:?}: {name} should be in coproc"
                );
                assert!(intent.in_subshell, "{script:?}: {name} should be in coproc");
            }
        }
    }
}

#[test]
fn numeric_trap_reset_form_parses_as_reset_signals() {
    for (script, expected_signals) in [
        ("trap 2 15", vec!["2".to_string(), "15".to_string()]),
        ("trap -- 2 15", vec!["2".to_string(), "15".to_string()]),
        ("trap 2", vec!["2".to_string()]),
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(matches!(action, TrapAction::Reset), "{script:?}");
        assert_eq!(signals, expected_signals, "{script:?}");
        round_trip(&program, ShellDialect::Sh);
    }
}

#[test]
fn functions_named_trap_parse_as_functions() {
    for (script, dialect) in [
        ("trap() { echo hi; }", ShellDialect::Sh),
        ("trap() { echo hi; }", ShellDialect::Bash),
        ("function trap { echo hi; }", ShellDialect::Bash),
    ] {
        let program = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err}"));
        let IrStatement::Function(function) = first_compound_statement(&program) else {
            panic!("{script:?} did not produce Function");
        };
        assert_eq!(function.name, "trap");
        round_trip(&program, dialect);
        let lowered = lower_to_intent(&program, dialect);
        assert!(lowered
            .intents
            .iter()
            .any(|intent| intent.program == "echo"));
    }
}

#[test]
fn nested_trap_handler_errors_are_rebased_to_enclosing_input() {
    for script in [
        "echo ok; trap '[[ -f x ]]' EXIT",
        "echo ok; trap 'echo ok; [[ -f x ]]' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Sh)
            .expect_err("unsupported nested handler test must reject");
        assert!(err.message.contains("extended test"), "{script:?}: {err}");
        let expected = script.find("[[").unwrap();
        assert!(expected > 0, "{script:?}");
        assert_eq!(err.position, Some(expected), "{script:?}: {err}");
        let span = err.span.expect("rebased parse error span");
        assert_eq!(span.start, expected, "{script:?}: {err}");
        assert_eq!(span.end, expected, "{script:?}: {err}");
    }
}

#[test]
fn dev_network_redirects_are_bash_zsh_specific() {
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let program = parse_script("echo hi > /dev/tcp/blocked.example/443", dialect).unwrap();
        let lowered = lower_to_intent(&program, dialect);
        let command = &lowered.intents[0];
        assert!(command.has_network_send(), "{dialect}");
        assert!(!command.has_file_write(), "{dialect}");
        assert!(command.affected_ports().contains(&443), "{dialect}");
    }
    for dialect in [ShellDialect::Ksh, ShellDialect::Mksh] {
        let program = parse_script("echo hi > /dev/tcp/blocked.example/443", dialect).unwrap();
        let lowered = lower_to_intent(&program, dialect);
        let command = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "echo")
            .unwrap_or_else(|| panic!("{dialect} missing echo intent"));
        assert!(!command.has_network_send(), "{dialect}");
        assert!(command.has_file_write(), "{dialect}");
        assert!(
            command
                .affected_paths()
                .contains(&"/dev/tcp/blocked.example/443".to_string()),
            "{dialect}"
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::Network { .. })),
            "{dialect}"
        );
    }
}
