use std::str::FromStr;

use abalone::{
    lower_to_intent, parse_script, Abalone, DynamicKind, Effect, IntentKind, IrPipelineElement,
    IrProgram, IrRedirect, IrStatement, RedirectKind, ShellDialect, TrapAction, ValidationSpec,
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
    for dialect in [ShellDialect::Sh, ShellDialect::Bash] {
        for (script, expected_signals) in [
            ("trap 2 15", vec!["2".to_string(), "15".to_string()]),
            ("trap -- 2 15", vec!["2".to_string(), "15".to_string()]),
            ("trap 2", vec!["2".to_string()]),
            ("trap 0", vec!["0".to_string()]),
            ("trap 64", vec!["64".to_string()]),
            ("trap 2 64", vec!["2".to_string(), "64".to_string()]),
        ] {
            let program = parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} {script:?} should parse: {err}"));
            let (action, signals) = trap_parts(&program);
            assert!(matches!(action, TrapAction::Reset), "{dialect} {script:?}");
            assert_eq!(signals, expected_signals, "{dialect} {script:?}");
            round_trip(&program, dialect);
        }
    }
}

#[test]
fn trap_numeric_reset_operands_validate_signal_range() {
    for dialect in [ShellDialect::Sh, ShellDialect::Bash] {
        for script in [
            "trap 65",
            "trap 65 EXIT",
            "trap 999999 EXIT",
            "trap -- 65",
            "trap 2 65",
            "trap - 65",
            "trap '' 65",
            "trap -p 65",
        ] {
            let err = parse_script(script, dialect)
                .expect_err("out-of-range numeric trap signal operand must reject");
            assert!(
                err.message.contains("signal number") || err.message.contains("trap"),
                "{dialect} {script:?}: {err}"
            );
        }
    }

    // Multi-operand Bash signal operands use the same inventory/bounds.
    for (script, expected_signal) in [
        ("trap '' SIGINFO", "SIGINFO"),
        ("trap '' SIGRTMIN+30", "SIGRTMIN+30"),
        ("trap '' SIGRTMAX-30", "SIGRTMAX-30"),
        ("trap - 2", "2"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert_eq!(signals, vec![expected_signal.to_string()], "{script:?}");
        assert!(matches!(action, TrapAction::Ignore | TrapAction::Reset));
    }
    for script in [
        "trap '' SIGRTMIN+31",
        "trap '' SIGRTMAX-31",
        "trap - not_a_signal",
        "trap 'echo ok' SIGEXIT",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("invalid Bash signal operand must reject");
        assert!(err.message.contains("signal"), "{script:?}: {err}");
    }

    // Negative-like operands are not decimal reset forms; they remain handler
    // commands rather than being silently discarded.
    for dialect in [ShellDialect::Sh, ShellDialect::Bash] {
        let program = parse_script("trap -1 EXIT", dialect)
            .unwrap_or_else(|err| panic!("{dialect} `trap -1 EXIT` should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Handler(_)),
            "{dialect}: negative-like action must stay a handler, got {action:?}"
        );
        assert_eq!(signals, vec!["EXIT".to_string()]);
    }
    let single = parse_script("trap -1", ShellDialect::Bash).unwrap();
    let (action, signals) = trap_parts(&single);
    assert!(matches!(action, TrapAction::Handler(_)));
    assert!(signals.is_empty());
}

#[test]
fn bash_trap_signal_inventory_matches_supported_names_and_rt_bounds() {
    for (script, expected_signal) in [
        ("trap HUP", "HUP"),
        ("trap SIGINT", "SIGINT"),
        ("trap SIGTERM", "SIGTERM"),
        ("trap CHLD", "CHLD"),
        ("trap CLD", "CLD"),
        ("trap IOT", "IOT"),
        ("trap PIPE", "PIPE"),
        ("trap SYS", "SYS"),
        ("trap INFO", "INFO"),
        ("trap SIGINFO", "SIGINFO"),
        ("trap siginfo", "siginfo"),
        ("trap EXIT", "EXIT"),
        ("trap ERR", "ERR"),
        ("trap DEBUG", "DEBUG"),
        ("trap RETURN", "RETURN"),
        ("trap RTMIN", "RTMIN"),
        ("trap SIGRTMIN", "SIGRTMIN"),
        ("trap RTMIN+0", "RTMIN+0"),
        ("trap SIGRTMIN+1", "SIGRTMIN+1"),
        ("trap SIGRTMIN+30", "SIGRTMIN+30"),
        ("trap RTMAX", "RTMAX"),
        ("trap SIGRTMAX", "SIGRTMAX"),
        ("trap RTMAX-0", "RTMAX-0"),
        ("trap SIGRTMAX-1", "SIGRTMAX-1"),
        ("trap SIGRTMAX-30", "SIGRTMAX-30"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Reset),
            "{script:?} should be recognized as a Bash reset, got {action:?}"
        );
        assert_eq!(signals, vec![expected_signal.to_string()], "{script:?}");
        round_trip(&program, ShellDialect::Bash);
    }

    // Invalid names and out-of-range real-time offsets are not reset forms;
    // they stay conservative handlers instead of silently discarding analysis.
    for script in [
        "trap SIGRTMIN+31",
        "trap SIGRTMIN+999999",
        "trap RTMIN+31",
        "trap SIGRTMAX-31",
        "trap SIGRTMAX-999999",
        "trap RTMAX-31",
        "trap SIGRTMIN-1",
        "trap SIGRTMAX+1",
        "trap RTMIN+",
        "trap RTMAX-",
        "trap SIGEXIT",
        "trap not_a_signal",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse conservatively: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Handler(_)),
            "{script:?} must not be treated as reset, got {action:?}"
        );
        assert!(signals.is_empty(), "{script:?}: {signals:?}");
    }
}

#[test]
fn bash_single_signal_trap_reset_forms_are_recognized() {
    for (script, expected_signals) in [
        ("trap INT", vec!["INT".to_string()]),
        ("trap SIGINT", vec!["SIGINT".to_string()]),
        ("trap int", vec!["int".to_string()]),
        ("trap sigterm", vec!["sigterm".to_string()]),
        ("trap -- INT", vec!["INT".to_string()]),
        ("trap 'INT'", vec!["INT".to_string()]),
        ("trap \"INT\"", vec!["INT".to_string()]),
        (r"trap \INT", vec!["INT".to_string()]),
        ("trap EXIT", vec!["EXIT".to_string()]),
        ("trap err", vec!["err".to_string()]),
        ("trap DEBUG", vec!["DEBUG".to_string()]),
        ("trap RETURN", vec!["RETURN".to_string()]),
        ("trap SIGRTMIN+1", vec!["SIGRTMIN+1".to_string()]),
        ("trap 2", vec!["2".to_string()]),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Reset),
            "{script:?} should parse as reset, got {action:?}"
        );
        assert_eq!(signals, expected_signals, "{script:?}");
        round_trip(&program, ShellDialect::Bash);
    }

    // Two operands remain an action + signal list even when the action word
    // looks like a signal name.
    let (action, signals) =
        trap_parts(&parse_script("trap 'INT' EXIT", ShellDialect::Bash).unwrap());
    assert_eq!(signals, vec!["EXIT".to_string()]);
    match action {
        TrapAction::Handler(handler) => assert!(!handler.statements.is_empty()),
        other => panic!("expected handler for `trap 'INT' EXIT`, got {other:?}"),
    }

    // Unknown single words keep the existing conservative handler lowering.
    let (action, signals) =
        trap_parts(&parse_script("trap not_a_signal", ShellDialect::Bash).unwrap());
    assert!(signals.is_empty());
    match action {
        TrapAction::Handler(handler) => assert!(!handler.statements.is_empty()),
        other => panic!("expected handler for unknown word, got {other:?}"),
    }

    // Non-Bash dialects keep their previous handler interpretation.
    for dialect in [
        ShellDialect::Sh,
        ShellDialect::Dash,
        ShellDialect::Ash,
        ShellDialect::Zsh,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
    ] {
        let program = parse_script("trap INT", dialect)
            .unwrap_or_else(|err| panic!("{dialect} `trap INT` should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Handler(_)),
            "{dialect}: expected handler interpretation, got {action:?}"
        );
        assert!(signals.is_empty(), "{dialect}: {signals:?}");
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
fn trap_builtin_recognizes_quoted_escaped_and_prefixed_invocations() {
    for script in [
        "\\trap \"$CMD\" EXIT",
        "\"trap\" \"$CMD\" EXIT",
        "'trap' \"$CMD\" EXIT",
        "'trap' \"$CMD\" EXIT 2>/dev/null",
        "2>/dev/null trap \"$CMD\" EXIT",
        "2>/dev/null FOO=bar trap \"$CMD\" EXIT >log",
        "FOO=bar trap \"$CMD\" EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Dynamic(_)),
            "{script:?}: {action:?}"
        );
        assert_eq!(signals, vec!["EXIT".to_string()], "{script:?}");
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let trap = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap")
            .unwrap_or_else(|| panic!("{script:?}: missing dynamic trap intent"));
        assert!(
            matches!(
                trap.primary_intent(),
                Some(IntentKind::ArbitraryExec { .. })
            ),
            "{script:?}: {:?}",
            trap.intents
        );
        assert!(trap.has_unknown(), "{script:?}");
        assert!(
            trap.variables_used.contains(&"CMD".to_string()),
            "{script:?}: {:?}",
            trap.variables_used
        );
        round_trip(&program, ShellDialect::Sh);
    }

    for script in [
        "\\trap 'rm file' EXIT",
        "\"trap\" 'rm file' EXIT",
        "\"trap\" 'rm file' EXIT 2>/dev/null",
        "'trap' 'rm file' EXIT",
        "2>/dev/null trap 'rm file' EXIT",
        "FOO=bar trap 'rm file' EXIT >log",
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Handler(_)),
            "{script:?}: {action:?}"
        );
        assert_eq!(signals, vec!["EXIT".to_string()], "{script:?}");
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let rm = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "rm")
            .unwrap_or_else(|| panic!("{script:?}: static handler command not lowered"));
        assert_eq!(rm.positional_args, vec!["file".to_string()], "{script:?}");
        assert!(
            rm.effects
                .iter()
                .any(|effect| matches!(effect, Effect::FileDelete { .. })),
            "{script:?}: handler deletion effect missing: {:?}",
            rm.effects
        );
        round_trip(&program, ShellDialect::Sh);
    }

    let mixed = parse_script("2>/dev/null trap 'rm file' EXIT >log", ShellDialect::Sh).unwrap();
    let redirects = trap_redirects(&mixed);
    assert_eq!(redirects.len(), 2);
    assert_eq!(redirects[0].fd, Some(2));
    assert_eq!(redirects[0].target.display_text(), "/dev/null");
    assert_eq!(redirects[1].fd, None);
    assert_eq!(redirects[1].target.display_text(), "log");
    let lowered = lower_to_intent(&mixed, ShellDialect::Sh);
    let redirect_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("leading and trailing trap redirects should lower");
    assert_eq!(redirect_intent.redirects.len(), 2);
    assert!(redirect_intent.redirects[0].is_write);
    assert!(redirect_intent.redirects[1].is_write);

    for (script, expected_program) in [
        ("/tmp/trap 'rm file' EXIT", "/tmp/trap"),
        ("./trap 'rm file' EXIT", "./trap"),
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected list for {script:?}");
        };
        let IrPipelineElement::Command(command) = &list.first.elements[0] else {
            panic!("qualified trap path must stay a command for {script:?}");
        };
        assert_eq!(
            command.program.as_ref().map(|word| word.display_text()),
            Some(expected_program.to_string()),
            "{script:?}"
        );
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        assert!(!lowered
            .intents
            .iter()
            .any(|intent| intent.program == "trap"));
        assert!(!lowered.intents.iter().any(|intent| intent.program == "rm"));
    }
}

#[test]
fn zsh_coproc_repeat_preserves_negation_and_writes() {
    for script in [
        "coproc repeat 2 do ! touch marker; done",
        "coproc repeat 2 { ! touch marker; }",
    ] {
        let program = parse_script(script, ShellDialect::Zsh)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let IrStatement::Coproc { body, .. } = first_compound_statement(&program) else {
            panic!("{script:?} should produce a coproc");
        };
        let IrStatement::List(body_list) = body.as_ref() else {
            panic!("expected coproc body list for {script:?}");
        };
        let IrPipelineElement::Compound { stmt, .. } = &body_list.first.elements[0] else {
            panic!("expected compound coproc body for {script:?}");
        };
        let IrStatement::Repeat(repeat) = stmt.as_ref() else {
            panic!("expected repeat body inside coproc for {script:?}");
        };
        assert_eq!(repeat.count.display_text(), "2", "{script:?}");
        let repeat_body_negated = if script.contains(" do ") {
            let IrStatement::List(repeat_list) = &repeat.body.statements[0] else {
                panic!("expected repeat body list for {script:?}");
            };
            repeat_list.first.negated
        } else {
            let IrStatement::List(repeat_list) = &repeat.body.statements[0] else {
                panic!("expected repeat body list for {script:?}");
            };
            let IrPipelineElement::Compound { stmt, .. } = &repeat_list.first.elements[0] else {
                panic!("expected brace group repeat body for {script:?}");
            };
            let IrStatement::BraceGroup(group) = stmt.as_ref() else {
                panic!("expected brace group for {script:?}");
            };
            let IrStatement::List(inner) = &group.statements[0] else {
                panic!("expected brace group body list for {script:?}");
            };
            inner.first.negated
        };
        assert!(repeat_body_negated, "{script:?}");

        let lowered = lower_to_intent(&program, ShellDialect::Zsh);
        assert!(
            !lowered.intents.iter().any(|intent| intent.program == "!"),
            "{script:?}: bang token must not become a command"
        );
        let touch = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "touch")
            .unwrap_or_else(|| panic!("{script:?}: touch intent missing"));
        assert_eq!(touch.positional_args, vec!["marker".to_string()]);
        assert!(touch.in_background, "{script:?}");
        assert!(touch.in_subshell, "{script:?}");
        assert!(
            touch.intents.iter().any(|kind| matches!(
                kind,
                IntentKind::WriteFiles { targets, .. }
                    if targets.iter().any(|target| target == "marker")
            )),
            "{script:?}: {:?}",
            touch.intents
        );
        assert!(
            touch.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "marker")
            )),
            "{script:?}: {:?}",
            touch.effects
        );
        round_trip(&program, ShellDialect::Zsh);
    }

    let normal = parse_script("repeat 2 do ! touch marker; done", ShellDialect::Zsh).unwrap();
    let IrStatement::List(normal_list) = &normal.statements[0] else {
        panic!("expected normal repeat list");
    };
    let IrPipelineElement::Compound { stmt, .. } = &normal_list.first.elements[0] else {
        panic!("expected repeat compound statement");
    };
    let IrStatement::Repeat(repeat) = stmt.as_ref() else {
        panic!("expected repeat statement");
    };
    let IrStatement::List(repeat_list) = &repeat.body.statements[0] else {
        panic!("expected repeat body list");
    };
    assert!(repeat_list.first.negated);
    let lowered = lower_to_intent(&normal, ShellDialect::Zsh);
    let touch = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "touch")
        .expect("normal repeat body touch intent missing");
    assert!(!touch.in_background);
    assert!(!touch.in_subshell);
    assert!(touch.intents.iter().any(|kind| matches!(
        kind,
        IntentKind::WriteFiles { targets, .. }
            if targets.iter().any(|target| target == "marker")
    )));
}

fn assert_trap_handler_error_at(script: &str, expected: usize) {
    let err = parse_script(script, ShellDialect::Sh)
        .expect_err("unsupported nested handler test must reject");
    assert!(err.message.contains("extended test"), "{script:?}: {err}");
    assert_eq!(err.position, Some(expected), "{script:?}: {err}");
    let span = err.span.expect("rebased parse error span");
    assert_eq!(span.start, expected, "{script:?}: {err}");
    assert_eq!(span.end, expected, "{script:?}: {err}");
}

#[test]
fn trap_handler_source_map_maps_decoded_diagnostics_to_raw_text() {
    let concatenated = "trap 'echo ok; ''[[ -f x ]]' EXIT";
    assert_trap_handler_error_at(concatenated, concatenated.find("[[ -f x ]]").unwrap());

    let ansi = r#"trap $'echo ok; \x5b\x5b -f x ]]' EXIT"#;
    assert_trap_handler_error_at(ansi, ansi.find("\\x5b").unwrap());

    let ansi_utf8 = r#"trap $'echo \u00e9; \x5b\x5b -f x ]]' EXIT"#;
    assert_trap_handler_error_at(ansi_utf8, ansi_utf8.find("\\x5b").unwrap());

    let continued = "trap \"echo ok; \\\n[[ -f x ]]\" EXIT";
    assert_trap_handler_error_at(continued, continued.find("[[ -f x ]]").unwrap());

    let multibyte = "trap 'echo é; ''[[ -f x ]]' EXIT";
    assert_trap_handler_error_at(multibyte, multibyte.find("[[ -f x ]]").unwrap());

    let nested_handler = "echo $(trap '[[ -f x ]]' EXIT)";
    assert_trap_handler_error_at(nested_handler, nested_handler.find("[[ -f x ]]").unwrap());

    let nested_outer_handler = "trap 'echo $(trap \"[[ -f x ]]\" EXIT)' EXIT";
    assert_trap_handler_error_at(
        nested_outer_handler,
        nested_outer_handler.find("[[ -f x ]]").unwrap(),
    );

    let ordinary_nested = "echo $( [[ -f x ]] )";
    let err = parse_script(ordinary_nested, ShellDialect::Sh)
        .expect_err("ordinary nested extended test must reject");
    let expected = ordinary_nested.find("[[ -f x ]]").unwrap();
    assert_eq!(err.position, Some(expected), "{err}");
    let span = err.span.expect("rebased parse error span");
    assert_eq!(span.start, expected);
    assert_eq!(span.end, expected);
}

#[test]
fn coproc_named_and_unnamed_arithmetic_and_extended_test_bodies() {
    fn check_body(stmt: &IrStatement, want_arithmetic: bool, script: &str) {
        let IrStatement::List(body_list) = stmt else {
            panic!("expected coproc body list for {script:?}");
        };
        let IrPipelineElement::Compound { stmt, .. } = &body_list.first.elements[0] else {
            panic!("expected compound coproc body for {script:?}");
        };
        if want_arithmetic {
            assert!(
                matches!(stmt.as_ref(), IrStatement::Arithmetic(_)),
                "{script:?}: {stmt:?}"
            );
        } else {
            assert!(
                matches!(stmt.as_ref(), IrStatement::ExtendedTest(_)),
                "{script:?}: {stmt:?}"
            );
        }
    }

    for (script, expected_name, want_arithmetic) in [
        ("coproc worker ((1))", Some("worker"), true),
        ("coproc ((1))", None, true),
        ("coproc worker [[ -n x ]]", Some("worker"), false),
        ("coproc [[ -n x ]]", None, false),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let IrStatement::Coproc { name, body } = first_compound_statement(&program) else {
            panic!("expected coproc statement for {script:?}");
        };
        assert_eq!(name.as_deref(), expected_name, "{script:?}");
        check_body(body, want_arithmetic, script);
        round_trip(&program, ShellDialect::Bash);
    }

    for (script, expected_name, want_arithmetic) in [
        ("coproc worker ((1)) | cat", Some("worker"), true),
        ("coproc ((1)) | cat", None, true),
        ("coproc worker [[ -n x ]] | cat", Some("worker"), false),
        ("coproc [[ -n x ]] | cat", None, false),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected list for {script:?}");
        };
        assert_eq!(list.first.elements.len(), 2, "{script:?}");
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected coproc compound element for {script:?}");
        };
        let IrStatement::Coproc { name, body } = stmt.as_ref() else {
            panic!("expected coproc statement for {script:?}");
        };
        assert_eq!(name.as_deref(), expected_name, "{script:?}");
        check_body(body, want_arithmetic, script);
        let IrPipelineElement::Command(cat) = &list.first.elements[1] else {
            panic!("expected trailing cat command for {script:?}");
        };
        assert_eq!(
            cat.program
                .as_ref()
                .map(|word| word.display_text())
                .as_deref(),
            Some("cat"),
            "{script:?}"
        );
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let cat_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "cat")
            .unwrap_or_else(|| panic!("{script:?}: cat intent missing"));
        assert!(cat_intent.in_pipeline, "{script:?}");
        assert!(!cat_intent.in_background, "{script:?}");
        assert!(!cat_intent.in_subshell, "{script:?}");
    }
}

#[test]
fn arithmetic_for_rejects_unbalanced_delimiters() {
    for script in [
        "for ((i=0; i<3; i++[; extra)); do echo ok; done",
        "for ((i=0; i<3; i++[})); do echo ok; done",
        "for ((a[0=0; i<3; i++)); do echo ok; done",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("unbalanced arithmetic for delimiters must reject");
        assert!(!err.message.is_empty(), "{script:?}");
    }
    for script in [
        "for ((a[0]=0; i<3; i++)); do echo ok; done",
        "for ((i=0; (i<3); i++)); do echo ok; done",
    ] {
        parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("balanced arithmetic for {script:?}: {err}"));
    }
}

#[test]
fn trap_pipeline_context_reaches_intents_redirects_and_cedar() {
    let script = "trap \"$CMD\" EXIT >log | cat";
    let program = parse_script(script, ShellDialect::Sh).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Sh);
    assert!(lowered.has_pipes);
    let trap_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("dynamic trap intent missing");
    assert!(trap_intent.in_pipeline, "{:?}", trap_intent);
    let redirect_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("trap redirect intent missing");
    assert!(redirect_intent.in_pipeline, "{:?}", redirect_intent);
    let cat_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "cat")
        .expect("cat intent missing");
    assert!(cat_intent.in_pipeline);

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.has_pipe
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine.check(script, ShellDialect::Sh).unwrap();
    assert!(result.allowed, "{:?}", result.violations);

    let static_lowered = {
        let static_program =
            parse_script("trap 'rm file' EXIT >log | cat", ShellDialect::Sh).unwrap();
        let lowered = lower_to_intent(&static_program, ShellDialect::Sh);
        let rm = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "rm")
            .expect("trap handler rm intent missing");
        assert!(rm.in_pipeline);
        let redirect = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .expect("trap redirect intent missing");
        assert!(redirect.in_pipeline);
        lowered
    };
    assert!(static_lowered.has_pipes);

    for (script, expected_program) in [
        ("{ echo hi; } | cat", "echo"),
        ("( echo hi ) | cat", "echo"),
        ("if true; then echo hi; fi | cat", "echo"),
        ("for x in a; do echo hi; done | cat", "echo"),
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == expected_program)
            .unwrap_or_else(|| panic!("{script:?}: missing {expected_program} intent"));
        assert!(intent.in_pipeline, "{script:?}: {:?}", intent);
    }

    let standalone = parse_script("trap \"$CMD\" EXIT >log; echo hi", ShellDialect::Sh).unwrap();
    let lowered = lower_to_intent(&standalone, ShellDialect::Sh);
    assert!(
        !lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap")
            .unwrap()
            .in_pipeline
    );
    assert!(
        !lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap()
            .in_pipeline
    );
}

#[test]
fn deep_coproc_ir_round_trips_canonical_json_with_bounded_depth() {
    fn nested_coproc_braces(depth: usize) -> String {
        let mut script = "echo hi".to_string();
        for _ in 0..depth {
            script = format!("coproc {{ {script}; }}");
        }
        script
    }

    let repro = nested_coproc_braces(16);
    let program = parse_script(&repro, ShellDialect::Bash).expect("16 nested coprocs parse");
    round_trip(&program, ShellDialect::Bash);

    let mut max_accepted = 0usize;
    for depth in 1..=80 {
        let script = nested_coproc_braces(depth);
        match parse_script(&script, ShellDialect::Bash) {
            Ok(program) => {
                max_accepted = depth;
                let json = program.canonical_serialize();
                let decoded = IrProgram::from_canonical_json(&json).unwrap_or_else(|err| {
                    panic!("accepted depth {depth} failed round-trip: {err}")
                });
                assert_eq!(decoded, program, "depth {depth}");
            }
            Err(err) => {
                assert_eq!(depth, max_accepted + 1);
                assert!(
                    err.message
                        .contains("maximum parser nesting depth exceeded"),
                    "depth {depth}: {err}"
                );
                break;
            }
        }
    }
    assert!(
        (16..64).contains(&max_accepted),
        "unexpected accepted nesting boundary {max_accepted}"
    );

    let too_deep_json = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let err = IrProgram::from_canonical_json(&too_deep_json)
        .expect_err("excessively nested canonical JSON must reject");
    assert!(
        err.message.contains("maximum nesting depth"),
        "unexpected error: {err}"
    );
}

#[test]
fn trap_handler_rejects_explicit_semicolons_after_incomplete_statements() {
    for script in [
        "trap 'echo ok && ; echo next' EXIT",
        "trap 'echo ok || ; echo next' EXIT",
        "trap 'echo ok | ; cat' EXIT",
        "trap 'echo ok |& ; cat' EXIT",
        "trap 'echo ok &;' EXIT",
        "trap '{ ; }' EXIT",
        "trap '( ; )' EXIT",
        "trap 'if ; then echo ok; fi' EXIT",
        "trap 'if true; then ; fi' EXIT",
        "trap 'while ; do echo ok; done' EXIT",
        "trap 'until ; do echo ok; done' EXIT",
        "trap 'for x in a; do ; done' EXIT",
        "trap 'case x in ; esac' EXIT",
        "trap 'case x in a) ; esac' EXIT",
        "trap 'echo ok\n; echo next' EXIT",
        "trap 'echo ok &&\n; echo next' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("semicolon where a statement is required must reject");
        assert!(!err.message.is_empty(), "{script:?}");
    }

    // Newlines remain valid separators after connectors and headers, and
    // trailing semicolons after complete commands stay accepted.
    for script in [
        "trap 'echo ok; echo next' EXIT",
        "trap 'echo ok;' EXIT",
        "trap 'echo ok && echo next' EXIT",
        "trap 'echo ok &&\necho next' EXIT",
        "trap 'echo ok ||\necho next' EXIT",
        "trap 'echo ok |\ncat' EXIT",
        "trap 'echo ok |&\ncat' EXIT",
        "trap '{ echo ok; }' EXIT",
        "trap '( echo ok );' EXIT",
        "trap 'if\ntrue; then\necho ok\nfi' EXIT",
        "trap 'while true; do echo ok; done' EXIT",
        "trap 'for x in a; do echo $x; done' EXIT",
        "trap 'for x in; do echo ok; done' EXIT",
        "trap 'echo ok\n echo next' EXIT",
        "trap 'case x in a) echo ok;; esac' EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        assert!(
            matches!(trap_parts(&program).0, TrapAction::Handler(_)),
            "{script:?} should remain a static handler"
        );
        round_trip(&program, ShellDialect::Bash);
    }
}

#[test]
fn trap_prefix_overflow_preserves_command_sub_and_variable_evidence() {
    let huge_key = format!("K{}", "x".repeat(524_289));
    let script = format!("{huge_key}=$FOO-$(echo hi) trap - EXIT");
    let program =
        parse_script(&script, ShellDialect::Sh).expect("huge trap prefix assignment should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Sh);
    assert!(
        lowered
            .intents
            .iter()
            .any(|intent| intent.program == "echo"),
        "nested command substitution must still lower"
    );
    let trap = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("reset trap with prefix assignment must emit a trap intent");
    assert!(
        trap.has_command_sub,
        "prefix command substitution evidence must survive key truncation: {trap:?}"
    );
    assert!(
        trap.variables_used.contains(&"FOO".to_string()),
        "prefix variable evidence must survive key truncation: {trap:?}"
    );
    assert!(trap.env_keys.is_empty(), "oversized key must be truncated");
    assert!(trap.has_unknown(), "overflow must still fail closed");

    let deny_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_command_sub
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(deny_policy)).unwrap();
    let result = engine
        .check(&script, ShellDialect::Sh)
        .expect("policy check must complete");
    assert!(
        !result.allowed,
        "Cedar policy must see has_command_sub from the truncated prefix evidence"
    );
    assert!(result
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));
    assert!(
        result
            .risk
            .factors
            .iter()
            .any(|factor| factor.category == "command_substitution"),
        "risk scoring must include the command-substitution penalty: {:?}",
        result.risk
    );

    // A later assignment after an already-overflowed key still contributes
    // its command-substitution and variable flags.
    let later_script = format!("{huge_key}=one X=$BAR-$(echo later) trap 'echo cleanup' EXIT");
    let later_program = parse_script(&later_script, ShellDialect::Sh).unwrap();
    let later_lowered = lower_to_intent(&later_program, ShellDialect::Sh);
    let echo = later_lowered
        .intents
        .iter()
        .find(|intent| {
            intent.program == "echo" && intent.positional_args == vec!["cleanup".to_string()]
        })
        .expect("handler command must lower");
    assert!(echo.has_command_sub);
    assert!(echo.variables_used.contains(&"BAR".to_string()));
    assert!(echo.has_unknown());
}

#[test]
fn trap_prefix_environment_assignments_preserve_nested_commands() {
    let script = "X=$(touch marker) trap - EXIT";
    let program = parse_script(script, ShellDialect::Sh).unwrap();
    let IrStatement::Trap(trap) = first_compound_statement(&program) else {
        panic!("expected trap statement");
    };
    assert_eq!(trap.env_assignments.len(), 1);
    assert_eq!(trap.env_assignments[0].key, "X");
    assert!(trap.env_assignments[0].value.has_command_sub());
    assert!(matches!(trap.action, TrapAction::Reset));

    let dynamic = program.collect_dynamic_expressions();
    assert!(dynamic.iter().any(|expr| {
        expr.role == "env_assignment" && matches!(expr.kind, DynamicKind::CommandSubstitution)
    }));
    let lowered = lower_to_intent(&program, ShellDialect::Sh);
    let touch = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "touch")
        .expect("nested touch in trap prefix assignment must lower");
    assert_eq!(touch.positional_args, vec!["marker".to_string()]);
    assert!(touch.in_conditional);
    assert!(touch.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "marker")
    )));

    let deny_write_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_file_write
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(deny_write_policy)).unwrap();
    let result = engine.check(script, ShellDialect::Sh).unwrap();
    assert!(
        !result.allowed,
        "Cedar must see the nested touch write effect from the trap assignment"
    );
    assert!(result
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));
    round_trip(&program, ShellDialect::Sh);

    let multi = "A=$(touch one) 2>/dev/null B=$(touch two) trap 'echo cleanup' EXIT >log";
    let program = parse_script(multi, ShellDialect::Sh).unwrap();
    let IrStatement::Trap(trap) = first_compound_statement(&program) else {
        panic!("expected trap statement");
    };
    assert_eq!(
        trap.env_assignments
            .iter()
            .map(|assignment| assignment.key.as_str())
            .collect::<Vec<_>>(),
        vec!["A", "B"]
    );
    assert!(trap
        .env_assignments
        .iter()
        .all(|assignment| assignment.value.has_command_sub()));
    assert_eq!(
        trap.redirects
            .iter()
            .map(|redirect| redirect.target.display_text())
            .collect::<Vec<_>>(),
        vec!["/dev/null".to_string(), "log".to_string()]
    );
    let dynamic = program.collect_dynamic_expressions();
    assert_eq!(
        dynamic
            .iter()
            .filter(|expr| expr.role == "env_assignment"
                && matches!(expr.kind, DynamicKind::CommandSubstitution))
            .count(),
        2
    );
    let lowered = lower_to_intent(&program, ShellDialect::Sh);
    let touch_args = lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "touch")
        .map(|intent| intent.positional_args.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        touch_args,
        vec![vec!["one".to_string()], vec!["two".to_string()]]
    );
    assert!(lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "touch")
        .all(|intent| intent.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, .. }
                if paths.iter().any(|path| path == "one" || path == "two")
        ))));
    round_trip(&program, ShellDialect::Sh);

    // Cedar syntax features visit assignment values, not just the handler.
    let syntax_script = "X=$(echo $FOO) trap - EXIT";
    let syntax_program = parse_script(syntax_script, ShellDialect::Sh).unwrap();
    let syntax_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_command_sub && context.has_variable
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(syntax_policy)).unwrap();
    let result = engine.check(syntax_script, ShellDialect::Sh).unwrap();
    assert!(result.allowed, "{:?}", result.violations);
    round_trip(&syntax_program, ShellDialect::Sh);

    let dynamic_prefix = "X=$FOO trap \"$CMD\" EXIT";
    let dynamic_program = parse_script(dynamic_prefix, ShellDialect::Sh).unwrap();
    let dynamic_exprs = dynamic_program.collect_dynamic_expressions();
    assert!(dynamic_exprs.iter().any(|expr| {
        expr.role == "env_assignment"
            && matches!(&expr.kind, DynamicKind::VariableExpansion { name, .. } if name == "FOO")
    }));
    let dynamic_lowered = lower_to_intent(&dynamic_program, ShellDialect::Sh);
    let dynamic_trap = dynamic_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("dynamic trap intent missing");
    assert_eq!(dynamic_trap.env_keys, vec!["X".to_string()]);
    assert!(dynamic_trap.variables_used.contains(&"FOO".to_string()));
    assert!(dynamic_trap.variables_used.contains(&"CMD".to_string()));
    round_trip(&dynamic_program, ShellDialect::Sh);

    // Older canonical JSON without `env_assignments` still decodes via serde default.
    let json = parse_script("trap - EXIT", ShellDialect::Sh)
        .unwrap()
        .canonical_serialize();
    assert!(json.contains("\"env_assignments\":[]"), "{json}");
    let legacy = json.replace(",\"env_assignments\":[]", "");
    let decoded = IrProgram::from_canonical_json(&legacy).unwrap();
    assert_eq!(decoded.statements.len(), 1);
}

#[test]
fn coproc_distinguishes_arguments_from_compound_bodies() {
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        for (script, expected_program, expected_arg) in [
            ("coproc touch trap", "touch", "trap"),
            ("coproc echo trap", "echo", "trap"),
        ] {
            let program = parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err}"));
            let IrStatement::Coproc { name, body } = first_compound_statement(&program) else {
                panic!("{dialect} {script:?} did not produce Coproc");
            };
            assert_eq!(name, &None, "{dialect} {script:?}");
            let IrStatement::List(body_list) = body.as_ref() else {
                panic!("expected coproc body list for {dialect} {script:?}");
            };
            let IrPipelineElement::Command(command) = &body_list.first.elements[0] else {
                panic!("expected simple coproc body for {dialect} {script:?}");
            };
            assert_eq!(
                command.program.as_ref().map(|word| word.display_text()),
                Some(expected_program.to_string()),
                "{dialect} {script:?}"
            );
            assert_eq!(
                command
                    .args
                    .iter()
                    .map(|arg| arg.display_text())
                    .collect::<Vec<_>>(),
                vec![expected_arg.to_string()],
                "{dialect} {script:?}"
            );
            let lowered = lower_to_intent(&program, dialect);
            assert!(
                lowered
                    .intents
                    .iter()
                    .all(|intent| intent.program != "trap"),
                "{dialect} {script:?}: argument `trap` became a builtin invocation"
            );
            let body_intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == expected_program)
                .unwrap_or_else(|| panic!("{dialect} {script:?}: missing body intent"));
            assert_eq!(
                body_intent.positional_args,
                vec![expected_arg.to_string()],
                "{dialect} {script:?}"
            );
            assert!(body_intent.in_background && body_intent.in_subshell);
            round_trip(&program, dialect);
        }
    }

    for (script, dialect) in [
        ("coproc repeat 2 echo hi", ShellDialect::Bash),
        ("coproc repeat 2 echo hi", ShellDialect::Zsh),
    ] {
        let program = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err}"));
        let IrStatement::Coproc { name, body } = first_compound_statement(&program) else {
            panic!("{dialect} {script:?} did not produce Coproc");
        };
        assert_eq!(name, &None, "{dialect} {script:?}");
        let IrStatement::List(body_list) = body.as_ref() else {
            panic!("expected coproc body list for {dialect} {script:?}");
        };
        match dialect {
            ShellDialect::Bash => {
                let IrPipelineElement::Command(command) = &body_list.first.elements[0] else {
                    panic!("Bash `repeat` must stay a command argument form");
                };
                assert_eq!(
                    command.program.as_ref().map(|word| word.display_text()),
                    Some("repeat".to_string())
                );
                assert_eq!(
                    command
                        .args
                        .iter()
                        .map(|arg| arg.display_text())
                        .collect::<Vec<_>>(),
                    vec!["2".to_string(), "echo".to_string(), "hi".to_string()]
                );
            }
            ShellDialect::Zsh => {
                let IrPipelineElement::Compound { stmt, .. } = &body_list.first.elements[0] else {
                    panic!("Zsh `repeat` must be a compound loop");
                };
                let IrStatement::Repeat(repeat) = stmt.as_ref() else {
                    panic!("expected Zsh repeat statement");
                };
                assert_eq!(repeat.count.display_text(), "2");
            }
            _ => unreachable!(),
        }
        round_trip(&program, dialect);
    }

    let err = parse_script("coproc repeat 2 { echo hi; }", ShellDialect::Bash)
        .expect_err("Bash must reject repeat loop syntax after coproc");
    assert!(
        err.message.contains("`repeat` loops are not supported"),
        "{err}"
    );

    let named_cases = [
        ("coproc worker { echo hi; }", ShellDialect::Bash),
        ("coproc worker ((1))", ShellDialect::Bash),
        ("coproc worker [[ -n x ]]", ShellDialect::Bash),
        (
            "coproc worker if true; then echo hi; fi",
            ShellDialect::Bash,
        ),
        (
            "coproc worker for x in a; do echo hi; done",
            ShellDialect::Bash,
        ),
        (
            "coproc worker while false; do echo hi; done",
            ShellDialect::Bash,
        ),
        (
            "coproc worker select x in a; do echo hi; done",
            ShellDialect::Bash,
        ),
        ("coproc worker ( echo hi )", ShellDialect::Bash),
        ("coproc worker repeat 2 echo hi", ShellDialect::Zsh),
    ];
    for (script, dialect) in named_cases {
        let program = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("{dialect} {script:?}: {err}"));
        let IrStatement::Coproc { name, .. } = first_compound_statement(&program) else {
            panic!("{dialect} {script:?} did not produce Coproc");
        };
        assert_eq!(name.as_deref(), Some("worker"), "{dialect} {script:?}");
        round_trip(&program, dialect);
    }
}

#[test]
fn nested_coproc_headers_restore_negation_and_writes() {
    let cases = [
        ("coproc coproc { ! touch marker; }", None, Some(None)),
        (
            "coproc coproc worker { ! touch marker; }",
            None,
            Some(Some("worker")),
        ),
        (
            "coproc outer coproc inner { ! touch marker; }",
            Some("outer"),
            Some(Some("inner")),
        ),
    ];
    for (script, outer_name, inner_name) in cases {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let IrStatement::Coproc { name, body } = first_compound_statement(&program) else {
            panic!("{script:?} did not produce outer Coproc");
        };
        assert_eq!(name.as_deref(), outer_name, "{script:?}");
        let IrStatement::List(outer_list) = body.as_ref() else {
            panic!("expected outer coproc body list for {script:?}");
        };
        let IrPipelineElement::Compound { stmt, .. } = &outer_list.first.elements[0] else {
            panic!("expected inner coproc compound for {script:?}");
        };
        let IrStatement::Coproc { name, body } = stmt.as_ref() else {
            panic!("expected nested Coproc for {script:?}");
        };
        assert_eq!(name.as_deref(), inner_name.unwrap(), "{script:?}");
        let IrStatement::List(inner_list) = body.as_ref() else {
            panic!("expected inner coproc body list for {script:?}");
        };
        let IrPipelineElement::Compound { stmt, .. } = &inner_list.first.elements[0] else {
            panic!("expected brace group in nested coproc for {script:?}");
        };
        let IrStatement::BraceGroup(group) = stmt.as_ref() else {
            panic!("expected nested brace group for {script:?}");
        };
        let IrStatement::List(inner_body) = &group.statements[0] else {
            panic!("expected negated list in nested brace group for {script:?}");
        };
        assert!(
            inner_body.first.negated,
            "{script:?}: bang token was not negation"
        );
        let IrPipelineElement::Command(command) = &inner_body.first.elements[0] else {
            panic!("expected touch command in nested coproc for {script:?}");
        };
        assert_eq!(
            command.program.as_ref().map(|word| word.display_text()),
            Some("touch".to_string()),
            "{script:?}"
        );
        assert_eq!(
            command
                .args
                .iter()
                .map(|arg| arg.display_text())
                .collect::<Vec<_>>(),
            vec!["marker".to_string()],
            "{script:?}"
        );

        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(lowered.has_background, "{script:?}");
        assert!(
            lowered.intents.iter().all(|intent| intent.program != "!"),
            "{script:?}: bang token leaked as a command"
        );
        let touch = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "touch")
            .unwrap_or_else(|| panic!("{script:?}: touch intent missing"));
        assert_eq!(touch.positional_args, vec!["marker".to_string()]);
        assert!(touch.in_background && touch.in_subshell, "{script:?}");
        assert!(touch.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "marker")
        )));

        let policy = r#"
            permit(principal, action == Abalone::Action::"syntax", resource) when {
                context.has_negation && context.has_background
            };
            permit(principal, action == Abalone::Action::"execute", resource) when {
                !context.has_file_write
            };
        "#;
        let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
        let result = engine.check(script, ShellDialect::Bash).unwrap();
        assert!(!result.allowed, "{script:?}: nested touch write must deny");
        assert!(result
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));
        round_trip(&program, ShellDialect::Bash);
    }

    let script = "coproc coproc { ! touch marker; } | cat";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let IrStatement::List(list) = &program.statements[0] else {
        panic!("expected outer pipeline list");
    };
    assert_eq!(list.first.elements.len(), 2);
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let cat = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "cat")
        .expect("outer cat intent missing");
    assert!(cat.in_pipeline);
    assert!(!cat.in_background && !cat.in_subshell);
}

#[test]
fn zsh_coproc_alternate_repeat_respects_pipeline_boundary() {
    let cases = [
        ("coproc repeat 2 { echo hi; } | cat", "echo", "hi"),
        ("coproc repeat 2 echo hi | cat", "echo", "hi"),
        (
            "coproc repeat 2 { ! touch marker; } | cat",
            "touch",
            "marker",
        ),
    ];
    for (script, program_name, arg) in cases {
        let program = parse_script(script, ShellDialect::Zsh)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected top-level list for {script:?}");
        };
        assert_eq!(
            list.first.elements.len(),
            2,
            "{script:?}: trailing cat must stay in enclosing pipeline"
        );
        let IrPipelineElement::Compound { stmt, .. } = &list.first.elements[0] else {
            panic!("expected coproc compound element for {script:?}");
        };
        let IrStatement::Coproc { body, .. } = stmt.as_ref() else {
            panic!("expected Coproc statement for {script:?}");
        };
        let IrStatement::List(coproc_list) = body.as_ref() else {
            panic!("expected coproc body list for {script:?}");
        };
        let IrPipelineElement::Compound { stmt, .. } = &coproc_list.first.elements[0] else {
            panic!("expected repeat compound inside coproc for {script:?}");
        };
        let IrStatement::Repeat(repeat) = stmt.as_ref() else {
            panic!("expected Repeat inside coproc for {script:?}");
        };
        assert_eq!(repeat.count.display_text(), "2", "{script:?}");
        let IrPipelineElement::Command(cat) = &list.first.elements[1] else {
            panic!("expected trailing cat command for {script:?}");
        };
        assert_eq!(
            cat.program.as_ref().map(|word| word.display_text()),
            Some("cat".to_string()),
            "{script:?}"
        );

        let lowered = lower_to_intent(&program, ShellDialect::Zsh);
        assert!(lowered.has_pipes, "{script:?}");
        assert!(
            lowered.intents.iter().all(|intent| intent.program != "!"),
            "{script:?}: bang token must not become a command"
        );
        let body_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == program_name)
            .unwrap_or_else(|| panic!("{script:?}: missing {program_name} intent"));
        assert_eq!(body_intent.positional_args, vec![arg.to_string()]);
        assert!(
            body_intent.in_background && body_intent.in_subshell && body_intent.in_conditional,
            "{script:?}: repeat body context flags wrong: {body_intent:?}"
        );
        if program_name == "touch" {
            assert!(body_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "marker")
            )));
        }
        let cat_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "cat")
            .unwrap_or_else(|| panic!("{script:?}: missing cat intent"));
        assert!(
            cat_intent.in_pipeline && !cat_intent.in_background && !cat_intent.in_subshell,
            "{script:?}: cat must stay outside coproc: {cat_intent:?}"
        );
        round_trip(&program, ShellDialect::Zsh);
    }

    let normal = parse_script("repeat 2 { echo hi; } | cat", ShellDialect::Zsh).unwrap();
    let IrStatement::List(list) = &normal.statements[0] else {
        panic!("expected normal repeat pipeline list");
    };
    assert_eq!(
        list.first.elements.len(),
        2,
        "alternate repeat body must not consume the enclosing pipeline"
    );
}

#[test]
fn composed_nested_substitution_and_coproc_depth_is_bounded_and_roundtrips() {
    fn nested_coproc_braces(depth: usize) -> String {
        let mut script = "echo hi".to_string();
        for _ in 0..depth {
            script = format!("coproc {{ {script}; }}");
        }
        script
    }
    fn combined_script(depth: usize) -> String {
        let inner = nested_coproc_braces(depth);
        format!(
            "{}echo $({inner}){}",
            "coproc { ".repeat(depth),
            "; }".repeat(depth)
        )
    }
    fn json_depth(json: &str) -> usize {
        let mut depth = 0usize;
        let mut max_depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        for &byte in json.as_bytes() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    max_depth = max_depth.max(depth);
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        max_depth
    }

    let repro = combined_script(25);
    let err = parse_script(&repro, ShellDialect::Bash)
        .expect_err("combined nested substitution + coprocs must exceed the tree budget");
    assert!(
        err.message
            .contains("maximum parser nesting depth exceeded"),
        "{err}"
    );
    assert!(err.message.contains("canonical IR limit"), "{err}");

    let mut max_accepted = 0usize;
    for depth in 1..=25 {
        let script = combined_script(depth);
        match parse_script(&script, ShellDialect::Bash) {
            Ok(program) => {
                max_accepted = depth;
                let json = program.canonical_serialize();
                assert!(
                    json_depth(&json) <= 64 * 12 + 64,
                    "accepted depth {depth} exceeds canonical JSON limit"
                );
                let decoded = IrProgram::from_canonical_json(&json)
                    .unwrap_or_else(|err| panic!("accepted depth {depth}: {err}"));
                assert_eq!(decoded, program, "depth {depth}");
            }
            Err(err) => {
                assert!(
                    err.message
                        .contains("maximum parser nesting depth exceeded"),
                    "depth {depth}: {err}"
                );
            }
        }
    }
    assert!(
        (16..25).contains(&max_accepted),
        "unexpected combined accepted depth boundary {max_accepted}"
    );
    let next = combined_script(max_accepted + 1);
    assert!(parse_script(&next, ShellDialect::Bash).is_err());
}

#[test]
fn trap_handler_source_map_exclusive_spans_end_at_content() {
    let cases: [(&str, &str); 5] = [
        ("trap 'trap - $SIG'' INT' EXIT", "$SIG"),
        (
            r#"trap $'trap - \x24\x53I\x47'' INT' EXIT"#,
            r"\x24\x53I\x47",
        ),
        ("trap 'trap - $SIG'\\\n' INT' EXIT", "$SIG"),
        ("trap 'echo é; ''trap - $SIG'' INT' EXIT", "$SIG"),
        (
            r#"trap $'echo \u00e9; trap - \x24\x53I\x47'' INT' EXIT"#,
            r"\x24\x53I\x47",
        ),
    ];
    for (script, expected_raw) in cases {
        let err = parse_script(script, ShellDialect::Sh)
            .expect_err("nested dynamic trap signal must reject");
        assert!(
            err.message.contains("dynamic trap signal"),
            "{script:?}: {err}"
        );
        let span = err
            .span
            .unwrap_or_else(|| panic!("{script:?}: missing span"));
        let expected_start = script
            .find(expected_raw)
            .unwrap_or_else(|| panic!("{script:?}: expected raw text not found"));
        assert_eq!(err.position, Some(expected_start), "{script:?}: {err}");
        assert_eq!(span.start, expected_start, "{script:?}: {err}");
        assert_eq!(
            span.end,
            expected_start + expected_raw.len(),
            "{script:?}: {err}"
        );
        assert!(
            script.is_char_boundary(span.start) && script.is_char_boundary(span.end),
            "{script:?}: span must stay on UTF-8 boundaries"
        );
        assert_eq!(&script[span.start..span.end], expected_raw, "{script:?}");
    }

    // A nonempty span inside a single quoted segment still ends on the last
    // decoded character when a multibyte character follows in the handler.
    let script = "trap 'trap - $SIG é' EXIT";
    let err = parse_script(script, ShellDialect::Sh).unwrap_err();
    let span = err.span.expect("nonempty nested diagnostic span");
    assert_eq!(&script[span.start..span.end], "$SIG", "{err}");
}

#[test]
fn trap_handler_fallback_spans_exclude_closing_quotes() {
    for (script, expected_raw) in [
        ("trap 'if true' EXIT", "if true"),
        ("echo ok; trap \"if true\" EXIT", "if true"),
        ("trap $'if true' EXIT", "if true"),
    ] {
        let err = parse_script(script, ShellDialect::Sh)
            .expect_err("missing `then` in trap handler must reject");
        assert!(err.message.contains("expected `then`"), "{script:?}: {err}");
        let expected_start = script.find(expected_raw).unwrap();
        assert_eq!(err.position, Some(expected_start), "{script:?}: {err}");
        let span = err.span.expect("fallback trap handler span");
        assert_eq!(span.start, expected_start, "{script:?}: {err}");
        assert_eq!(
            span.end,
            expected_start + expected_raw.len(),
            "{script:?}: {err}"
        );
        assert_eq!(
            &script[span.start..span.end],
            expected_raw,
            "{script:?}: {err}"
        );
    }
}

#[test]
fn trap_handler_modifier_spans_preserve_nested_dynamic_signal_ranges() {
    for script in [
        "trap 'echo ${x:-$(trap - $SIG)}' EXIT",
        "trap 'echo ${x:=$(trap - $SIG)}' EXIT",
        "trap 'echo ${x:?$(trap - $SIG)}' EXIT",
        "trap 'echo ${x:+$(trap - $SIG)}' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Sh)
            .expect_err("nested dynamic trap signal must reject");
        assert!(
            err.message.contains("dynamic trap signal"),
            "{script:?}: {err}"
        );
        let expected_start = script.find("$SIG").unwrap();
        assert_eq!(err.position, Some(expected_start), "{script:?}: {err}");
        let span = err.span.expect("nested modifier diagnostic span");
        assert_eq!(span.start, expected_start, "{script:?}: {err}");
        assert_eq!(span.end, expected_start + "$SIG".len(), "{script:?}: {err}");
        assert_eq!(&script[span.start..span.end], "$SIG", "{script:?}: {err}");
    }
}

#[test]
fn special_dollar_parameters_are_dynamic_trap_operands() {
    let specials = ["$-", "$_", "$!", "$#", "$?", "$*", "$@", "$$", "$0"];
    for special in specials {
        let signal_script = format!("trap - {special}");
        let err = parse_script(&signal_script, ShellDialect::Sh)
            .expect_err("special parameter signal operand must reject");
        assert!(
            err.message.contains("dynamic trap signal"),
            "{signal_script:?}: {err}"
        );
        let span = err.span.expect("dynamic signal span");
        assert_eq!(
            &signal_script[span.start..span.end],
            special,
            "{signal_script:?}: {err}"
        );

        let action_script = format!("trap {special} EXIT");
        let program = parse_script(&action_script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{action_script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Dynamic(_)),
            "{action_script:?}: {action:?}"
        );
        assert_eq!(signals, vec!["EXIT".to_string()], "{action_script:?}");
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.program == "trap"
                    && matches!(
                        intent.primary_intent(),
                        Some(IntentKind::ArbitraryExec { .. })
                    )
                    && intent.has_unknown()
            }),
            "{action_script:?}: {lowered:?}"
        );
    }

    let err = parse_script("trap - \"$-\"", ShellDialect::Sh)
        .expect_err("quoted `$-` signal operand must reject");
    assert!(err.message.contains("dynamic trap signal"), "{err}");
    let err = parse_script("trap - \"${-:-x}\"", ShellDialect::Sh)
        .expect_err("braced `$-` modifier signal operand must reject");
    assert!(err.message.contains("dynamic trap signal"), "{err}");

    let quoted_action = parse_script("trap \"$-\" EXIT", ShellDialect::Sh).unwrap();
    let (action, signals) = trap_parts(&quoted_action);
    assert!(
        matches!(action, TrapAction::Dynamic(_)),
        "quoted `$-` action must stay dynamic: {action:?}"
    );
    assert_eq!(signals, vec!["EXIT".to_string()]);
    let lowered = lower_to_intent(&quoted_action, ShellDialect::Sh);
    assert!(
        lowered.intents.iter().any(|intent| {
            intent.program == "trap"
                && matches!(
                    intent.primary_intent(),
                    Some(IntentKind::ArbitraryExec { .. })
                )
                && intent.has_unknown()
                && intent.variables_used.iter().any(|var| var == "-")
        }),
        "{lowered:?}"
    );
}

#[test]
fn noop_static_trap_handlers_parse_without_empty_acceptance_regression() {
    for (script, expected_signal) in [
        ("trap ' ' INT", "INT"),
        ("trap '\t\n' INT", "INT"),
        ("trap '# cleanup' EXIT", "EXIT"),
        ("trap '  # first\n# second' EXIT", "EXIT"),
        ("trap '\n\t # comment\n\n' INT", "INT"),
        ("trap $' \t' INT", "INT"),
    ] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        match action {
            TrapAction::Handler(handler) => {
                assert!(
                    handler.statements.is_empty(),
                    "{script:?}: no-op handler should have no statements"
                );
            }
            other => panic!("{script:?}: expected Handler no-op, got {other:?}"),
        }
        assert_eq!(signals, vec![expected_signal.to_string()], "{script:?}");
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        assert!(lowered.has_conditionals, "{script:?}");
        assert!(
            lowered.intents.is_empty(),
            "{script:?}: no-op handler should emit no command intents: {:?}",
            lowered.intents
        );
        round_trip(&program, ShellDialect::Sh);
    }

    // Explicit semicolon separators are not genuine no-op text, including
    // semicolon-only handlers with surrounding whitespace/comments and
    // leading/consecutive/trailing malformed separators around commands.
    for script in [
        "trap ';' EXIT",
        "trap ';;' EXIT",
        "trap ' ; ' EXIT",
        "trap '; ;' EXIT",
        "trap '; # comment' EXIT",
        "trap '; echo ok' EXIT",
        "trap 'echo ok; ;' EXIT",
        "trap 'echo ok;;' EXIT",
        "trap $'\\n;' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Sh)
            .expect_err("malformed semicolon-only trap handler must reject");
        assert!(
            !err.message.is_empty(),
            "{script:?}: malformed handler should report a diagnostic"
        );
    }

    // A single trailing semicolon after a command remains valid shell syntax.
    let trailing = parse_script("trap 'echo ok;' EXIT", ShellDialect::Sh)
        .expect("trailing semicolon after a handler command should parse");
    match trap_parts(&trailing).0 {
        TrapAction::Handler(handler) => assert!(!handler.statements.is_empty()),
        other => panic!("expected handler, got {other:?}"),
    }

    for script in ["trap '' INT", "trap \"\" INT", "trap $'' INT"] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(
            matches!(action, TrapAction::Ignore),
            "{script:?}: empty string action stays Ignore, got {action:?}"
        );
        assert_eq!(signals, vec!["INT".to_string()], "{script:?}");
    }

    for blank in ["", " ", "\t\n", "# comment", "  # comment\n"] {
        let err = parse_script(blank, ShellDialect::Sh)
            .expect_err("top-level empty/comment-only script must still reject");
        assert!(
            err.message.contains("empty shell script")
                || err.message.contains("no executable statements"),
            "{blank:?}: {err}"
        );
    }
}

#[test]
fn trap_prefix_assignments_are_policy_visible_for_all_actions() {
    let scripts = [
        "X=one trap 'echo cleanup' EXIT",
        "X=one trap ' ' EXIT",
        "X=one trap \"$CMD\" EXIT",
        "X=one trap - EXIT",
        "X=one trap '' EXIT",
        "X=one trap",
    ];
    let deny_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.effects.contains("env_mutation")
        };
    "#;
    let allow_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.effects.contains("env_mutation")
        };
    "#;
    let deny_engine = Abalone::new(ValidationSpec::from_policy(deny_policy)).unwrap();
    let allow_engine = Abalone::new(ValidationSpec::from_policy(allow_policy)).unwrap();

    for script in scripts {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let mut saw_env_key = false;
        let mut saw_env_mutation = false;
        for intent in &lowered.intents {
            let has_env_key = intent.env_keys.iter().any(|key| key == "X");
            let env_effects: Vec<&Vec<String>> = intent
                .effects
                .iter()
                .filter_map(|effect| match effect {
                    Effect::EnvMutation { keys } => Some(keys),
                    _ => None,
                })
                .collect();
            let has_env_mutation = env_effects.iter().any(|keys| keys.iter().any(|k| k == "X"));
            saw_env_key |= has_env_key;
            saw_env_mutation |= has_env_mutation;
            assert!(
                !intent.flags.iter().any(|arg| arg == "one"),
                "{script:?}: scalar assignment value leaked into flags: {intent:?}"
            );
            assert!(
                !intent.positional_args.iter().any(|arg| arg == "one"),
                "{script:?}: scalar assignment value leaked into positional args: {intent:?}"
            );
        }
        assert!(saw_env_key, "{script:?}: env_keys missing X: {lowered:?}");
        assert!(
            saw_env_mutation,
            "{script:?}: EnvMutation missing X: {lowered:?}"
        );

        let denied = deny_engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !denied.allowed,
            "{script:?}: env_mutation deny policy must deny"
        );
        assert!(denied
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));

        let allowed = allow_engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            allowed.allowed,
            "{script:?}: env_mutation allow policy must allow: {:?}",
            allowed.violations
        );
    }

    let multi_scripts = [
        "A=one B=two trap 'echo cleanup' EXIT",
        "A=one B=two trap ' ' EXIT",
        "A=one B=two trap \"$CMD\" EXIT",
        "A=one B=two trap - EXIT",
        "A=one B=two trap '' EXIT",
        "A=one B=two trap",
    ];
    for script in multi_scripts {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let mut saw_keys = false;
        let mut saw_mutation = false;
        for intent in &lowered.intents {
            let keys_match: Vec<&String> = intent
                .env_keys
                .iter()
                .filter(|key| key.as_str() == "A" || key.as_str() == "B")
                .collect();
            if keys_match.len() == 2 {
                saw_keys = true;
            }
            for effect in &intent.effects {
                if let Effect::EnvMutation { keys } = effect {
                    if keys.iter().any(|key| key == "A") && keys.iter().any(|key| key == "B") {
                        saw_mutation = true;
                    }
                }
            }
        }
        assert!(saw_keys, "{script:?}: both env keys missing: {lowered:?}");
        assert!(
            saw_mutation,
            "{script:?}: both EnvMutation keys missing: {lowered:?}"
        );
        assert!(
            !deny_engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script:?}: multi-assignment env_mutation deny policy must deny"
        );
        assert!(
            allow_engine
                .check(script, ShellDialect::Sh)
                .unwrap()
                .allowed,
            "{script:?}: multi-assignment env_mutation allow policy must allow"
        );
    }

    for script in [
        "X=$FOO trap 'echo cleanup' EXIT",
        "X=$FOO trap \"$CMD\" EXIT",
        "X=$FOO trap - EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Sh).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.env_keys.iter().any(|key| key == "X")
                    && intent.variables_used.iter().any(|var| var == "FOO")
                    && intent.effects.iter().any(|effect| {
                        matches!(
                            effect,
                            Effect::EnvMutation { keys } if keys.iter().any(|key| key == "X")
                        )
                    })
            }),
            "{script:?}: assignment variable evidence missing: {lowered:?}"
        );
    }

    let control_deny = deny_engine
        .check("trap 'echo cleanup' EXIT", ShellDialect::Sh)
        .unwrap();
    assert!(
        control_deny.allowed,
        "control without prefix assignment must satisfy `!env_mutation`: {:?}",
        control_deny.violations
    );
    let control_allow = allow_engine
        .check("trap 'echo cleanup' EXIT", ShellDialect::Sh)
        .unwrap();
    assert!(
        !control_allow.allowed,
        "control without prefix assignment must fail env_mutation allow policy"
    );
}

#[test]
fn trap_prefix_evidence_expansion_is_bounded_and_policy_visible() {
    // A large key and many handler commands must not multiply prefix keys
    // across every handler intent.
    let long_key = format!("K{}", "x".repeat(50_000));
    let handler: String = std::iter::repeat_n(":;", 20_000).collect();
    let script = format!("{long_key}=one trap '{handler}' EXIT");
    let program = parse_script(&script, ShellDialect::Sh).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Sh);
    assert_eq!(lowered.intents.len(), 20_000);
    let key_holders: Vec<usize> = lowered
        .intents
        .iter()
        .enumerate()
        .filter_map(|(index, intent)| {
            let in_keys = intent.env_keys.iter().any(|key| key == &long_key);
            let in_effects = intent.effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::EnvMutation { keys } if keys.iter().any(|key| key == &long_key)
                )
            });
            (in_keys || in_effects).then_some(index)
        })
        .collect();
    assert_eq!(
        key_holders,
        vec![0],
        "prefix evidence must attach to only one handler intent"
    );
    let retained_key_bytes: usize = lowered
        .intents
        .iter()
        .map(|intent| {
            let key_bytes: usize = intent
                .env_keys
                .iter()
                .filter(|key| *key == &long_key)
                .map(String::len)
                .sum();
            let effect_bytes: usize = intent
                .effects
                .iter()
                .map(|effect| match effect {
                    Effect::EnvMutation { keys } => keys
                        .iter()
                        .filter(|key| *key == &long_key)
                        .map(String::len)
                        .sum(),
                    _ => 0,
                })
                .sum();
            key_bytes + effect_bytes
        })
        .sum();
    assert_eq!(retained_key_bytes, long_key.len() * 2);
    assert!(lowered.intents.iter().all(|intent| intent
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { .. }))));

    // Cedar env_mutation policies still see the prefix assignment across a
    // multi-command handler (including the key-free inherited markers).
    let policy_script = format!("{long_key}=one trap ':; echo cleanup' EXIT");
    let deny_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.effects.contains("env_mutation")
        };
    "#;
    let allow_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.effects.contains("env_mutation")
        };
    "#;
    let deny_engine = Abalone::new(ValidationSpec::from_policy(deny_policy)).unwrap();
    let allow_engine = Abalone::new(ValidationSpec::from_policy(allow_policy)).unwrap();
    assert!(
        !deny_engine
            .check(&policy_script, ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        allow_engine
            .check(&policy_script, ShellDialect::Sh)
            .unwrap()
            .allowed,
        "allow env_mutation policy must see the prefix assignment"
    );

    // Many distinct prefix keys are merged once in order using hash-backed
    // membership, with duplicate keys deduplicated.
    let mut prefix = String::new();
    let mut expected_keys = Vec::new();
    for index in 0..5_000 {
        let key = format!("K{index}");
        prefix.push_str(&format!("{key}=value{index} "));
        expected_keys.push(key);
    }
    prefix.push_str("K0=again ");
    let many_script = format!("{prefix}trap ':; echo cleanup' EXIT");
    let many_program = parse_script(&many_script, ShellDialect::Sh).unwrap();
    let many_lowered = lower_to_intent(&many_program, ShellDialect::Sh);
    let first = &many_lowered.intents[0];
    assert_eq!(first.env_keys, expected_keys);
    let first_effect_keys = first
        .effects
        .iter()
        .find_map(|effect| match effect {
            Effect::EnvMutation { keys } => Some(keys),
            _ => None,
        })
        .expect("first handler intent must carry EnvMutation");
    assert_eq!(first_effect_keys, &expected_keys);
    let second = &many_lowered.intents[1];
    assert!(
        second.env_keys.is_empty(),
        "later handler intents must not clone prefix keys: {}",
        second.env_keys.len()
    );
    assert!(second
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { keys } if keys.is_empty())));

    // Over-budget evidence fails closed with a bounded Unknown reason and does
    // not retain the oversized key.
    let huge_key = format!("K{}", "y".repeat(600_000));
    let huge_script = format!("{huge_key}=one trap 'echo cleanup' EXIT");
    let huge_program = parse_script(&huge_script, ShellDialect::Sh).unwrap();
    let huge_lowered = lower_to_intent(&huge_program, ShellDialect::Sh);
    let echo = huge_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("echo handler intent must lower");
    assert!(echo.has_unknown(), "over-budget evidence must fail closed");
    assert!(echo.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("trap prefix assignment evidence")
    )));
    assert!(echo.env_keys.is_empty());
    assert!(echo
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { keys } if keys.is_empty())));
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

#[test]
fn trap_handler_separator_validation_respects_grammar_positions() {
    for script in [
        "trap 'echo if; echo cleanup' EXIT",
        "trap 'echo do;' EXIT",
        "trap 'echo then; echo elif; echo esac' EXIT",
        "trap 'case x in (x) echo ok;; esac' EXIT",
        "trap 'case x in x) ;; esac' EXIT",
        "trap 'f() { echo ok; }' EXIT",
        "trap 'f()\n{ echo ok; }' EXIT",
        "trap 'function f { echo ok; }' EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        assert!(
            matches!(trap_parts(&program).0, TrapAction::Handler(_)),
            "{script:?} should remain a static handler"
        );
        round_trip(&program, ShellDialect::Bash);
    }

    for script in [
        "trap 'case x in (x) ; echo ok;; esac' EXIT",
        "trap 'case x in x) ; echo ok;; esac' EXIT",
        "trap 'f(); { echo ok; }' EXIT",
        "trap 'f() ; ( echo ok )' EXIT",
        "trap 'function f(); { echo ok; }' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("explicit semicolon before required body/arm must reject");
        assert!(!err.message.is_empty(), "{script:?}");
    }
}

#[test]
fn trap_signal_validation_is_linear_and_error_spans_stay_accurate() {
    let script = format!("trap -{}", " 1".repeat(100_000));
    let program = parse_script(&script, ShellDialect::Sh)
        .expect("large valid trap signal operand list should parse within budget");
    let (action, signals) = trap_parts(&program);
    assert!(matches!(action, TrapAction::Reset));
    assert_eq!(signals.len(), 100_000);

    let bad_script = format!("trap -{} 65", " 1".repeat(100));
    let err = parse_script(&bad_script, ShellDialect::Sh)
        .expect_err("out-of-range trailing signal operand must still reject");
    let span = err.span.expect("validation error must carry a span");
    let expected_start = bad_script.rfind("65").unwrap();
    assert_eq!(span.start, expected_start);
    assert_eq!(span.end, expected_start + 2);
    assert_eq!(span.line, 1);
    assert_eq!(span.column, expected_start as u32 + 1);
}

#[test]
fn trap_listing_forms_consume_option_terminator() {
    for (script, expected) in [
        ("trap -p -- EXIT", vec!["EXIT".to_string()]),
        ("trap -p EXIT", vec!["EXIT".to_string()]),
        ("trap -p --", Vec::<String>::new()),
        ("trap -l -- EXIT", vec!["EXIT".to_string()]),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let (action, signals) = trap_parts(&program);
        assert!(matches!(action, TrapAction::List), "{script:?}");
        assert_eq!(signals, expected, "{script:?}");
    }

    for script in [
        "trap -p -- 65",
        "trap -p -- not_a_signal",
        "trap -p -- \"$SIG\"",
        "trap -l -- SIGRTMIN+31",
    ] {
        parse_script(script, ShellDialect::Bash)
            .expect_err("invalid listing signal operands must still reject");
    }
}

#[test]
fn trap_prefix_variable_presence_survives_evidence_overflow() {
    let huge_var = "A".repeat(524_289);
    for (script, expect_name) in [
        (format!("X=${{{huge_var}}}-$OK trap - EXIT"), Some("OK")),
        (format!("X=${{{huge_var}}} trap - EXIT"), None),
    ] {
        let program = parse_script(&script, ShellDialect::Sh).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        let trap = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap")
            .expect("reset trap with prefix assignment must emit a trap intent");
        assert!(
            trap.has_variable,
            "variable presence must survive overflow: {trap:?}"
        );
        if let Some(name) = expect_name {
            assert!(
                trap.variables_used.contains(&name.to_string()),
                "later bounded variable name must survive oversized evidence: {trap:?}"
            );
        } else {
            assert!(trap.variables_used.is_empty());
        }
        assert!(trap.has_unknown(), "overflow must still fail closed");

        let deny_policy = r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource) when {
                !context.has_variable
            };
        "#;
        let engine = Abalone::new(ValidationSpec::from_policy(deny_policy)).unwrap();
        let result = engine.check(&script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "Cedar has_variable policy must deny overflowing prefix evidence"
        );
        assert!(result
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));
        assert!(result
            .risk
            .factors
            .iter()
            .any(|factor| factor.category == "variable"));
    }
}

#[test]
fn trap_here_string_redirect_evidence_is_policy_visible() {
    let deny_variable = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_variable
        };
    "#;
    let allow_variable = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.has_variable
        };
    "#;
    let deny_command_sub = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_command_sub
        };
    "#;
    let deny_variable_engine = Abalone::new(ValidationSpec::from_policy(deny_variable)).unwrap();
    let allow_variable_engine = Abalone::new(ValidationSpec::from_policy(allow_variable)).unwrap();
    let deny_command_sub_engine =
        Abalone::new(ValidationSpec::from_policy(deny_command_sub)).unwrap();

    for (script, expect_program) in [
        ("trap 'echo cleanup' EXIT <<< \"$VALUE\"", Some("echo")),
        ("trap \"$CMD\" EXIT <<< \"$VALUE\"", Some("trap")),
        ("trap - EXIT <<< \"$VALUE\"", Some("trap")),
        ("trap ' ' EXIT <<< \"$VALUE\"", Some("trap")),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            !lowered
                .intents
                .iter()
                .any(|intent| intent.program == ":redirect"),
            "{script:?}: dynamic here-string must not invent a file-effect redirect intent"
        );
        let carrier = lowered
            .intents
            .iter()
            .find(|intent| Some(intent.program.as_str()) == expect_program)
            .unwrap_or_else(|| panic!("{script:?}: missing evidence carrier intent"));
        assert!(carrier.has_variable, "{script:?}: {carrier:?}");
        assert!(
            carrier.variables_used.iter().any(|name| name == "VALUE"),
            "{script:?}: {carrier:?}"
        );
        assert!(!carrier.has_command_sub, "{script:?}: {carrier:?}");
        assert!(
            !carrier
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::FileRead { .. } | Effect::FileWrite { .. })),
            "{script:?}: here-string must not invent file effects: {carrier:?}"
        );
        assert!(
            !carrier.intents.iter().any(|kind| matches!(
                kind,
                IntentKind::ReadFiles { .. } | IntentKind::WriteFiles { .. }
            )),
            "{script:?}: here-string must not invent file intents: {carrier:?}"
        );

        let denied = deny_variable_engine
            .check(script, ShellDialect::Bash)
            .unwrap();
        assert!(
            !denied.allowed,
            "{script:?}: has_variable deny policy must deny"
        );
        assert!(denied
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));
        assert!(denied
            .risk
            .factors
            .iter()
            .any(|factor| factor.category == "variable"));

        let allowed = allow_variable_engine
            .check(script, ShellDialect::Bash)
            .unwrap();
        if !script.starts_with("trap \"$CMD\"") && !script.starts_with("trap -") {
            assert!(
                allowed.allowed,
                "{script:?}: single has_variable carrier should satisfy allow policy: {:?}",
                allowed.violations
            );
        }
    }

    let command_sub_script = "trap 'echo cleanup' EXIT <<< \"$(printf x)\"";
    let program = parse_script(command_sub_script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.program == "printf"));
    assert!(
        !lowered
            .intents
            .iter()
            .any(|intent| intent.program == ":redirect"),
        "dynamic here-string must not invent a file-effect redirect intent"
    );
    let echo = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("handler echo intent must lower");
    assert!(
        echo.has_command_sub,
        "containing trap handler must retain command substitution: {echo:?}"
    );
    let denied = deny_command_sub_engine
        .check(command_sub_script, ShellDialect::Bash)
        .unwrap();
    assert!(!denied.allowed, "has_command_sub deny policy must deny");
    assert!(denied
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));
    assert!(denied
        .risk
        .factors
        .iter()
        .any(|factor| factor.category == "command_substitution"));

    let dynamic_command_sub_script = "trap \"$CMD\" EXIT <<< \"$(printf x)\"";
    let dynamic_program = parse_script(dynamic_command_sub_script, ShellDialect::Bash).unwrap();
    let dynamic_lowered = lower_to_intent(&dynamic_program, ShellDialect::Bash);
    let trap = dynamic_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("dynamic trap intent must lower");
    assert!(trap.has_command_sub, "{trap:?}");
    assert!(dynamic_lowered
        .intents
        .iter()
        .any(|intent| intent.program == "printf"));

    let static_literal_script = "trap 'echo cleanup' EXIT <<< \"literal\"";
    let literal_program = parse_script(static_literal_script, ShellDialect::Bash).unwrap();
    let literal_lowered = lower_to_intent(&literal_program, ShellDialect::Bash);
    let literal_echo = literal_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("handler echo intent must lower");
    assert!(!literal_echo.has_variable);
    assert!(!literal_echo.has_command_sub);
    assert!(!literal_lowered
        .intents
        .iter()
        .any(|intent| intent.program == ":redirect"));
    let allowed = deny_variable_engine
        .check(static_literal_script, ShellDialect::Bash)
        .unwrap();
    assert!(
        allowed.allowed,
        "static literal here-string must not gain variable evidence: {:?}",
        allowed.violations
    );
    assert!(!allowed
        .risk
        .factors
        .iter()
        .any(|factor| factor.category == "variable"));
}

#[test]
fn trap_redirect_records_reach_all_action_carriers_and_cedar() {
    let allow_here_string = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_redirect ||
            (context.has_redirect &&
             context.redirect_targets.contains("$VALUE") &&
             !context.has_write_redirect &&
             !context.has_file_write &&
             !context.has_file_delete)
        };
    "#;
    let deny_redirect = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_redirect
        };
    "#;
    let allow_engine = Abalone::new(ValidationSpec::from_policy(allow_here_string)).unwrap();
    let deny_engine = Abalone::new(ValidationSpec::from_policy(deny_redirect)).unwrap();

    for (script, expected_program) in [
        ("trap 'echo cleanup' EXIT <<< \"$VALUE\"", "echo"),
        ("trap 'echo one; echo two' EXIT <<< \"$VALUE\"", "echo"),
        ("trap ' ' EXIT <<< \"$VALUE\"", "trap"),
        ("trap \"$CMD\" EXIT <<< \"$VALUE\"", "trap"),
        ("trap - EXIT <<< \"$VALUE\"", "trap"),
        ("trap '' EXIT <<< \"$VALUE\"", "trap"),
        ("trap <<< \"$VALUE\"", "trap"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        round_trip(&program, ShellDialect::Bash);
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            !lowered
                .intents
                .iter()
                .any(|intent| intent.program == ":redirect"),
            "{script:?}: effect-free here-string must not invent a :redirect command"
        );
        let carriers: Vec<_> = lowered
            .intents
            .iter()
            .filter(|intent| intent.program == expected_program)
            .collect();
        assert!(
            !carriers.is_empty(),
            "{script:?}: missing carrier {expected_program}"
        );
        assert!(
            carriers[0]
                .variables_used
                .iter()
                .any(|name| name == "VALUE"),
            "{script:?}: first carrier must retain variable name: {:?}",
            carriers[0]
        );
        let mut carriers_with_redirects = 0;
        for (index, carrier) in carriers.iter().enumerate() {
            if carrier.redirects.is_empty() {
                assert!(index > 0, "{script:?}: first carrier lost redirects");
            } else {
                carriers_with_redirects += 1;
            }
            if index == 0 {
                assert!(
                    carrier.redirects.iter().any(|redirect| {
                        redirect.kind == RedirectKind::HereString
                            && redirect.target == "$VALUE"
                            && !redirect.is_write
                    }),
                    "{script:?}: first carrier lost here-string redirect metadata: {carrier:?}"
                );
            }
            assert!(carrier.has_variable, "{script:?}: {carrier:?}");
            assert!(!carrier.has_command_sub, "{script:?}: {carrier:?}");
            assert!(
                !carrier.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { .. } | Effect::FileWrite { .. }
                )),
                "{script:?}: here-string invented file effects: {carrier:?}"
            );
            assert!(
                !carrier.intents.iter().any(|kind| matches!(
                    kind,
                    IntentKind::ReadFiles { .. } | IntentKind::WriteFiles { .. }
                )),
                "{script:?}: here-string invented file intents: {carrier:?}"
            );
        }
        assert_eq!(
            carriers_with_redirects, 1,
            "{script:?}: redirect metadata must attach once"
        );
        let allowed = allow_engine.check(script, ShellDialect::Bash).unwrap();
        assert!(
            allowed.allowed,
            "{script:?}: Cedar redirect context missing: {:?}",
            allowed.violations
        );
        let denied = deny_engine.check(script, ShellDialect::Bash).unwrap();
        assert!(
            !denied.allowed,
            "{script:?}: !has_redirect policy must deny"
        );
        assert!(denied
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));
    }

    // Descriptor-only redirects retain metadata without file effects for every
    // trap action, including when the action has no command intent.
    let allow_descriptor = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_redirect ||
            (context.has_redirect &&
             context.redirect_targets.contains("1") &&
             !context.has_write_redirect &&
             !context.has_file_write)
        };
    "#;
    let allow_descriptor_engine =
        Abalone::new(ValidationSpec::from_policy(allow_descriptor)).unwrap();
    for (script, expected_program) in [
        ("trap 'echo cleanup' EXIT 2>&1", "echo"),
        ("trap ' ' EXIT 2>&1", "trap"),
        ("trap \"$CMD\" EXIT 2>&1", "trap"),
        ("trap - EXIT 2>&1", "trap"),
        ("trap '' EXIT 2>&1", "trap"),
        ("trap 2>&1", "trap"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let carriers: Vec<_> = lowered
            .intents
            .iter()
            .filter(|intent| intent.program == expected_program)
            .collect();
        assert!(!carriers.is_empty(), "{script:?}: missing carrier");
        let mut carriers_with_redirects = 0;
        for (index, carrier) in carriers.iter().enumerate() {
            if !carrier.redirects.is_empty() {
                carriers_with_redirects += 1;
            }
            if index == 0 {
                assert!(
                    carrier.redirects.iter().any(|redirect| {
                        redirect.kind == RedirectKind::DupOut
                            && redirect.fd == Some(2)
                            && redirect.target == "1"
                            && !redirect.is_write
                    }),
                    "{script:?}: first carrier lost descriptor redirect metadata: {carrier:?}"
                );
            }
            assert!(
                !carrier.variables_used.iter().any(|name| name == "1"),
                "{script:?}: descriptor target became variable evidence: {carrier:?}"
            );
            assert!(!carrier.has_file_write(), "{script:?}: {carrier:?}");
        }
        assert_eq!(
            carriers_with_redirects, 1,
            "{script:?}: descriptor redirect metadata must attach once"
        );
        let allowed = allow_descriptor_engine
            .check(script, ShellDialect::Bash)
            .unwrap();
        assert!(
            allowed.allowed,
            "{script:?}: Cedar descriptor redirect context missing: {:?}",
            allowed.violations
        );
    }

    // Here-document redirect metadata is retained too, including for reset.
    let allow_heredoc = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.has_redirect &&
            context.redirect_targets.contains("EOF") &&
            !context.has_write_redirect
        };
    "#;
    let allow_heredoc_engine = Abalone::new(ValidationSpec::from_policy(allow_heredoc)).unwrap();
    for (script, expected_program) in [
        ("trap 'echo cleanup' EXIT <<EOF\nbody\nEOF", "echo"),
        ("trap - EXIT <<EOF\nbody\nEOF", "trap"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let carrier = lowered
            .intents
            .iter()
            .find(|intent| intent.program == expected_program)
            .unwrap_or_else(|| panic!("{script:?}: missing carrier"));
        assert!(
            carrier.redirects.iter().any(|redirect| {
                redirect.kind == RedirectKind::HereDoc
                    && redirect.target == "EOF"
                    && !redirect.is_write
            }),
            "{script:?}: {carrier:?}"
        );
        let allowed = allow_heredoc_engine
            .check(script, ShellDialect::Bash)
            .unwrap();
        assert!(
            allowed.allowed,
            "{script:?}: Cedar heredoc redirect context missing: {:?}",
            allowed.violations
        );
    }

    // Static here-string targets still preserve redirect records without
    // inventing variable evidence or file effects.
    let deny_variable = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_variable
        };
    "#;
    let deny_variable_engine = Abalone::new(ValidationSpec::from_policy(deny_variable)).unwrap();
    for (script, expected_program) in [
        ("trap 'echo cleanup' EXIT <<< \"literal\"", "echo"),
        ("trap - EXIT <<< \"literal\"", "trap"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let carrier = lowered
            .intents
            .iter()
            .find(|intent| intent.program == expected_program)
            .unwrap_or_else(|| panic!("{script:?}: missing carrier"));
        assert!(
            carrier.redirects.iter().any(|redirect| {
                redirect.kind == RedirectKind::HereString
                    && redirect.target == "literal"
                    && !redirect.is_write
            }),
            "{script:?}: {carrier:?}"
        );
        assert!(!carrier.has_variable, "{script:?}: {carrier:?}");
        assert!(!carrier.has_file_write(), "{script:?}: {carrier:?}");
        let allowed = deny_variable_engine
            .check(script, ShellDialect::Bash)
            .unwrap();
        assert!(
            allowed.allowed,
            "{script:?}: static literal gained variable evidence: {:?}",
            allowed.violations
        );
    }
}

#[test]
fn trap_handler_strict_separators_propagate_into_substitutions() {
    for script in [
        "trap 'echo $(echo a && ; echo b)' EXIT",
        "trap 'echo $(echo a || ; echo b)' EXIT",
        "trap 'echo $(echo a | ; cat)' EXIT",
        "trap 'echo $(echo a\n; echo b)' EXIT",
        "trap 'echo `echo a && ; echo b`' EXIT",
        "trap 'echo \"$(echo a && ; echo b)\"' EXIT",
        "trap 'echo ${X:-$(echo a && ; echo b)}' EXIT",
        "trap 'echo $(trap \"echo a && ; echo b\" EXIT)' EXIT",
        "trap 'echo $(cat <<EOF\nbody\nEOF\necho a && ; echo b)' EXIT",
        "trap 'cat <(echo a && ; echo b)' EXIT",
        "trap '[[ -f <(echo a && ; echo b) ]]' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("malformed nested handler substitution must fail closed");
        assert!(!err.message.is_empty(), "{script:?}: {err}");
    }

    for script in [
        "trap 'echo $(echo a; echo b)' EXIT",
        "trap 'echo $(echo a && echo b)' EXIT",
        "trap 'echo $(echo a\necho b)' EXIT",
        "trap 'echo `echo a; echo b`' EXIT",
        "trap 'echo \"$(echo a; echo b)\"' EXIT",
        "trap 'echo ${X:-$(echo a; echo b)}' EXIT",
        "trap 'echo $(cat <<EOF\nbody\nEOF\necho b)' EXIT",
        "trap 'cat <(echo a; echo b)' EXIT",
        "trap '[[ -f <(echo a; echo b) ]]' EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        assert!(
            matches!(trap_parts(&program).0, TrapAction::Handler(_)),
            "{script:?} should remain a static handler"
        );
        round_trip(&program, ShellDialect::Bash);
    }

    // Normal (non-handler) parsing now applies the same fail-closed separator
    // rule through nested substitutions; valid forms remain accepted.
    for script in [
        "echo $(echo a && ; echo b)",
        "echo $(echo a || ; echo b)",
        "echo $(echo a | ; cat)",
        "echo $(echo a\n; echo b)",
        "echo `echo a && ; echo b`",
        "echo \"$(echo a && ; echo b)\"",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("malformed nested substitution must fail closed");
        assert!(!err.message.is_empty(), "{script:?}: {err}");
    }
    parse_script("echo $(echo a; echo b)", ShellDialect::Bash)
        .expect("valid nested substitutions must still parse");
    parse_script("echo $(echo a && echo b)", ShellDialect::Bash)
        .expect("valid nested lists must still parse");
}

#[test]
fn background_commands_accept_compound_terminators() {
    for (script, dialect, expected_args) in [
        (
            "trap '{ echo cleanup & }' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'if true; then echo cleanup & fi' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'for x in a; do echo cleanup & done' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'while true; do echo cleanup & done' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'until false; do echo cleanup & done' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'case x in x) echo cleanup & esac' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'select x in a; do echo cleanup & done' EXIT",
            ShellDialect::Bash,
            vec!["cleanup"],
        ),
        (
            "trap 'repeat 2 do echo cleanup & done' EXIT",
            ShellDialect::Zsh,
            vec!["cleanup"],
        ),
    ] {
        let program = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        assert!(
            matches!(trap_parts(&program).0, TrapAction::Handler(_)),
            "{script:?} should remain a static handler"
        );
        let lowered = lower_to_intent(&program, dialect);
        assert!(lowered.has_background, "{script:?}");
        let echo = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "echo")
            .unwrap_or_else(|| panic!("{script:?}: missing echo intent"));
        assert!(echo.in_background, "{script:?}: {echo:?}");
        assert_eq!(echo.positional_args, expected_args, "{script:?}");
        round_trip(&program, dialect);
    }

    // Direct (non-handler) parsing honors the same enclosing terminators.
    for (script, dialect) in [
        ("{ echo cleanup & }", ShellDialect::Bash),
        ("if true; then echo cleanup & fi", ShellDialect::Bash),
        ("for x in a; do echo cleanup & done", ShellDialect::Bash),
        ("while true; do echo cleanup & done", ShellDialect::Bash),
        ("case x in x) echo cleanup & esac", ShellDialect::Bash),
        ("repeat 2 do echo cleanup & done", ShellDialect::Zsh),
    ] {
        let program = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let lowered = lower_to_intent(&program, dialect);
        assert!(lowered.has_background, "{script:?}");
        let echo = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "echo")
            .unwrap_or_else(|| panic!("{script:?}: missing echo intent"));
        assert!(echo.in_background, "{script:?}: {echo:?}");
    }

    // Background commands followed by another command or explicit separators
    // remain accepted.
    for script in [
        "trap '{ echo cleanup & echo next; }' EXIT",
        "trap 'if true; then echo cleanup & echo next; fi' EXIT",
        "trap 'for x in a; do echo cleanup & echo next; done' EXIT",
        "trap 'case x in x) echo cleanup & echo next;; esac' EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(lowered.has_background, "{script:?}");
        let next = lowered
            .intents
            .iter()
            .find(|intent| {
                intent.program == "echo" && intent.positional_args == vec!["next".to_string()]
            })
            .unwrap_or_else(|| panic!("{script:?}: missing following echo intent"));
        assert!(next.in_background, "{script:?}: {next:?}");
    }
}

#[test]
fn compound_bodies_must_be_nonempty_but_case_arms_and_noops_may_be_empty() {
    for script in [
        "trap 'if true; then fi' EXIT",
        "trap 'if then echo ok; fi' EXIT",
        "trap 'if true; then echo ok; else fi' EXIT",
        "trap 'if true; then echo ok; elif then echo no; fi' EXIT",
        "trap '{ }' EXIT",
        "trap '( )' EXIT",
        "trap '{ \n }' EXIT",
        "trap 'for ((;;)); do done' EXIT",
        "trap 'for x in a; do done' EXIT",
        "trap 'for x; do done' EXIT",
        "trap 'while true; do done' EXIT",
        "trap 'until true; do done' EXIT",
        "trap 'select x in a; do done' EXIT",
        "trap 'f() { }' EXIT",
        "trap 'f() ( )' EXIT",
        "trap 'function f { }' EXIT",
        "trap 'coproc { }' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("empty required compound body must reject");
        assert!(!err.message.is_empty(), "{script:?}: {err}");
    }
    assert!(parse_script("trap 'repeat 2 do done' EXIT", ShellDialect::Zsh).is_err());

    for script in [
        "if true; then fi",
        "{ }",
        "( )",
        "for ((;;)); do done",
        "for x in a; do done",
        "while true; do done",
        "f() { }",
    ] {
        assert!(
            parse_script(script, ShellDialect::Bash).is_err(),
            "empty compound body must reject outside trap handlers too: {script:?}"
        );
    }

    for script in [
        "trap ' ' EXIT",
        "trap '# comment' EXIT",
        "trap '\n' EXIT",
        "trap 'if true; then :; fi' EXIT",
        "trap 'for x in; do echo ok; done' EXIT",
        "trap 'case x in x) ;; esac' EXIT",
        "trap 'case x in x) esac' EXIT",
        "trap 'case x in esac' EXIT",
        "trap 'f() { :; }' EXIT",
        "trap 'function f { :; }' EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        if script != "trap '# comment' EXIT" && script != "trap '\n' EXIT" {
            assert!(
                matches!(trap_parts(&program).0, TrapAction::Handler(_)),
                "{script:?} should remain a static handler"
            );
        }
        round_trip(&program, ShellDialect::Bash);
    }
    for script in [
        "if true; then :; fi",
        "while true; do :; done",
        "case x in x) ;; esac",
        "case x in x) esac",
        "f() { :; }",
    ] {
        parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
    }
}

#[test]
fn adjacent_statements_require_separators_before_terminators() {
    for script in [
        "trap '(echo first) echo second' EXIT",
        "trap '(echo first) (echo second)' EXIT",
        "trap '{ echo first; } echo second' EXIT",
        "trap 'if true; then echo first; fi echo second' EXIT",
        "trap 'for x in a; do echo first; done echo second' EXIT",
        "trap 'while true; do echo first; done echo second' EXIT",
        "trap 'case x in x) echo first;; esac echo second' EXIT",
        "trap '{ (echo first) echo second; }' EXIT",
        "trap 'if true; then (echo first) echo second; fi' EXIT",
        "trap 'for x in a; do (echo first) echo second; done' EXIT",
        "trap 'f() { echo first; } echo second' EXIT",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("adjacent statements without separator must reject");
        assert!(!err.message.is_empty(), "{script:?}: {err}");
    }
    for script in [
        "(echo first) echo second",
        "{ echo first; } echo second",
        "if true; then echo first; fi echo second",
        "for x in a; do echo first; done echo second",
        "while true; do echo first; done echo second",
        "case x in x) echo first;; esac echo second",
    ] {
        assert!(
            parse_script(script, ShellDialect::Bash).is_err(),
            "adjacent statements must reject outside trap handlers too: {script:?}"
        );
    }

    for script in [
        "trap '(echo first); echo second' EXIT",
        "trap '(echo first)\necho second' EXIT",
        "trap '{ echo first; }; echo second' EXIT",
        "trap 'if true; then echo first; fi; echo second' EXIT",
        "trap 'for x in a; do echo first; done\necho second' EXIT",
        "trap 'while true; do echo first; done; echo second' EXIT",
        "trap 'f() { echo first; }; echo second' EXIT",
        "trap '{ if true; then echo first; fi }' EXIT",
        "trap 'if true; then (echo first) fi' EXIT",
        "trap 'for x in a; do { echo first; } done' EXIT",
        "trap 'case x in x) (echo first) esac' EXIT",
        "trap '{ { echo first; } }' EXIT",
        "trap '(echo first; echo second)' EXIT",
        "trap '{ echo first; echo second; }' EXIT",
        "trap 'if true; then echo first; echo second; fi' EXIT",
        "trap 'for x in a; do echo first; echo second; done' EXIT",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        assert!(
            matches!(trap_parts(&program).0, TrapAction::Handler(_)),
            "{script:?} should remain a static handler"
        );
        round_trip(&program, ShellDialect::Bash);
    }
    for script in [
        "(echo first); echo second",
        "(echo first)\necho second",
        "if true; then echo first; fi; echo second",
        "for x in a; do echo first; done\necho second",
    ] {
        parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
    }
}

#[test]
fn redirect_only_commands_preserve_writes_without_program_execution() {
    fn assert_redirect_only_command(
        program: &IrProgram,
        expected_target: &str,
        expected_kind: RedirectKind,
        expected_fd: Option<u32>,
    ) {
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected command list, got {:?}", program.statements[0]);
        };
        let IrPipelineElement::Command(command) = &list.first.elements[0] else {
            panic!(
                "expected simple redirect command, got {:?}",
                list.first.elements[0]
            );
        };
        assert!(
            command.program.is_none(),
            "redirect-only command has no program"
        );
        assert!(command.args.is_empty(), "redirect-only command has no args");
        assert!(command.env_assignments.is_empty());
        assert_eq!(command.redirects.len(), 1);
        assert_eq!(command.redirects[0].kind, expected_kind);
        assert_eq!(command.redirects[0].fd, expected_fd);
        assert_eq!(command.redirects[0].target.display_text(), expected_target);
    }

    let deny_write = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_file_write
        };
    "#;
    let deny_unknown = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_unknown
        };
    "#;
    let deny_write_engine = Abalone::new(ValidationSpec::from_policy(deny_write)).unwrap();
    let deny_unknown_engine = Abalone::new(ValidationSpec::from_policy(deny_unknown)).unwrap();

    let cases = [
        (
            "trap '>cleanup.log' EXIT",
            "cleanup.log",
            false,
            None,
            RedirectKind::StdoutTruncate,
            false,
        ),
        (
            ">cleanup.log",
            "cleanup.log",
            false,
            None,
            RedirectKind::StdoutTruncate,
            false,
        ),
        (
            "trap '>>log' EXIT",
            "log",
            true,
            None,
            RedirectKind::StdoutAppend,
            false,
        ),
        (
            ">>log",
            "log",
            true,
            None,
            RedirectKind::StdoutAppend,
            false,
        ),
        (
            "trap '2>/dev/null' EXIT",
            "/dev/null",
            false,
            Some(2),
            RedirectKind::StdoutTruncate,
            false,
        ),
        (
            "2>/dev/null",
            "/dev/null",
            false,
            Some(2),
            RedirectKind::StdoutTruncate,
            false,
        ),
        (
            "trap '>\"$DYNAMIC\"' EXIT",
            "$DYNAMIC",
            false,
            None,
            RedirectKind::StdoutTruncate,
            true,
        ),
        (
            ">\"$DYNAMIC\"",
            "$DYNAMIC",
            false,
            None,
            RedirectKind::StdoutTruncate,
            true,
        ),
    ];

    for (script, target, expected_append, expected_fd, expected_kind, expect_dynamic) in cases {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("{script:?} should parse: {err}"));
        if script.starts_with("trap ") {
            let (action, signals) = trap_parts(&program);
            assert_eq!(signals, vec!["EXIT".to_string()], "{script:?}");
            match action {
                TrapAction::Handler(handler) => {
                    assert_redirect_only_command(&handler, target, expected_kind, expected_fd)
                }
                other => panic!("{script:?}: expected Handler, got {other:?}"),
            }
        } else {
            assert_redirect_only_command(&program, target, expected_kind, expected_fd);
        }
        round_trip(&program, ShellDialect::Bash);

        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| panic!("{script:?}: missing synthetic :redirect intent"));
        assert_eq!(
            redirect_intent.primary_intent_name(),
            "write_files",
            "{script:?}"
        );
        assert!(
            redirect_intent.intents.iter().any(|kind| matches!(
                kind,
                IntentKind::WriteFiles { targets, append }
                    if targets == &vec![target.to_string()] && *append == expected_append
            )),
            "{script:?}: {:?}",
            redirect_intent.intents
        );
        assert!(
            redirect_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append }
                    if paths == &vec![target.to_string()] && *append == expected_append
            )),
            "{script:?}: {:?}",
            redirect_intent.effects
        );
        assert!(
            !redirect_intent.intents.iter().any(|kind| matches!(
                kind,
                IntentKind::ExternalCommand
                    | IntentKind::ArbitraryExec { .. }
                    | IntentKind::PrivilegeEscalation
            )),
            "{script:?}: redirect-only command invented execution: {:?}",
            redirect_intent.intents
        );
        assert!(
            !redirect_intent
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script:?}: redirect-only command invented program execution: {:?}",
            redirect_intent.effects
        );
        assert_eq!(redirect_intent.has_variable, expect_dynamic, "{script:?}");
        assert_eq!(redirect_intent.has_unknown(), expect_dynamic, "{script:?}");
        if expect_dynamic {
            assert!(redirect_intent
                .variables_used
                .iter()
                .any(|name| name == "DYNAMIC"));
            assert!(redirect_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("unresolved file target")
            )));
        }
        assert!(redirect_intent
            .redirects
            .iter()
            .any(|redirect| redirect.kind == expected_kind
                && redirect.target == target
                && redirect.fd == expected_fd
                && redirect.is_write));

        let denied = deny_write_engine.check(script, ShellDialect::Bash).unwrap();
        assert!(!denied.allowed, "{script:?}: has_file_write deny must deny");
        assert!(denied
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_deny"));
        if expect_dynamic {
            let unknown_denied = deny_unknown_engine
                .check(script, ShellDialect::Bash)
                .unwrap();
            assert!(
                !unknown_denied.allowed,
                "{script:?}: dynamic redirect target must expose Unknown"
            );
            assert!(unknown_denied
                .violations
                .iter()
                .any(|violation| violation.rule == "cedar_deny"));
        } else {
            let unknown_allowed = deny_unknown_engine
                .check(script, ShellDialect::Bash)
                .unwrap();
            assert!(
                unknown_allowed.allowed,
                "{script:?}: static redirect target must not be Unknown: {:?}",
                unknown_allowed.violations
            );
        }

        let allow = format!(
            r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource) when {{
                context.has_redirect &&
                context.has_file_write &&
                context.redirect_targets.contains("{target}")
            }};
            "#
        );
        let allow_engine = Abalone::new(ValidationSpec::from_policy(&allow)).unwrap();
        let allowed = allow_engine.check(script, ShellDialect::Bash).unwrap();
        assert!(
            allowed.allowed,
            "{script:?}: Cedar write redirect context missing: {:?}",
            allowed.violations
        );
    }

    // Descriptor-only command-less redirects keep a non-executing synthetic
    // marker and redirect metadata without inventing file effects.
    let program = parse_script("2>&1", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let redirect_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("descriptor-only redirect should still produce :redirect");
    assert!(redirect_intent
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::DupOut
            && redirect.fd == Some(2)
            && redirect.target == "1"
            && !redirect.is_write));
    assert!(redirect_intent
        .intents
        .iter()
        .all(|kind| matches!(kind, IntentKind::ControlFlowCheck)));
    assert!(!redirect_intent.has_file_write());
    assert!(!redirect_intent
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::ProcessExec { .. })));
}

#[test]
fn trap_mixed_effect_free_and_write_redirects_preserve_echo_metadata() {
    let mixed_script = "trap 'echo cleanup' EXIT <<< \"$VALUE\" >out";
    let mixed_program = parse_script(mixed_script, ShellDialect::Bash).unwrap();
    let mixed = lower_to_intent(&mixed_program, ShellDialect::Bash);
    let echo = mixed
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("mixed trap handler echo intent");
    assert!(echo.has_variable, "{echo:?}");
    assert!(
        echo.variables_used.contains(&"VALUE".to_string()),
        "{echo:?}"
    );
    assert!(
        echo.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString
                && redirect.target == "$VALUE"
                && !redirect.is_write
        }),
        "effect-free here-string metadata lost: {echo:?}"
    );
    assert!(
        echo.redirects.iter().all(|redirect| !redirect.is_write),
        "write redirect should stay on the synthetic redirect intent: {echo:?}"
    );
    assert!(!echo.has_file_write(), "{echo:?}");

    let only_here_script = "trap 'echo cleanup' EXIT <<< \"$VALUE\"";
    let only_here_program = parse_script(only_here_script, ShellDialect::Bash).unwrap();
    let only_here = lower_to_intent(&only_here_program, ShellDialect::Bash);
    let only_here_echo = only_here
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("here-string only trap handler echo intent");
    assert_eq!(
        echo.redirects, only_here_echo.redirects,
        "mixed write redirect must not change echo redirect metadata"
    );
    assert_eq!(
        echo.variables_used, only_here_echo.variables_used,
        "mixed write redirect must not change echo variable evidence"
    );
    assert_eq!(
        echo.has_variable, only_here_echo.has_variable,
        "mixed write redirect must not change echo variable presence"
    );

    let redirect_intent = mixed
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("mixed trap write redirect must emit a separate synthetic intent");
    assert!(redirect_intent.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, append }
            if !append && paths == &vec!["out".to_string()]
    )));
    assert!(redirect_intent.redirects.iter().any(|redirect| {
        redirect.kind == RedirectKind::StdoutTruncate
            && redirect.target == "out"
            && redirect.is_write
    }));
    assert!(
        redirect_intent
            .redirects
            .iter()
            .all(|redirect| redirect.kind != RedirectKind::HereString),
        "effect-free redirect should attach to the action carrier, not duplicate"
    );

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            (context.program == "echo" &&
             context.has_redirect &&
             context.redirect_targets.contains("$VALUE") &&
             context.variables.contains("VALUE") &&
             context.has_variable &&
             !context.has_write_redirect &&
             !context.has_file_write)
            ||
            (context.program == ":redirect" &&
             context.has_redirect &&
             context.has_write_redirect &&
             context.redirect_targets.contains("out") &&
             context.has_file_write)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let evaluation = engine.evaluate(mixed_script, ShellDialect::Bash).unwrap();
    assert!(
        evaluation.allowed,
        "echo Cedar redirect/variable context inconsistent: {:?}",
        evaluation
            .commands
            .iter()
            .filter_map(|command| command.violation.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn trap_redirect_evidence_is_bounded_for_large_handlers() {
    let large_literal = "x".repeat(50_000);
    let handler = ":; ".repeat(20_000);
    let script = format!("trap '{handler}' EXIT <<< \"$VALUE\" <<< \"{large_literal}\"");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("large trap handler with here-strings should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    assert!(
        lowered.intents.len() >= 20_000,
        "handler commands should lower individually: {}",
        lowered.intents.len()
    );
    let carriers: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| !intent.redirects.is_empty())
        .collect();
    assert_eq!(
        carriers.len(),
        1,
        "redirect evidence must attach once, not per handler command"
    );
    assert_eq!(carriers[0].redirects.len(), 2);
    let total_redirect_target_bytes: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert_eq!(
        total_redirect_target_bytes,
        "$VALUE".len() + large_literal.len(),
        "aggregate copied redirect target bytes must stay proportional to the script"
    );
    for intent in lowered.intents.iter().skip(1) {
        assert!(
            intent.redirects.is_empty(),
            "later handler intent cloned redirect target: {intent:?}"
        );
    }

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_redirect && context.redirect_targets.contains("$VALUE")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine
        .check(&script, ShellDialect::Bash)
        .expect("large bounded trap policy check must complete");
    assert!(
        !result.allowed,
        "Cedar must still observe trap redirect_targets on the bounded carrier"
    );
    assert!(result
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));
}

#[test]
fn trap_redirect_evidence_overflow_fails_closed_with_bounded_records() {
    let huge_target = "x".repeat(524_289);
    let script = format!("trap 'echo cleanup' EXIT 2>&1 <<< \"{huge_target}\"");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("oversized trap redirect target should parse within parser budget");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let echo = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("trap handler echo intent");
    assert!(
        echo.has_unknown(),
        "oversized redirect evidence must fail closed: {echo:?}"
    );
    assert!(echo.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("redirect evidence")
    )));
    assert_eq!(
        echo.redirects.len(),
        1,
        "overflowing later redirect target must be truncated: {:?}",
        echo.redirects
    );
    assert_eq!(echo.redirects[0].kind, RedirectKind::DupOut);
    assert_eq!(echo.redirects[0].target, "1");
    let total_redirect_target_bytes: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        total_redirect_target_bytes < 1024,
        "overflowed redirect target must not be retained: {total_redirect_target_bytes}"
    );
}

#[test]
fn mixed_redirect_overflow_preserves_effectful_evidence_and_cedar_write_denial() {
    let huge = "x".repeat(524_289);
    let scripts = [
        format!("{{ echo ok; }} 2>&1 <<< \"{huge}\" >out"),
        format!("trap 'echo ok' EXIT 2>&1 <<< \"{huge}\" >out"),
    ];
    for script in scripts {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("mixed huge redirects should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            lowered
                .intents
                .iter()
                .any(|intent| intent.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileWrite { paths, append }
                        if !append && paths == &vec!["out".to_string()]
                ))),
            "effectful write redirect must survive metadata overflow: {:?}",
            lowered.intents
        );
        assert!(
            lowered.intents.iter().any(|intent| intent.has_unknown()
                && intent.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("redirect evidence")
                ))),
            "metadata overflow must surface Unknown on a policy-visible intent: {:?}",
            lowered.intents
        );
        let total_redirect_target_bytes: usize = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .map(|redirect| redirect.target.len())
            .sum();
        assert!(
            total_redirect_target_bytes < 1024,
            "overflowed redirect metadata must remain bounded: {total_redirect_target_bytes}"
        );

        let write_policy = r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.has_file_write || context.has_write_redirect
            };
        "#;
        let write_engine = Abalone::new(ValidationSpec::from_policy(write_policy)).unwrap();
        let denied = write_engine.check(&script, ShellDialect::Bash).unwrap();
        assert!(
            !denied.allowed,
            "Cedar must catch file write when redirect metadata overflows: {:?}",
            denied.violations
        );

        let unknown_policy = r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.has_unknown
            };
        "#;
        let unknown_engine = Abalone::new(ValidationSpec::from_policy(unknown_policy)).unwrap();
        let unknown_denied = unknown_engine.check(&script, ShellDialect::Bash).unwrap();
        assert!(
            !unknown_denied.allowed,
            "Cedar must observe Unknown from truncated redirect metadata: {:?}",
            unknown_denied.violations
        );
    }
}

#[test]
fn oversized_redirect_targets_use_bounded_unresolved_evidence() {
    let huge = "x".repeat(1_100_000);
    let first_script = format!("trap - EXIT <<< \"{huge}\"");
    let first_program = parse_script(&first_script, ShellDialect::Bash)
        .expect("oversized first redirect target should parse");
    let first_lowered = lower_to_intent(&first_program, ShellDialect::Bash);
    let trap = first_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("reset trap with huge redirect must emit a trap intent");
    assert_eq!(trap.redirects.len(), 1, "{trap:?}");
    assert_eq!(trap.redirects[0].kind, RedirectKind::HereString);
    assert!(!trap.redirects[0].is_write);
    assert!(
        trap.redirects[0].target.len() < 1024,
        "oversized first target must be bounded: {}",
        trap.redirects[0].target.len()
    );
    assert!(trap.has_unknown(), "{trap:?}");
    assert!(trap.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("redirect evidence")
    )));
    let first_retained: usize = first_lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        first_retained < 1024,
        "oversized first target must not be retained: {first_retained}"
    );

    let large = "y".repeat(600_000);
    let all_script = format!("trap 'echo cleanup' EXIT > \"{large}\" <<< \"{large}\"");
    let all_program = parse_script(&all_script, ShellDialect::Bash)
        .expect("all-huge redirect targets should parse");
    let all_lowered = lower_to_intent(&all_program, ShellDialect::Bash);
    let echo = all_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("trap handler echo intent");
    let redirect_intent = all_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("huge effectful trap redirect must emit a synthetic intent");
    assert!(
        echo.redirects
            .iter()
            .any(|redirect| redirect.kind == RedirectKind::HereString
                && !redirect.is_write
                && redirect.target.len() < 1024),
        "oversized here-string must stay bounded: {:?}",
        echo.redirects
    );
    assert!(
        redirect_intent
            .redirects
            .iter()
            .any(|redirect| redirect.kind == RedirectKind::StdoutTruncate
                && redirect.is_write
                && redirect.target.len() < 1024),
        "oversized write redirect must stay bounded: {:?}",
        redirect_intent.redirects
    );
    assert!(echo.has_unknown(), "{echo:?}");
    assert!(redirect_intent.has_unknown(), "{redirect_intent:?}");
    let all_retained: usize = all_lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        all_retained < 1024,
        "all-huge redirect targets must stay bounded: {all_retained}"
    );

    let write_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_file_write || context.has_write_redirect
        };
    "#;
    let write_engine = Abalone::new(ValidationSpec::from_policy(write_policy)).unwrap();
    let denied = write_engine
        .check(&all_script, ShellDialect::Bash)
        .expect("bounded huge redirect policy check must complete");
    assert!(
        !denied.allowed,
        "Cedar must see effectful huge redirects through bounded evidence: {:?}",
        denied.violations
    );
}

#[test]
fn redirect_variable_evidence_is_bounded_with_flags_and_cedar() {
    let huge_name = "A".repeat(524_289);
    let script = format!("trap - EXIT <<< \"${{X:-${huge_name}}}-$(printf hi)\"");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("huge redirect variable evidence should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    assert!(
        lowered
            .intents
            .iter()
            .any(|intent| intent.program == "printf"),
        "nested substitution must still lower"
    );
    let trap = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("reset trap with redirect variable evidence must lower");
    assert!(
        trap.has_variable,
        "variable presence must survive overflow: {trap:?}"
    );
    assert!(
        trap.variables_used.iter().any(|name| name == "X"),
        "bounded variable name must survive oversized sibling evidence: {trap:?}"
    );
    assert!(trap.variables_used.iter().all(|name| name.len() < 1024));
    assert!(
        trap.has_command_sub,
        "substitution flag must survive variable overflow: {trap:?}"
    );
    assert!(
        trap.has_unknown(),
        "variable evidence overflow must fail closed: {trap:?}"
    );
    assert!(trap.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("redirect evidence")
    )));
    let total_variable_bytes: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.variables_used.iter())
        .map(String::len)
        .sum();
    assert!(
        total_variable_bytes < 1024,
        "redirect variable evidence must stay bounded: {total_variable_bytes}"
    );

    let variable_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "trap" &&
            (!context.has_variable || !context.variables.contains("X"))
        };
    "#;
    let variable_engine = Abalone::new(ValidationSpec::from_policy(variable_policy)).unwrap();
    let result = variable_engine
        .check(&script, ShellDialect::Bash)
        .expect("bounded variable policy check must complete");
    assert!(
        result.allowed,
        "Cedar must observe bounded trap variable evidence: {:?}",
        result.violations
    );
    assert!(
        result
            .risk
            .factors
            .iter()
            .any(|factor| factor.category == "variable"),
        "risk scoring must include variable evidence: {:?}",
        result.risk
    );

    let unknown_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_unknown
        };
    "#;
    let unknown_engine = Abalone::new(ValidationSpec::from_policy(unknown_policy)).unwrap();
    assert!(
        !unknown_engine
            .check(&script, ShellDialect::Bash)
            .unwrap()
            .allowed
    );
}

#[test]
fn dynamic_trap_redirect_evidence_attaches_to_trap_intent() {
    let script = "trap \"$(printf cleanup)\" EXIT <<< \"$VALUE\"";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let printf = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "printf")
        .expect("nested dynamic trap substitution must lower");
    assert!(
        printf.redirects.is_empty(),
        "nested substitution must not receive trap redirects: {printf:?}"
    );
    assert!(!printf.has_variable, "{printf:?}");
    assert!(printf.variables_used.is_empty(), "{printf:?}");
    let trap = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("dynamic trap intent must lower");
    assert!(
        trap.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString
                && redirect.target == "$VALUE"
                && !redirect.is_write
        }),
        "dynamic trap intent must carry here-string redirect metadata: {trap:?}"
    );
    assert!(
        trap.variables_used.iter().any(|name| name == "VALUE"),
        "dynamic trap intent must carry redirect variable evidence: {trap:?}"
    );
    assert!(trap.has_variable, "{trap:?}");
    assert!(trap.has_command_sub, "{trap:?}");

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "trap" &&
            context.has_redirect &&
            context.redirect_targets.contains("$VALUE")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine
        .check(script, ShellDialect::Bash)
        .expect("dynamic trap redirect policy check must complete");
    assert!(
        !result.allowed,
        "Cedar must see redirects on the dynamic trap intent: {:?}",
        result.violations
    );
    assert!(result
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));
}

#[test]
fn synthetic_redirect_actions_do_not_claim_program_execution() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    let eval = engine.evaluate("2>&1", ShellDialect::Bash).unwrap();
    assert_eq!(eval.commands.len(), 1);
    assert_eq!(eval.commands[0].program, ":redirect");
    assert_eq!(
        eval.commands[0].actions,
        vec!["apply redirects: 2>&1".to_string()]
    );
    assert_eq!(
        eval.all_actions,
        vec![":redirect: apply redirects: 2>&1".to_string()]
    );
    assert!(!eval.all_actions.join(" ").contains("run `:redirect`"));

    let here_string = engine.evaluate("<<< literal", ShellDialect::Bash).unwrap();
    assert_eq!(
        here_string.commands[0].actions,
        vec!["apply redirects: <<< <here-string payload omitted>".to_string()]
    );
    assert!(here_string.commands[0].effects.is_empty());
    assert!(!here_string
        .all_actions
        .join(" ")
        .contains("run `:redirect`"));

    let compound = engine
        .evaluate("{ echo ok; } > out", ShellDialect::Bash)
        .unwrap();
    let synthetic = compound
        .commands
        .iter()
        .find(|command| command.program == ":redirect")
        .expect("compound write redirect should lower");
    assert_eq!(synthetic.actions, vec!["write file(s): out".to_string()]);
    assert!(!compound.all_actions.join(" ").contains("run `:redirect`"));

    let lowered = lower_to_intent(
        &parse_script(":redirect", ShellDialect::Bash).unwrap(),
        ShellDialect::Bash,
    );
    assert_eq!(lowered.intents.len(), 1);
    assert_eq!(
        lowered.intents[0].family,
        abalone::CoreutilFamily::External,
        "literal :redirect executable must stay external"
    );
    assert!(lowered.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ExternalCommand)));
    assert_eq!(
        lowered.intents[0].describe_actions(),
        vec![
            "unknown/unsupported analysis: command `:redirect` is not fully modeled by the catalog"
                .to_string()
        ]
    );
    let literal = engine.evaluate(":redirect", ShellDialect::Bash).unwrap();
    assert_eq!(
        literal.all_actions,
        vec![format!(
            ":redirect: {}",
            lowered.intents[0].describe_actions()[0]
        )]
    );
    assert!(!literal.all_actions.join(" ").contains("apply redirects"));
}

#[test]
fn compound_redirect_metadata_budget_preserves_known_effectful_targets() {
    let saturating = "x".repeat(524_288);
    let script = format!("{{ echo ok; }} <<< \"{saturating}\" >out");
    let program = parse_script(&script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let redirect_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("compound redirects must emit a synthetic :redirect intent");
    assert!(
        redirect_intent.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString
                && !redirect.is_write
                && redirect.target.len() == saturating.len()
        }),
        "fitted here-string metadata must be retained"
    );
    assert!(
        redirect_intent.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::StdoutTruncate
                && redirect.is_write
                && redirect.target == "out"
        }),
        "known write target must survive saturating metadata: {:?}",
        redirect_intent.redirects
    );
    assert!(
        redirect_intent
            .affected_paths()
            .iter()
            .any(|path| path == "out"),
        "known write path must remain visible: {:?}",
        redirect_intent.effects
    );
    assert!(
        !redirect_intent.has_unknown(),
        "fitted metadata and write must not fail closed: {redirect_intent:?}"
    );
    assert!(redirect_intent.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
    )));

    let path_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_redirect || context.affected_paths.contains("out")
        };
    "#;
    let path_engine = Abalone::new(ValidationSpec::from_policy(path_policy)).unwrap();
    let allowed = path_engine.check(&script, ShellDialect::Bash).unwrap();
    assert!(
        allowed.allowed,
        "Cedar must observe known out path beside fitted here-string metadata: {:?}",
        allowed.violations
    );

    let multiple = format!("{{ echo ok; }} <<< \"{saturating}\" >a >>b <in");
    let multiple_program = parse_script(&multiple, ShellDialect::Bash).unwrap();
    let multiple_lowered = lower_to_intent(&multiple_program, ShellDialect::Bash);
    let multiple_redirect = multiple_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("multi redirect compound must lower");
    let write_targets: Vec<&str> = multiple_redirect
        .redirects
        .iter()
        .filter(|redirect| redirect.is_write)
        .map(|redirect| redirect.target.as_str())
        .collect();
    assert_eq!(write_targets, vec!["a", "b"]);
    assert!(multiple_redirect
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::Stdin && redirect.target == "in"));
    assert!(!multiple_redirect.has_unknown());
    let paths = multiple_redirect.affected_paths();
    for expected in ["a", "b", "in"] {
        assert!(
            paths.iter().any(|path| path == expected),
            "known path {expected} missing: {paths:?}"
        );
    }

    let huge_target = "z".repeat(524_289);
    let oversized = format!("{{ echo ok; }} <<< \"literal\" > \"{huge_target}\"");
    let oversized_program = parse_script(&oversized, ShellDialect::Bash).unwrap();
    let oversized_lowered = lower_to_intent(&oversized_program, ShellDialect::Bash);
    let oversized_redirect = oversized_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("oversized effectful redirect compound must lower");
    assert!(oversized_redirect.has_unknown());
    assert!(oversized_redirect.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("redirect evidence")
    )));
    assert!(oversized_redirect.redirects.iter().any(|redirect| {
        redirect.kind == RedirectKind::HereString
            && !redirect.is_write
            && redirect.target == "literal"
    }));
    assert!(oversized_redirect.redirects.iter().any(|redirect| {
        redirect.kind == RedirectKind::StdoutTruncate
            && redirect.is_write
            && redirect.target.len() < 1024
            && redirect.target != huge_target
    }));
    assert!(oversized_redirect.has_file_write());
    let retained: usize = oversized_redirect
        .redirects
        .iter()
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        retained < 1024,
        "oversized effectful target must stay bounded: {retained}"
    );
}

#[test]
fn discarded_compound_redirect_metadata_does_not_consume_synthesis_budget() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");

    let mut script = String::new();
    for _ in 0..8 {
        script.push_str(&format!("{{ :; }} <<< \"{wide}\"; "));
    }
    script.push_str("{ :; } >out");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("eight discarded metadata compounds plus a write should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let redirect_intents: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| intent.program == ":redirect")
        .collect();
    assert_eq!(
        redirect_intents.len(),
        1,
        "only the known write compound should retain redirect evidence"
    );
    let redirect_intent = redirect_intents[0];
    assert!(
        redirect_intent.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::StdoutTruncate
                && redirect.is_write
                && redirect.target == "out"
        }),
        "known write target must survive discarded metadata: {:?}",
        redirect_intent.redirects
    );
    assert!(
        redirect_intent
            .affected_paths()
            .iter()
            .any(|path| path == "out"),
        "known write path must remain visible: {:?}",
        redirect_intent.effects
    );
    assert!(
        !redirect_intent.has_unknown(),
        "discarded metadata must not exhaust the synthesis budget: {redirect_intent:?}"
    );
    let total_redirect_target_bytes: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        total_redirect_target_bytes < 1024,
        "discarded metadata must not be retained: {total_redirect_target_bytes}"
    );

    let path_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_redirect || context.affected_paths.contains("out")
        };
    "#;
    let path_engine = Abalone::new(ValidationSpec::from_policy(path_policy)).unwrap();
    let allowed = path_engine.check(&script, ShellDialect::Bash).unwrap();
    assert!(
        allowed.allowed,
        "Cedar must observe known out path after discarded metadata: {:?}",
        allowed.violations
    );

    // Mixed metadata/effectful compounds retain every known write target in
    // either redirect order while keeping retained metadata bounded.
    let mut mixed_script = String::new();
    for index in 0..8 {
        if index % 2 == 0 {
            mixed_script.push_str(&format!("{{ :; }} <<< \"{wide}\" >out{index}; "));
        } else {
            mixed_script.push_str(&format!("{{ :; }} >out{index} <<< \"{wide}\"; "));
        }
    }
    let mixed_program = parse_script(&mixed_script, ShellDialect::Bash)
        .expect("mixed metadata and write compounds should parse");
    let mixed_lowered = lower_to_intent(&mixed_program, ShellDialect::Bash);
    let mixed_redirects: Vec<_> = mixed_lowered
        .intents
        .iter()
        .filter(|intent| intent.program == ":redirect")
        .collect();
    assert_eq!(mixed_redirects.len(), 8);
    let paths: Vec<String> = mixed_redirects
        .iter()
        .flat_map(|intent| intent.affected_paths())
        .collect();
    for index in 0..8 {
        let expected = format!("out{index}");
        assert!(
            paths.iter().any(|path| path == &expected),
            "known write {expected} lost beside metadata: {paths:?}"
        );
    }
    assert!(
        mixed_lowered
            .intents
            .iter()
            .any(|intent| intent.has_unknown()),
        "metadata overflow after budget exhaustion must fail closed"
    );
    let mixed_retained: usize = mixed_lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        mixed_retained < 4 * 1024 * 1024,
        "retained mixed metadata must stay bounded: {mixed_retained}"
    );

    // Oversized metadata-only compound overflows into a retained synthetic
    // carrier; it must stay bounded, charged, and fail closed.
    let oversized_wide = "😀".repeat(131_073);
    let oversized_script = format!("{{ :; }} <<< \"{oversized_wide}\"");
    let oversized_program = parse_script(&oversized_script, ShellDialect::Bash)
        .expect("oversized retained metadata compound should parse");
    let oversized_lowered = lower_to_intent(&oversized_program, ShellDialect::Bash);
    let oversized_redirect = oversized_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("overflowed metadata compound must retain a synthetic carrier");
    assert!(oversized_redirect.has_unknown(), "{oversized_redirect:?}");
    assert!(oversized_redirect.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("redirect evidence")
    )));
    assert_eq!(oversized_redirect.redirects.len(), 1);
    assert!(oversized_redirect.redirects[0].target.contains("truncated"));
    let oversized_retained: usize = oversized_lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        oversized_retained < 1024,
        "oversized retained metadata must stay bounded: {oversized_retained}"
    );

    // Oversized metadata beside a known write keeps the known write target.
    let oversized_mixed_script = format!("{{ :; }} <<< \"{oversized_wide}\" >out");
    let oversized_mixed_program = parse_script(&oversized_mixed_script, ShellDialect::Bash)
        .expect("oversized metadata with write compound should parse");
    let oversized_mixed_lowered = lower_to_intent(&oversized_mixed_program, ShellDialect::Bash);
    let oversized_mixed = oversized_mixed_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("oversized mixed compound must retain a synthetic carrier");
    assert!(oversized_mixed.has_unknown(), "{oversized_mixed:?}");
    assert!(
        oversized_mixed
            .affected_paths()
            .iter()
            .any(|path| path == "out"),
        "known write path must survive oversized metadata: {:?}",
        oversized_mixed.effects
    );
    let oversized_mixed_retained: usize = oversized_mixed_lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        oversized_mixed_retained < 1024,
        "oversized mixed metadata must stay bounded: {oversized_mixed_retained}"
    );
}

#[test]
fn redirect_only_command_evidence_is_bounded_and_non_executing() {
    let huge = "x".repeat(524_289);
    let scripts = [
        format!("<<< \"{huge}\""),
        format!("trap '<<< \"{huge}\"' EXIT"),
    ];
    for script in scripts {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("oversized redirect-only command should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| panic!("missing synthetic :redirect intent: {script}"));
        assert!(redirect_intent.has_unknown(), "{redirect_intent:?}");
        assert!(redirect_intent.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("redirect evidence")
        )));
        assert!(redirect_intent
            .intents
            .iter()
            .all(|kind| matches!(kind, IntentKind::ControlFlowCheck)));
        assert!(!redirect_intent.intents.iter().any(|kind| matches!(
            kind,
            IntentKind::ExternalCommand | IntentKind::ArbitraryExec { .. }
        )));
        assert!(!redirect_intent
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::ProcessExec { .. })));
        assert!(redirect_intent.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString
                && !redirect.is_write
                && redirect.target.len() < 1024
                && redirect.target.contains("truncated")
        }));
        let retained: usize = redirect_intent
            .redirects
            .iter()
            .map(|redirect| redirect.target.len())
            .sum();
        assert!(retained < 1024, "retained target bytes: {retained}");
        let actions = redirect_intent.describe_actions().join(" ");
        assert!(
            actions.len() < 1024,
            "action description must stay bounded: {}",
            actions.len()
        );
        assert!(!actions.contains(&huge[..64]));
    }

    let huge_name = "A".repeat(524_289);
    let variable_script = format!("<<< \"${{X:-${{{huge_name}}}}}\"");
    let variable_program = parse_script(&variable_script, ShellDialect::Bash).unwrap();
    let variable_lowered = lower_to_intent(&variable_program, ShellDialect::Bash);
    let variable_redirect = variable_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("redirect-only variable target must lower");
    assert!(variable_redirect.has_variable);
    assert!(variable_redirect
        .variables_used
        .iter()
        .any(|name| name == "X"));
    assert!(variable_redirect
        .variables_used
        .iter()
        .all(|name| name.len() < 1024));
    assert!(variable_redirect.has_unknown());

    for (script, expected_target, expected_write, expected_actions) in [
        (
            "<<< literal",
            "literal",
            false,
            "apply redirects: <<< <here-string payload omitted>",
        ),
        (">out", "out", true, "write file(s): out"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| panic!("small redirect-only command missing intent: {script}"));
        assert!(!intent.has_unknown(), "{intent:?}");
        assert!(intent.redirects.iter().any(|redirect| {
            redirect.target == expected_target && redirect.is_write == expected_write
        }));
        assert_eq!(
            intent.describe_actions(),
            vec![expected_actions.to_string()]
        );
    }
}

#[test]
fn static_trap_redirect_evidence_attaches_to_handler_command() {
    let script = "trap 'echo \"$(printf hi)\"' EXIT <<< \"$VALUE\"";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let printf = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "printf")
        .expect("nested handler substitution must lower");
    assert!(
        printf.redirects.is_empty(),
        "nested substitution must not receive trap redirect evidence: {printf:?}"
    );
    assert!(!printf.has_variable, "{printf:?}");
    assert!(
        printf.variables_used.iter().all(|name| name != "VALUE"),
        "nested substitution must not receive trap redirect variables: {printf:?}"
    );
    let echo = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("handler command must lower");
    assert!(
        echo.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString
                && redirect.target == "$VALUE"
                && !redirect.is_write
        }),
        "handler command must carry here-string redirect metadata: {echo:?}"
    );
    assert!(
        echo.variables_used.iter().any(|name| name == "VALUE"),
        "handler command must carry redirect variable evidence: {echo:?}"
    );
    assert!(echo.has_variable, "{echo:?}");

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !(context.program == "echo" && context.has_redirect)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let denied = engine.check(script, ShellDialect::Bash).unwrap();
    assert!(
        !denied.allowed,
        "Cedar must observe redirects on echo instead of the nested substitution: {:?}",
        denied.violations
    );
    assert!(denied
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));

    let before_after =
        "trap 'echo \"$(printf before)\" mid \"$(printf after)\"' EXIT <<< \"$VALUE\"";
    let before_after_program = parse_script(before_after, ShellDialect::Bash).unwrap();
    let before_after_lowered = lower_to_intent(&before_after_program, ShellDialect::Bash);
    let nested_printfs: Vec<_> = before_after_lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "printf")
        .collect();
    assert_eq!(nested_printfs.len(), 2);
    for nested in nested_printfs {
        assert!(nested.redirects.is_empty(), "{nested:?}");
        assert!(!nested.has_variable, "{nested:?}");
        assert!(nested.variables_used.is_empty(), "{nested:?}");
    }
    let carrier = before_after_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("handler echo must lower");
    assert!(carrier
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::HereString));
    assert!(carrier.variables_used.iter().any(|name| name == "VALUE"));

    let multi = "trap 'echo \"$(printf hi)\"; printf tail' EXIT <<< \"$VALUE\"";
    let multi_program = parse_script(multi, ShellDialect::Bash).unwrap();
    let multi_lowered = lower_to_intent(&multi_program, ShellDialect::Bash);
    let nested = multi_lowered
        .intents
        .iter()
        .find(|intent| {
            intent.program == "printf" && intent.positional_args == vec!["hi".to_string()]
        })
        .expect("nested substitution must lower");
    assert!(nested.redirects.is_empty(), "{nested:?}");
    assert!(!nested.has_variable, "{nested:?}");
    let echo = multi_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("handler echo must lower");
    assert!(echo
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::HereString));
    assert!(echo.variables_used.iter().any(|name| name == "VALUE"));
    let handler_printf = multi_lowered
        .intents
        .iter()
        .find(|intent| {
            intent.program == "printf" && intent.positional_args == vec!["tail".to_string()]
        })
        .expect("later handler command must lower");
    assert!(
        handler_printf.redirects.is_empty(),
        "redirect records attach once: {handler_printf:?}"
    );
    assert!(
        handler_printf.variables_used.is_empty(),
        "redirect variable names attach once: {handler_printf:?}"
    );
    assert!(
        handler_printf.has_variable,
        "later handler command should retain presence flags: {handler_printf:?}"
    );

    let later = "trap 'echo one; echo \"$(printf hi)\"' EXIT <<< \"$VALUE\"";
    let later_program = parse_script(later, ShellDialect::Bash).unwrap();
    let later_lowered = lower_to_intent(&later_program, ShellDialect::Bash);
    let echoes: Vec<_> = later_lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "echo")
        .collect();
    assert_eq!(echoes.len(), 2);
    assert!(echoes[0]
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::HereString));
    assert!(echoes[0].variables_used.iter().any(|name| name == "VALUE"));
    assert!(echoes[1].redirects.is_empty(), "{:?}", echoes[1]);
    assert!(echoes[1].variables_used.is_empty(), "{:?}", echoes[1]);
    assert!(echoes[1].has_variable, "{:?}", echoes[1]);
    let later_nested = later_lowered
        .intents
        .iter()
        .find(|intent| {
            intent.program == "printf" && intent.positional_args == vec!["hi".to_string()]
        })
        .expect("nested substitution must lower");
    assert!(later_nested.redirects.is_empty(), "{later_nested:?}");
    assert!(!later_nested.has_variable, "{later_nested:?}");

    let dynamic = "trap \"$(printf cleanup)\" EXIT <<< \"$VALUE\"";
    let dynamic_program = parse_script(dynamic, ShellDialect::Bash).unwrap();
    let dynamic_lowered = lower_to_intent(&dynamic_program, ShellDialect::Bash);
    let dynamic_printf = dynamic_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "printf")
        .expect("dynamic nested substitution must lower");
    assert!(dynamic_printf.redirects.is_empty(), "{dynamic_printf:?}");
    assert!(!dynamic_printf.has_variable, "{dynamic_printf:?}");
    let trap = dynamic_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("dynamic trap intent must lower");
    assert!(trap
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::HereString));
    assert!(trap.variables_used.iter().any(|name| name == "VALUE"));
}

#[test]
fn trap_synthetic_carrier_combines_prefix_env_and_redirect_evidence() {
    let script = r#"X=one trap '[[ "$(printf hi)" ]]' EXIT <<< "$VALUE""#;
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let printf = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "printf")
        .expect("nested extended-test substitution must lower");
    assert!(
        printf.env_keys.is_empty(),
        "nested substitution must not receive prefix env keys: {printf:?}"
    );
    assert!(
        !printf
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::EnvMutation { .. })),
        "nested substitution must not receive prefix env mutation: {printf:?}"
    );
    assert!(printf.redirects.is_empty(), "{printf:?}");
    assert!(!printf.has_variable, "{printf:?}");
    assert!(printf.variables_used.is_empty(), "{printf:?}");

    let trap_intents: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "trap")
        .collect();
    assert_eq!(
        trap_intents.len(),
        1,
        "env and redirect evidence must share one synthetic trap carrier"
    );
    let trap = trap_intents[0];
    assert!(trap.env_keys.iter().any(|key| key == "X"), "{trap:?}");
    assert!(
        trap.effects.iter().any(|effect| matches!(
            effect,
            Effect::EnvMutation { keys } if keys.iter().any(|key| key == "X")
        )),
        "trap carrier must retain prefix env mutation: {trap:?}"
    );
    assert!(
        trap.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString
                && redirect.target == "$VALUE"
                && !redirect.is_write
        }),
        "trap carrier must retain redirect metadata: {trap:?}"
    );
    assert!(
        trap.variables_used.iter().any(|name| name == "VALUE"),
        "trap carrier must retain redirect variables: {trap:?}"
    );
    assert!(trap.has_variable, "{trap:?}");
    assert!(!trap.has_unknown(), "{trap:?}");

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "trap" &&
            context.effects.contains("env_mutation") &&
            context.env_keys.contains("X") &&
            context.has_redirect &&
            context.redirect_targets.contains("$VALUE")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine.check(script, ShellDialect::Bash).unwrap();
    assert!(
        !result.allowed,
        "Cedar must see prefix env mutation and redirect together on trap: {:?}",
        result.violations
    );

    // Static handlers with a handler-depth carrier keep attaching both kinds
    // of evidence there, without annotating nested substitutions.
    let handler_script = r#"X=one trap 'echo "$(printf hi)"' EXIT <<< "$VALUE""#;
    let handler_program = parse_script(handler_script, ShellDialect::Bash).unwrap();
    let handler_lowered = lower_to_intent(&handler_program, ShellDialect::Bash);
    let nested_printf = handler_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "printf")
        .expect("nested handler substitution must lower");
    assert!(nested_printf.env_keys.is_empty(), "{nested_printf:?}");
    assert!(!nested_printf
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { .. })));
    assert!(nested_printf.redirects.is_empty(), "{nested_printf:?}");
    assert!(!nested_printf.has_variable, "{nested_printf:?}");
    let echo = handler_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .expect("handler command must lower");
    assert!(echo.env_keys.iter().any(|key| key == "X"), "{echo:?}");
    assert!(echo.effects.iter().any(|effect| matches!(
        effect,
        Effect::EnvMutation { keys } if keys.iter().any(|key| key == "X")
    )));
    assert!(echo
        .redirects
        .iter()
        .any(|redirect| redirect.kind == RedirectKind::HereString));
    assert!(echo.variables_used.iter().any(|name| name == "VALUE"));
}

#[test]
fn trap_prefix_env_evidence_skips_nested_handler_substitutions() {
    let script = r#"X=$OUTER trap 'echo first; echo "$(printf hi)"' EXIT"#;
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let echoes: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "echo")
        .collect();
    assert_eq!(echoes.len(), 2);
    assert!(echoes[0].env_keys.iter().any(|key| key == "X"));
    assert!(echoes[0].effects.iter().any(|effect| matches!(
        effect,
        Effect::EnvMutation { keys } if keys.iter().any(|key| key == "X")
    )));
    assert!(echoes[0].variables_used.iter().any(|name| name == "OUTER"));
    assert!(echoes[0].has_variable);
    assert!(echoes[1].env_keys.is_empty(), "{:?}", echoes[1]);
    assert!(echoes[1]
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { keys } if keys.is_empty())));
    assert!(echoes[1].variables_used.is_empty(), "{:?}", echoes[1]);
    assert!(echoes[1].has_variable, "{:?}", echoes[1]);

    let nested = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "printf")
        .expect("nested substitution must lower");
    assert!(nested.env_keys.is_empty(), "{nested:?}");
    assert!(
        !nested
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::EnvMutation { .. })),
        "nested substitution must not inherit prefix env mutation: {nested:?}"
    );
    assert!(nested.variables_used.is_empty(), "{nested:?}");
    assert!(!nested.has_variable, "{nested:?}");

    // Nested substitutions before, between, and after handler commands stay
    // unaffected while every handler-depth command inherits presence flags.
    let positioned_script = r#"X=$OUTER trap 'echo "$(printf before)"; echo one; echo "$(printf between)"; echo two; echo "$(printf after)"' EXIT"#;
    let positioned_program = parse_script(positioned_script, ShellDialect::Bash).unwrap();
    let positioned_lowered = lower_to_intent(&positioned_program, ShellDialect::Bash);
    let printfs: Vec<_> = positioned_lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "printf")
        .collect();
    assert_eq!(printfs.len(), 3);
    for nested in printfs {
        assert!(nested.env_keys.is_empty(), "{nested:?}");
        assert!(
            !nested
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. })),
            "{nested:?}"
        );
        assert!(nested.variables_used.is_empty(), "{nested:?}");
        assert!(!nested.has_variable, "{nested:?}");
    }
    let positioned_echoes: Vec<_> = positioned_lowered
        .intents
        .iter()
        .filter(|intent| intent.program == "echo")
        .collect();
    assert_eq!(positioned_echoes.len(), 5);
    assert!(positioned_echoes[0].env_keys.iter().any(|key| key == "X"));
    assert!(positioned_echoes[0]
        .variables_used
        .iter()
        .any(|name| name == "OUTER"));
    assert!(positioned_echoes[0].has_variable);
    for echo in &positioned_echoes[1..] {
        assert!(echo.env_keys.is_empty(), "{echo:?}");
        assert!(
            echo.effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { keys } if keys.is_empty())),
            "{echo:?}"
        );
        assert!(echo.variables_used.is_empty(), "{echo:?}");
        assert!(echo.has_variable, "{echo:?}");
    }
}

#[test]
fn trap_and_redirect_only_metadata_budget_preserves_effectful_targets() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    for (prefix, tail) in [
        ("trap - EXIT ", format!("<<< \"{wide}\" >out")),
        ("trap - EXIT ", format!(">out <<< \"{wide}\"")),
        ("", format!("<<< \"{wide}\" >out")),
        ("", format!(">out <<< \"{wide}\"")),
    ] {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("{prefix}<<< \"{wide}\"; "));
        }
        script.push_str(&format!("{prefix}{tail}"));
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("saturating metadata script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let write_targets: Vec<&str> = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .filter(|redirect| redirect.is_write)
            .map(|redirect| redirect.target.as_str())
            .collect();
        assert_eq!(
            write_targets,
            vec!["out"],
            "known write target must survive deferred metadata budget charges: {script:?}"
        );
        let write_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.redirects.iter().any(|redirect| redirect.is_write))
            .expect("effectful write redirect intent must survive");
        assert!(
            write_intent
                .affected_paths()
                .iter()
                .any(|path| path == "out"),
            "known write path must remain visible: {:?}",
            write_intent.effects
        );
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason } if reason.contains("redirect evidence")
                    )
                })
            }),
            "overflowed metadata must still fail closed: {script:?}"
        );
        let expect_marker = tail.starts_with("<<<") || prefix.starts_with("trap");
        if expect_marker {
            assert!(
                lowered
                    .intents
                    .iter()
                    .flat_map(|intent| intent.redirects.iter())
                    .any(|redirect| {
                        !redirect.is_write && redirect.target.contains("truncated")
                    }),
                "overflowed metadata must remain a bounded marker: {script:?}"
            );
        }
        let retained: usize = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .map(|redirect| redirect.target.len())
            .sum();
        assert!(
            retained < 4 * 1024 * 1024,
            "saturating metadata must stay bounded: {retained}"
        );

        let policy = r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.has_write_redirect && !context.affected_paths.contains("out")
            };
        "#;
        let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
        let result = engine
            .check(&script, ShellDialect::Bash)
            .expect("saturating metadata policy check must complete");
        assert!(
            result.allowed,
            "Cedar must observe known write path beside overflowed metadata: {:?}",
            result.violations
        );
    }
}

#[test]
fn trap_prefix_evidence_charge_failure_is_non_destructive() {
    let wide = "😀".repeat(131_072);
    let near = "😀".repeat(131_071);
    let mut script = String::new();
    for _ in 0..7 {
        script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
    }
    script.push_str(&format!("trap - EXIT <<< \"{near}\"; "));
    script.push_str("ABCDE=$X trap - EXIT >out");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("near-exhausted trap prefix evidence script should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let trap = lowered
        .intents
        .iter()
        .rev()
        .find(|intent| intent.program == "trap")
        .expect("final trap with prefix assignment must lower");
    assert!(
        trap.has_unknown(),
        "oversized prefix key must fail closed: {trap:?}"
    );
    assert!(
        trap.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("prefix assignment evidence")
        )),
        "oversized prefix key must surface its overflow reason: {trap:?}"
    );
    assert!(
        trap.env_keys.is_empty(),
        "oversized prefix key must not be retained: {trap:?}"
    );
    assert!(
        trap.has_variable,
        "variable presence must survive oversized prefix key: {trap:?}"
    );
    assert!(
        trap.variables_used.iter().any(|name| name == "X"),
        "bounded variable evidence must survive oversized prefix key: {trap:?}"
    );

    let write_intent = lowered
        .intents
        .iter()
        .find(|intent| intent.redirects.iter().any(|redirect| redirect.is_write))
        .expect("known write redirect must lower");
    assert!(
        write_intent.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::StdoutTruncate
                && redirect.is_write
                && redirect.target == "out"
        }),
        "known write target must survive oversized prefix key: {:?}",
        write_intent.redirects
    );
    assert!(
        write_intent
            .affected_paths()
            .iter()
            .any(|path| path == "out"),
        "known write path must remain visible: {:?}",
        write_intent.effects
    );
    let retained: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        retained <= 4 * 1024 * 1024,
        "retained redirect evidence must stay bounded: {retained}"
    );

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            (context.has_unknown && context.program == "trap" && !context.has_variable) ||
            (context.has_unknown && context.program == "trap" &&
                !context.variables.contains("X")) ||
            (context.has_write_redirect && !context.affected_paths.contains("out"))
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine
        .check(&script, ShellDialect::Bash)
        .expect("non-destructive prefix evidence policy check must complete");
    assert!(
        result.allowed,
        "Cedar must observe variable presence and known write path after oversized prefix key: {:?}",
        result.violations
    );
}

#[test]
fn trap_effectful_redirect_variables_defer_to_targets() {
    let wide = "😀".repeat(131_072);
    let near = "😀".repeat(131_070);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");

    let build_script = |tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near}{tail}\"; "));
        script.push_str("trap - EXIT >\"$X\" >out");
        script
    };

    // Seven saturating traps plus 131,070 emoji and "abc" leave exactly ten
    // synthesis-budget bytes: the two effectful targets `$X` and `out` require
    // 4 + 6 bytes, so the variable name X must wait until after both targets.
    let script = build_script("abc");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("exact-budget effectful trap redirect script should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let redirect = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("effectful trap redirects must emit a synthetic :redirect intent");
    assert!(
        redirect.redirects.iter().any(|record| {
            record.kind == RedirectKind::StdoutTruncate && record.is_write && record.target == "$X"
        }),
        "first effectful target must retain its exact record: {:?}",
        redirect.redirects
    );
    assert!(
        redirect.redirects.iter().any(|record| {
            record.kind == RedirectKind::StdoutTruncate && record.is_write && record.target == "out"
        }),
        "second effectful target must not become a truncation marker: {:?}",
        redirect.redirects
    );
    assert!(
        redirect.affected_paths().iter().any(|path| path == "out"),
        "known write path must remain visible: {:?}",
        redirect.effects
    );
    assert!(
        redirect.has_variable,
        "variable presence must survive budget-exhausted variable metadata: {redirect:?}"
    );
    assert!(
        redirect.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("redirect evidence")
        )),
        "dropped variable metadata must still fail closed: {redirect:?}"
    );
    let path_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_write_redirect || context.affected_paths.contains("out")
        };
    "#;
    let path_engine = Abalone::new(ValidationSpec::from_policy(path_policy)).unwrap();
    let allowed = path_engine
        .check(&script, ShellDialect::Bash)
        .expect("exact-budget effectful redirect policy check must complete");
    assert!(
        allowed.allowed,
        "Cedar must observe known out path beside deferred variable metadata: {:?}",
        allowed.violations
    );

    // With two extra budget bytes (131,070 emoji plus "ab" leaves twelve), the
    // same two targets claim ten bytes and bounded X variable evidence fits.
    let fits_script = build_script("ab");
    let fits_program = parse_script(&fits_script, ShellDialect::Bash)
        .expect("fits-budget effectful trap redirect script should parse");
    let fits_lowered = lower_to_intent(&fits_program, ShellDialect::Bash);
    let fits_redirect = fits_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("effectful trap redirects must emit a synthetic :redirect intent");
    assert!(
        fits_redirect
            .redirects
            .iter()
            .any(|record| record.is_write && record.target == "out"),
        "known write target must survive when variable fits: {:?}",
        fits_redirect.redirects
    );
    assert!(
        fits_redirect
            .redirects
            .iter()
            .any(|record| record.is_write && record.target == "$X"),
        "variable target must survive when variable fits: {:?}",
        fits_redirect.redirects
    );
    assert!(
        fits_redirect.variables_used.iter().any(|name| name == "X"),
        "bounded X variable evidence must be retained when it fits: {fits_redirect:?}"
    );
    assert!(
        !fits_redirect.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("redirect evidence")
        )),
        "fitted targets and variable must not overflow redirect evidence: {fits_redirect:?}"
    );
    let path_and_variable_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_write_redirect ||
                (context.affected_paths.contains("out") && context.variables.contains("X"))
        };
    "#;
    let fits_engine = Abalone::new(ValidationSpec::from_policy(path_and_variable_policy)).unwrap();
    let fits_allowed = fits_engine
        .check(&fits_script, ShellDialect::Bash)
        .expect("fits-budget effectful redirect policy check must complete");
    assert!(
        fits_allowed.allowed,
        "Cedar must observe known write path and bounded X variable: {:?}",
        fits_allowed.violations
    );
}

#[test]
fn trap_prefix_oversized_key_keeps_subsequent_valid_keys() {
    let huge_key = "A".repeat(524_289);
    // Keep the expected keys explicit across oversized-first, oversized-later,
    // duplicate, and post-oversized ordering cases.
    let cases: Vec<(String, Vec<String>)> = vec![
        (
            format!("{huge_key}=one X=two trap - EXIT"),
            vec!["X".to_string()],
        ),
        (
            format!("X=one {huge_key}=two trap - EXIT"),
            vec!["X".to_string()],
        ),
        (
            format!("{huge_key}=one X=two Y=three X=again trap - EXIT"),
            vec!["X".to_string(), "Y".to_string()],
        ),
        (
            format!("X=one {huge_key}=two Y=three trap - EXIT"),
            vec!["X".to_string(), "Y".to_string()],
        ),
    ];
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.effects.contains("env_mutation") && context.env_keys.contains("X")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    for (script, expected_keys) in cases {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("oversized-key trap script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let trap = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap")
            .unwrap_or_else(|| panic!("oversized-key trap intent missing: {script}"));
        assert_eq!(
            trap.env_keys, expected_keys,
            "valid keys must survive oversized key: {script}"
        );
        let effect_keys = trap
            .effects
            .iter()
            .find_map(|effect| match effect {
                Effect::EnvMutation { keys } => Some(keys),
                _ => None,
            })
            .expect("oversized-key trap must carry EnvMutation");
        assert_eq!(
            effect_keys, &expected_keys,
            "EnvMutation keys must preserve order and dedup: {script}"
        );
        assert!(
            trap.has_unknown(),
            "oversized key must still fail closed: {script}"
        );
        assert!(
            trap.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("prefix assignment evidence")
            )),
            "oversized key must retain its overflow reason: {script}"
        );
        assert!(
            trap.env_keys.iter().all(|key| key.len() < 1024),
            "oversized key must not be retained: {script}"
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .expect("oversized-key env_mutation policy check must complete");
        assert!(
            result.allowed,
            "Cedar env_mutation policy must observe valid key after oversized key: {script}: {:?}",
            result.violations
        );
    }
}

#[test]
fn deferred_redirect_metadata_releases_local_capacity_after_aggregate_failure() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");

    let mut script = String::new();
    for _ in 0..7 {
        script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
    }
    script.push_str(&format!("trap - EXIT <<< \"{wide}\" <<< ok >out"));
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("aggregate metadata overflow script should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let final_trap = lowered
        .intents
        .iter()
        .rev()
        .find(|intent| intent.program == "trap")
        .expect("final trap redirect metadata must lower");
    let targets: Vec<&str> = final_trap
        .redirects
        .iter()
        .map(|redirect| redirect.target.as_str())
        .collect();
    assert_eq!(
        final_trap.redirects.len(),
        2,
        "final trap must retain one bounded marker plus the later bounded target: {targets:?}"
    );
    assert!(
        final_trap.redirects[0].target.contains("truncated"),
        "first failed here-string must collapse to a bounded marker: {targets:?}"
    );
    assert_eq!(
        final_trap.redirects[1].target, "ok",
        "later bounded here-string must be reconsidered after the failed large entry: {targets:?}"
    );
    assert!(
        final_trap.has_unknown(),
        "dropped aggregate metadata must still fail closed: {final_trap:?}"
    );
    assert!(
        final_trap.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("redirect evidence")
        )),
        "dropped metadata must keep its overflow reason: {final_trap:?}"
    );
    let write_intent = lowered
        .intents
        .iter()
        .find(|intent| {
            intent.program == ":redirect"
                && intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
        })
        .expect("known write redirect must survive deferred metadata charging");
    assert!(
        write_intent
            .affected_paths()
            .iter()
            .any(|path| path == "out"),
        "known write path must remain visible: {:?}",
        write_intent.effects
    );
    let retained: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .map(|redirect| redirect.target.len())
        .sum();
    assert!(
        retained < 4 * 1024 * 1024,
        "deferred metadata retention must stay bounded: {retained}"
    );

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            (context.program == "trap" && context.has_unknown &&
                !context.redirect_targets.contains("ok")) ||
            (context.program == ":redirect" && context.has_write_redirect &&
                !context.affected_paths.contains("out"))
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine
        .check(&script, ShellDialect::Bash)
        .expect("deferred metadata Cedar check must complete");
    assert!(
        result.allowed,
        "Cedar must see bounded ok target and out path after aggregate metadata failure: {:?}",
        result.violations
    );

    // Combined redirect-only lowering must also expose both known affected
    // paths beside an overflowed metadata marker.
    let mut combined_script = String::new();
    for _ in 0..7 {
        combined_script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
    }
    combined_script.push_str(&format!("<<< \"{wide}\" <<< ok >ok >out"));
    let combined_program = parse_script(&combined_script, ShellDialect::Bash)
        .expect("combined aggregate metadata overflow script should parse");
    let combined_lowered = lower_to_intent(&combined_program, ShellDialect::Bash);
    let combined_redirect = combined_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("redirect-only combined overflow must emit a synthetic intent");
    let combined_paths = combined_redirect.affected_paths();
    assert!(
        combined_paths.iter().any(|path| path == "ok")
            && combined_paths.iter().any(|path| path == "out"),
        "known write paths must survive combined deferred metadata failure: {combined_paths:?}"
    );
    assert!(
        combined_redirect
            .redirects
            .iter()
            .any(|redirect| redirect.target == "ok" && !redirect.is_write),
        "bounded here-string target must survive beside effectful paths: {:?}",
        combined_redirect.redirects
    );
    assert!(
        combined_redirect
            .redirects
            .iter()
            .any(|redirect| redirect.target.contains("truncated")),
        "combined metadata overflow must keep a bounded marker: {:?}",
        combined_redirect.redirects
    );
    assert!(combined_redirect.has_unknown());

    let combined_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect &&
                (!context.affected_paths.contains("ok") ||
                 !context.affected_paths.contains("out") ||
                 !context.redirect_targets.contains("ok"))
        };
    "#;
    let combined_engine = Abalone::new(ValidationSpec::from_policy(combined_policy)).unwrap();
    let combined_result = combined_engine
        .check(&combined_script, ShellDialect::Bash)
        .expect("combined deferred metadata Cedar check must complete");
    assert!(
        combined_result.allowed,
        "Cedar must see ok/out paths and bounded ok target: {:?}",
        combined_result.violations
    );
}

#[test]
fn deferred_redirect_variables_release_local_capacity_after_aggregate_failure() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let huge_name = "A".repeat(524_288);

    let mut script = String::new();
    for _ in 0..7 {
        script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
    }
    script.push_str(&format!("trap - EXIT >out <<< \"${{{huge_name}}}$X\""));
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("aggregate variable overflow script should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let trap = lowered
        .intents
        .iter()
        .rev()
        .find(|intent| intent.program == "trap")
        .expect("final trap with variable redirect metadata must lower");
    assert!(
        trap.has_variable,
        "variable presence must survive aggregate failure: {trap:?}"
    );
    assert!(
        trap.variables_used.iter().any(|name| name == "X"),
        "later bounded variable must be reconsidered after the failed large name: {trap:?}"
    );
    assert!(
        trap.variables_used.iter().all(|name| name.len() < 1024),
        "oversized variable name must not be retained: {trap:?}"
    );
    assert!(
        trap.has_unknown(),
        "dropped variable metadata must fail closed: {trap:?}"
    );
    assert!(
        trap.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("redirect evidence")
        )),
        "dropped variable metadata must keep its overflow reason: {trap:?}"
    );
    assert!(
        trap.redirects
            .iter()
            .any(|redirect| redirect.target.contains("truncated")),
        "oversized metadata target must remain a bounded marker: {:?}",
        trap.redirects
    );
    let write_intent = lowered
        .intents
        .iter()
        .find(|intent| {
            intent.program == ":redirect"
                && intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
        })
        .expect("known write redirect must survive deferred variable charging");
    assert!(
        write_intent
            .affected_paths()
            .iter()
            .any(|path| path == "out"),
        "known write path must remain visible: {:?}",
        write_intent.effects
    );

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            (context.program == "trap" && context.has_unknown &&
                !context.variables.contains("X")) ||
            (context.program == ":redirect" && context.has_write_redirect &&
                !context.affected_paths.contains("out"))
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let result = engine
        .check(&script, ShellDialect::Bash)
        .expect("deferred variable Cedar check must complete");
    assert!(
        result.allowed,
        "Cedar must observe bounded X variable and out path after aggregate variable failure: {:?}",
        result.violations
    );
}

#[test]
fn redirect_overflow_markers_do_not_starve_known_effectful_targets() {
    let a = "a".repeat(524_261);
    let b = "b".repeat(28);
    let c = "c".repeat(524_200);
    let huge = "x".repeat(524_289);
    let cases = [
        format!("trap - EXIT >{a} >{b} >out"),
        format!("trap - EXIT >{a} >{c} >{b} >out"),
        format!("trap - EXIT >{huge} >{a} >{b} >out"),
        format!(">{a} >{b} >out"),
        format!("{{ echo ok; }} >{a} >{b} >out"),
    ];
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    for script in cases {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("overflow-marker budget script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect = lowered
            .intents
            .iter()
            .find(|intent| {
                intent.program == ":redirect"
                    && intent
                        .redirects
                        .iter()
                        .any(|record| record.is_write && record.target == "out")
            })
            .unwrap_or_else(|| panic!("known out target must survive overflow markers: {script}"));
        assert!(
            redirect.affected_paths().iter().any(|path| path == "out"),
            "known write path must remain visible: {:?}",
            redirect.effects
        );
        assert!(
            redirect.has_unknown(),
            "overflow markers must still fail closed: {redirect:?}"
        );
        assert!(
            redirect.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("redirect evidence")
            )),
            "overflow markers must surface their reason: {redirect:?}"
        );
        let markers = redirect
            .redirects
            .iter()
            .filter(|record| record.target.contains("truncated"))
            .count();
        assert_eq!(
            markers, 1,
            "overflow representatives must stay bounded per signature: {:?}",
            redirect.redirects
        );
        assert!(
            redirect
                .redirects
                .iter()
                .filter(|record| record.target.contains("truncated"))
                .all(|record| record.target.len() < 1024),
            "overflow markers must stay bounded: {:?}",
            redirect.redirects
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .expect("overflow-marker Cedar check must complete");
        assert!(
            result.allowed,
            "Cedar must observe known out path beside overflow markers: {script}: {:?}",
            result.violations
        );
    }
}

#[test]
fn compound_redirect_modifier_variable_overflow_is_bounded_and_fail_closed() {
    let huge_name = "A".repeat(524_289);
    let huge_ref = ["${", huge_name.as_str(), "}"].concat();
    let target = ["${X:-", huge_ref.as_str(), "}"].concat();
    let scripts = [
        format!("{{ echo ok; }} <<< \"{target}\""),
        format!("{{ echo ok; }} <<< \"{target}\" >out"),
    ];
    for (index, script) in scripts.iter().enumerate() {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("modifier overflow script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| {
                panic!("oversized modifier variable must retain a synthetic carrier: {script}")
            });
        assert!(
            redirect.has_variable,
            "variable presence must survive modifier overflow: {redirect:?}"
        );
        assert!(
            redirect.has_unknown(),
            "modifier variable overflow must fail closed: {redirect:?}"
        );
        assert!(
            redirect.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("redirect evidence")
            )),
            "modifier variable overflow must surface its reason: {redirect:?}"
        );
        assert!(
            redirect.variables_used.iter().any(|name| name == "X"),
            "bounded variable name must survive modifier overflow: {redirect:?}"
        );
        assert!(
            redirect.variables_used.iter().all(|name| name.len() < 1024),
            "oversized modifier variable name must not be retained: {redirect:?}"
        );
        let variable_bytes: usize = redirect.variables_used.iter().map(String::len).sum();
        assert!(
            variable_bytes < 1024,
            "retained variable evidence must stay bounded: {variable_bytes}"
        );
        let target_bytes: usize = redirect
            .redirects
            .iter()
            .map(|record| record.target.len())
            .sum();
        assert!(
            target_bytes < 1024,
            "retained redirect metadata must stay bounded: {target_bytes}"
        );
        if index == 1 {
            assert!(
                redirect.affected_paths().iter().any(|path| path == "out"),
                "known write path must survive modifier variable overflow: {:?}",
                redirect.effects
            );
        }
    }

    // Deduplicated variable names that fit the local limits must remain
    // discardable metadata: `${X:-${A}-${A}}` charges X and A once each.
    let fit_name = "A".repeat(300_000);
    let fit_ref = ["${", fit_name.as_str(), "}"].concat();
    let dedup_target = ["${X:-", fit_ref.as_str(), "-", fit_ref.as_str(), "}"].concat();
    let dedup_script = format!("{{ echo ok; }} <<< \"{dedup_target}\"");
    let dedup_program = parse_script(&dedup_script, ShellDialect::Bash)
        .expect("deduplicated modifier variable metadata should parse");
    let dedup_lowered = lower_to_intent(&dedup_program, ShellDialect::Bash);
    assert!(
        !dedup_lowered
            .intents
            .iter()
            .any(|intent| intent.program == ":redirect"),
        "fitted deduplicated metadata must stay discarded: {:?}",
        dedup_lowered.intents
    );
    assert!(
        dedup_lowered
            .intents
            .iter()
            .all(|intent| !intent.has_unknown()),
        "fitted deduplicated metadata must not fail closed"
    );
}

#[test]
fn redirect_only_substitutions_lower_before_outer_metadata_charging() {
    let wide = "😀".repeat(131_072);
    let build = |trap_count: usize, tail: &str| {
        let mut script = String::new();
        for _ in 0..trap_count {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(tail);
        script
    };
    let exact_tail = format!("<<< \"{wide}\" <<< \"$(>out)\"");
    let reversed_tail = format!("<<< \"$(>out)\" <<< \"{wide}\"");
    let extra_effectful_tail = format!("<<< \"{wide}\" <<< \"$(>out)\" >final");
    let fitted_tail = "<<< \"ok\" <<< \"$(>out)\"";
    let cases = [
        (build(7, &exact_tail), true, true, false),
        (build(6, &exact_tail), true, true, false),
        (build(7, &reversed_tail), true, true, false),
        (build(7, &extra_effectful_tail), true, true, true),
        (build(6, fitted_tail), false, true, false),
    ];

    for (script, expect_unknown, expect_out, expect_final) in cases {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("redirect-only substitution script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .filter(|intent| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write must lower exactly once before metadata charging: {:?}",
            lowered.intents
        );
        assert!(
            expect_out
                && out_intents[0]
                    .affected_paths()
                    .iter()
                    .any(|path| path == "out"),
            "known out path must survive nested write lowering: {:?}",
            out_intents[0].effects
        );
        assert!(
            out_intents[0].effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append: false }
                    if paths == &vec!["out".to_string()]
            )),
            "nested write effect must remain structured: {:?}",
            out_intents[0].effects
        );

        if expect_final {
            assert!(
                lowered.intents.iter().any(|intent| {
                    intent
                        .redirects
                        .iter()
                        .any(|redirect| redirect.is_write && redirect.target == "final")
                        && intent.affected_paths().iter().any(|path| path == "final")
                }),
                "known effectful outer target must survive metadata overflow: {:?}",
                lowered
                    .intents
                    .iter()
                    .map(|intent| (
                        intent.program.clone(),
                        intent
                            .redirects
                            .iter()
                            .map(|redirect| {
                                let target = if redirect.target.len() > 40 {
                                    format!("<{} bytes>", redirect.target.len())
                                } else {
                                    redirect.target.clone()
                                };
                                (redirect.kind, target, redirect.is_write)
                            })
                            .collect::<Vec<_>>(),
                        intent.affected_paths(),
                    ))
                    .collect::<Vec<_>>()
            );
        }

        let overflow = lowered.intents.iter().find(|intent| {
            intent.effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("redirect evidence")
                )
            })
        });
        if expect_unknown {
            let overflow = overflow.unwrap_or_else(|| {
                panic!(
                    "metadata overflow must surface Unknown: {:?}",
                    lowered.intents
                )
            });
            assert_eq!(overflow.program, ":redirect", "{overflow:?}");
            assert!(overflow.has_unknown(), "{overflow:?}");
            let target_bytes: usize = overflow
                .redirects
                .iter()
                .map(|redirect| redirect.target.len())
                .sum();
            assert!(
                target_bytes <= wide.len(),
                "overflowed redirect metadata must stay bounded: {target_bytes}"
            );
            assert!(
                overflow
                    .redirects
                    .iter()
                    .all(|redirect| redirect.target.len() <= wide.len()),
                "overflowed redirect targets must stay bounded: {:?}",
                overflow.redirects
            );
            assert!(
                overflow
                    .redirects
                    .iter()
                    .filter(|redirect| redirect.target.contains("truncated"))
                    .all(|redirect| redirect.target.len() < 1024),
                "overflow markers must stay bounded: {:?}",
                overflow.redirects
            );
        } else {
            let unknown_details: Vec<_> = lowered
                .intents
                .iter()
                .enumerate()
                .filter(|(_, intent)| intent.has_unknown())
                .map(|(index, intent)| {
                    (
                        index,
                        intent.program.clone(),
                        intent
                            .redirects
                            .iter()
                            .map(|redirect| {
                                let target = if redirect.target.len() > 40 {
                                    format!("<{} bytes>", redirect.target.len())
                                } else {
                                    redirect.target.clone()
                                };
                                (redirect.kind, target, redirect.is_write)
                            })
                            .collect::<Vec<_>>(),
                        intent
                            .effects
                            .iter()
                            .filter_map(|effect| match effect {
                                Effect::Unknown { reason } => Some(reason.clone()),
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();
            assert!(
                overflow.is_none(),
                "fitted metadata must not emit Unknown: {unknown_details:?}"
            );
            let opener = lowered
                .intents
                .iter()
                .rev()
                .find(|intent| intent.program == ":redirect" && !intent.has_unknown())
                .expect("fitted redirect-only command must retain an intent");
            assert!(
                opener.redirects.iter().any(|redirect| {
                    redirect.kind == RedirectKind::HereString && redirect.target == "ok"
                }),
                "fitted here-string metadata must be retained: {:?}",
                opener.redirects
            );
            assert!(
                opener.redirects.iter().any(|redirect| {
                    redirect.kind == RedirectKind::HereString && redirect.target == "$(...)"
                }),
                "fitted substitution here-string target must be retained: {:?}",
                opener.redirects
            );
        }
    }

    let exact = build(7, &exact_tail);
    let exact_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(exact_policy)).unwrap();
    let result = engine
        .check(&exact, ShellDialect::Bash)
        .expect("nested write Cedar check must complete");
    assert!(
        result.allowed,
        "Cedar must observe known out path beside overflowing metadata: {:?}",
        result.violations
    );
}

#[test]
fn trap_lookahead_distinguishes_escaped_or_quoted_assignment_separators() {
    for (script, expected_program) in [
        ("X\\=1 trap hello world", "X=1"),
        ("\\X=1 trap hello world", "X=1"),
        ("X\"=1\" trap hello world", "X=1"),
        ("'X=1' trap hello world", "X=1"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("escaped/quoted assignment command should parse: {err}"));
        let IrStatement::List(list) = &program.statements[0] else {
            panic!("expected list for {script}");
        };
        let IrPipelineElement::Command(command) = &list.first.elements[0] else {
            panic!("expected command for {script}");
        };
        assert!(
            command.env_assignments.is_empty(),
            "escaped/quoted `=` must not start an assignment: {script}"
        );
        assert_eq!(
            command.program.as_ref().map(|word| word.display_text()),
            Some(expected_program.to_string()),
            "{script}"
        );
        assert_eq!(
            command
                .args
                .iter()
                .map(|word| word.display_text())
                .collect::<Vec<_>>(),
            vec!["trap", "hello", "world"],
            "{script}"
        );
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.program == expected_program
                    && intent.positional_args
                        == vec!["trap".to_string(), "hello".to_string(), "world".to_string()]
            }),
            "{script} must lower the escaped command, not trap: {:?}",
            lowered.intents
        );
        assert!(
            !lowered
                .intents
                .iter()
                .any(|intent| intent.program == "trap"),
            "{script} must not be parsed as a trap builtin"
        );
    }

    for (script, expected_value) in [
        ("X=1 trap - EXIT", "1"),
        ("X=\\=1 trap - EXIT", "=1"),
        ("X='a=b' trap - EXIT", "a=b"),
        ("X=a=b trap - EXIT", "a=b"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("real assignment prefix should parse: {err}"));
        let IrStatement::Trap(trap) = first_compound_statement(&program) else {
            panic!("expected trap for {script}");
        };
        assert_eq!(trap.action, TrapAction::Reset, "{script}");
        assert_eq!(trap.signals, vec!["EXIT".to_string()], "{script}");
        assert_eq!(trap.env_assignments.len(), 1, "{script}");
        assert_eq!(trap.env_assignments[0].key, "X", "{script}");
        assert_eq!(
            trap.env_assignments[0].value.display_text(),
            expected_value,
            "{script}"
        );
    }

    for script in [
        "X=1 trap hello world",
        "X=\\=1 trap hello world",
        "X='a=b' trap hello world",
    ] {
        let err = parse_script(script, ShellDialect::Bash)
            .expect_err("real assignment with an invalid Bash signal must still reject");
        assert!(
            err.message
                .contains("invalid Bash trap signal operand `world`"),
            "{script}: {err}"
        );
    }
}

#[test]
fn enclosing_effectful_redirect_targets_reserve_before_nested_metadata() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");

    let build = |near_emoji: usize, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        let near_target = "😀".repeat(near_emoji);
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    for tail in ["<<< \"$(<<< ok)\" >out", ">out <<< \"$(<<< ok)\""] {
        let script = build(131_071, tail);
        let program = parse_script(&script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("near-exhausted nested redirect script should parse: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect_intents: Vec<_> = lowered
            .intents
            .iter()
            .filter(|intent| intent.program == ":redirect")
            .collect();
        assert_eq!(
            redirect_intents.len(),
            2,
            "nested substitution must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| (
                    intent.program.clone(),
                    intent
                        .redirects
                        .iter()
                        .map(|redirect| (redirect.kind, redirect.target.len(), redirect.is_write))
                        .collect::<Vec<_>>()
                ))
                .collect::<Vec<_>>()
        );

        let outer = redirect_intents
            .iter()
            .copied()
            .find(|intent| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .unwrap_or_else(|| panic!("known write target must survive nested metadata: {tail}"));
        assert!(
            outer.affected_paths().iter().any(|path| path == "out"),
            "known write path must remain visible: {tail}: {:?}",
            outer.effects
        );
        assert!(
            outer.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append: false }
                    if paths == &vec!["out".to_string()]
            )),
            "known write effect must remain structured: {tail}: {:?}",
            outer.effects
        );
        assert!(
            outer.has_unknown(),
            "overflowed outer metadata must still fail closed: {tail}: {outer:?}"
        );
        assert!(
            outer.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("redirect evidence")
            )),
            "outer metadata overflow must keep its reason: {tail}: {outer:?}"
        );
        if tail.starts_with("<<<") {
            assert!(
                outer.redirects.iter().any(|redirect| {
                    redirect.kind == RedirectKind::HereString
                        && redirect.target.contains("truncated")
                        && redirect.target.len() < 1024
                }),
                "outer overflowed metadata must be a bounded marker: {tail}: {:?}",
                outer.redirects
            );
        } else {
            assert!(
                outer.redirects.iter().all(|redirect| redirect.is_write),
                "reversed outer redirects must keep only the known write target: {tail}: {:?}",
                outer.redirects
            );
        }

        let nested = redirect_intents
            .iter()
            .copied()
            .find(|intent| !std::ptr::eq(*intent, outer))
            .expect("nested here-string command must lower");
        assert!(
            nested.redirects.iter().any(|redirect| {
                redirect.kind == RedirectKind::HereString
                    && redirect.target.contains("truncated")
                    && redirect.target.len() < 1024
            }),
            "nested overflowed metadata must be a bounded marker: {tail}: {:?}",
            nested.redirects
        );
        assert!(
            nested.has_unknown(),
            "nested metadata overflow must fail closed: {tail}: {nested:?}"
        );
        assert!(
            nested.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("redirect evidence")
            )),
            "nested overflow must preserve its evidence reason: {tail}: {nested:?}"
        );
        assert!(
            !nested.has_file_write(),
            "nested here-string must not invent a file write: {tail}: {nested:?}"
        );

        let retained: usize = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .map(|redirect| redirect.target.len())
            .sum();
        assert!(
            retained <= wide.len() * 8 + 1024,
            "retained redirect evidence must stay bounded: {tail}: {retained}"
        );
        for intent in &lowered.intents {
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024 && reason.contains("redirect evidence"),
                        "unknown evidence must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }

        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside nested metadata overflow: {tail}: {:?}",
            result.violations
        );
    }

    // With 64 remaining synthesis-budget bytes, both outer and nested
    // metadata plus effectful nested targets must be retained without Unknown.
    for tail in [
        "<<< \"$(<<< ok)\" >out",
        ">out <<< \"$(<<< ok)\"",
        "<<< \"$(>nested)\" >out",
        ">out <<< \"$(>nested)\"",
    ] {
        let script = build(131_064, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("fitted nested redirect script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            lowered.intents.iter().all(|intent| !intent.has_unknown()),
            "fitted nested redirect script must not fail closed: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .filter(|intent| intent.has_unknown())
                .collect::<Vec<_>>()
        );
        let redirect_intents: Vec<_> = lowered
            .intents
            .iter()
            .filter(|intent| intent.program == ":redirect")
            .collect();
        assert_eq!(
            redirect_intents.len(),
            2,
            "nested substitution must lower exactly once: {tail}"
        );
        let outer = redirect_intents
            .iter()
            .copied()
            .find(|intent| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .unwrap_or_else(|| panic!("known out target must survive fitted metadata: {tail}"));
        assert!(
            outer.affected_paths().iter().any(|path| path == "out"),
            "out path must remain visible: {tail}: {:?}",
            outer.effects
        );
        assert!(
            outer.redirects.iter().any(|redirect| {
                redirect.kind == RedirectKind::HereString && redirect.target == "$(...)"
            }),
            "outer substitution metadata must be retained: {tail}: {:?}",
            outer.redirects
        );
        let nested = redirect_intents
            .iter()
            .copied()
            .find(|intent| !std::ptr::eq(*intent, outer))
            .expect("nested command must lower");
        if tail.contains("<<< ok") {
            assert!(
                nested.redirects.iter().any(|redirect| {
                    redirect.kind == RedirectKind::HereString && redirect.target == "ok"
                }),
                "nested here-string evidence must be preserved: {tail}: {:?}",
                nested.redirects
            );
            assert!(!nested.has_file_write(), "{tail}: {nested:?}");
        } else {
            assert!(
                nested.affected_paths().iter().any(|path| path == "nested"),
                "nested write effect must be preserved: {tail}: {:?}",
                nested.effects
            );
            assert!(
                nested
                    .redirects
                    .iter()
                    .any(|redirect| { redirect.is_write && redirect.target == "nested" }),
                "nested write redirect must be preserved: {tail}: {:?}",
                nested.redirects
            );
        }
    }
}

#[test]
fn redirect_payload_descriptions_omit_payload_text_and_keep_raw_evidence() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let expected_action = "apply redirects: <<< <here-string payload omitted>";

    for raw in [
        "url=https://alice:password@example.org/report?token=secret",
        "prefix url=https://alice:password@example.org/report?token=secret suffix",
        "before https://bob:hunter2@example.org/report after",
        "q=https://example.org/report?token=secret#fragment",
        "https://alice:password@example.org/report#fragment",
        "nested https://alice:password@files.example/https://bob:other@mirror.example/report",
        "cache:/https://alice:password@example.org/report?token=secret",
        "cache:/https://alice:password@example.org/report#fragment",
        "cache://https://alice:password@example.org/report?token=secret",
        "cache:/ftp://alice:password@example.org/report?token=secret",
        "prefix cache:/https://alice:password@example.org/report?token=secret suffix",
        "https://alice:password@files.example/https://bob:other@mirror.example/report?token=secret",
        "adjacent https://alice:password@one.example/report/https://bob:other@two.example/report?token=secret",
        "https://alice:password@one.example,https://bob:other@two.example/report?token=secret",
        "-https://alice:password@example.org/report?token=secret",
        "q?x=https://alice:password@example.org/report",
        "literal",
        "key=value prefix=hello",
        "foo:/bar",
        "https://example.org/report",
    ] {
        let script = format!("<<< '{raw}'");
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("here-string should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .expect("here-string redirect-only command must lower");
        assert_eq!(
            redirect.redirects.len(),
            1,
            "structured redirect record must remain unchanged: {raw}"
        );
        assert_eq!(
            redirect.redirects[0].kind,
            RedirectKind::HereString,
            "{raw}"
        );
        assert_eq!(
            redirect.redirects[0].target, raw,
            "structured redirect target must preserve raw payload: {raw}"
        );

        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("here-string evaluation should complete: {err}"));
        assert!(
            evaluation
                .intent_ir
                .intents
                .iter()
                .flat_map(|intent| intent.redirects.iter())
                .any(|redirect| redirect.target == raw),
            "raw structured redirect target must stay policy-visible: {raw}"
        );
        assert_eq!(
            evaluation.commands[0].actions,
            vec![expected_action.to_string()],
            "here-string description must omit arbitrary payload text: {raw}"
        );
        let actions = evaluation.commands[0].actions.join(" ");
        assert!(
            !actions.contains(raw),
            "redirect action must not include raw payload: {raw}: {actions}"
        );
        for forbidden in [
            "alice",
            "password",
            "bob",
            "hunter2",
            "other",
            "secret",
            "fragment",
            "example.org",
            "two.example",
        ] {
            if raw.contains(forbidden) {
                assert!(
                    !actions.contains(forbidden),
                    "redirect action leaked `{forbidden}`: {raw}: {actions}"
                );
            }
        }
        let all_actions = evaluation.all_actions.join(" ");
        assert_eq!(
            all_actions,
            format!(":redirect: {expected_action}"),
            "all_actions must include generic redirect description: {raw}"
        );
        assert!(
            !all_actions.contains(raw),
            "all_actions must not include raw payload: {raw}: {all_actions}"
        );
        for forbidden in [
            "alice",
            "password",
            "bob",
            "hunter2",
            "other",
            "secret",
            "fragment",
            "example.org",
            "two.example",
        ] {
            if raw.contains(forbidden) {
                assert!(
                    !all_actions.contains(forbidden),
                    "all_actions leaked `{forbidden}`: {raw}: {all_actions}"
                );
            }
        }
    }

    // Descriptor number and operator remain visible while payload text is
    // omitted.
    let fd_script = "2<<< 'token=secret'";
    let fd_program = parse_script(fd_script, ShellDialect::Bash).unwrap();
    let fd_lowered = lower_to_intent(&fd_program, ShellDialect::Bash);
    let fd_redirect = fd_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("fd here-string redirect must lower");
    assert_eq!(fd_redirect.redirects[0].fd, Some(2));
    assert_eq!(fd_redirect.redirects[0].target, "token=secret");
    let fd_eval = engine.evaluate(fd_script, ShellDialect::Bash).unwrap();
    assert_eq!(
        fd_eval.commands[0].actions,
        vec!["apply redirects: 2<<< <here-string payload omitted>".to_string()]
    );

    // Here-document targets (delimiters) and bodies stay out of action
    // descriptions while structured targets remain unchanged.
    let heredoc_delim = "url=https://alice:password@example.org/report?token=secret";
    let heredoc_script = format!("<<'{heredoc_delim}'\nbody\n{heredoc_delim}");
    let program =
        parse_script(&heredoc_script, ShellDialect::Bash).expect("heredoc delimiter should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    assert!(
        lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .any(|redirect| redirect.kind == RedirectKind::HereDoc
                && redirect.target == heredoc_delim),
        "heredoc structured target must preserve raw delimiter: {:?}",
        lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .collect::<Vec<_>>()
    );
    let evaluation = engine
        .evaluate(&heredoc_script, ShellDialect::Bash)
        .expect("heredoc evaluation should complete");
    assert_eq!(
        evaluation.commands[0].actions,
        vec!["apply redirects: << <here-document payload omitted>".to_string()]
    );
    let all_actions = evaluation.all_actions.join(" ");
    for forbidden in ["alice", "password", "secret", "example.org", "body"] {
        assert!(
            !all_actions.contains(forbidden),
            "heredoc action leaked `{forbidden}`: {all_actions}"
        );
    }

    let strip_script = "<<-EOF\n\tbody\n\tEOF";
    let strip_program = parse_script(strip_script, ShellDialect::Bash).unwrap();
    let strip_lowered = lower_to_intent(&strip_program, ShellDialect::Bash);
    assert!(
        strip_lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .any(|redirect| redirect.kind == RedirectKind::HereDocStrip
                && redirect.target == "EOF"),
        "here-doc-strip structured target must stay unchanged: {:?}",
        strip_lowered.intents
    );
    let strip_eval = engine.evaluate(strip_script, ShellDialect::Bash).unwrap();
    assert_eq!(
        strip_eval.commands[0].actions,
        vec!["apply redirects: <<- <here-document payload omitted>".to_string()]
    );
}

#[test]
fn key_free_trap_env_markers_describe_inheritance_and_keep_redirect_actions() {
    assert_eq!(
        Effect::EnvMutation { keys: Vec::new() }.describe(),
        "inherit environment variable mutation from prior assignment"
    );
    assert_eq!(
        Effect::EnvMutation {
            keys: vec!["X".to_string()]
        }
        .describe(),
        "set/unset environment variable(s): X"
    );

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == ":redirect" &&
            context.effects.contains("env_mutation") &&
            context.env_keys.isEmpty() &&
            context.has_redirect &&
            context.redirect_targets.contains("1") &&
            !context.has_write_redirect
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    let script = "X=1 trap 'echo ok; 2>&1' EXIT";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let redirect = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("handler `2>&1` must lower to a synthetic redirect intent");
    assert!(
        redirect.env_keys.is_empty(),
        "later handler intent must keep a key-free env marker: {redirect:?}"
    );
    assert!(
        redirect
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::EnvMutation { keys } if keys.is_empty())),
        "later handler intent must keep the key-free Cedar marker: {redirect:?}"
    );
    assert!(
        redirect.redirects.iter().any(|record| {
            record.kind == RedirectKind::DupOut && record.target == "1" && !record.is_write
        }),
        "handler redirect must stay structured: {redirect:?}"
    );
    assert_eq!(
        redirect.describe_actions(),
        vec![
            "inherit environment variable mutation from prior assignment".to_string(),
            "apply redirects: 2>&1".to_string()
        ],
        "redirect description must not be hidden by the key-free env marker"
    );

    let evaluation = engine.evaluate(script, ShellDialect::Bash).unwrap();
    assert!(
        !evaluation.allowed,
        "Cedar must still observe the key-free env marker and redirect together"
    );
    let redirect_eval = evaluation
        .commands
        .iter()
        .find(|command| command.program == ":redirect")
        .expect("synthetic redirect command evaluation");
    assert_eq!(
        redirect_eval.actions,
        vec![
            "inherit environment variable mutation from prior assignment".to_string(),
            "apply redirects: 2>&1".to_string()
        ]
    );
    assert!(
        !evaluation
            .all_actions
            .iter()
            .any(|action| action.ends_with(": ")),
        "empty env mutation action must not be rendered as an empty list: {:?}",
        evaluation.all_actions
    );
    assert!(
        evaluation
            .all_actions
            .iter()
            .any(|action| action == ":redirect: apply redirects: 2>&1"),
        "all_actions must retain the redirect description: {:?}",
        evaluation.all_actions
    );
    assert!(
        !evaluation.intent_ir.intents.iter().any(|intent| {
            intent
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::Unknown { .. }))
        }),
        "clean handler marker must not add Unknown"
    );

    // Mixed order: the first handler command is the redirect carrier and
    // receives the real env key; both its actions and the inherited marker on
    // later handler commands remain readable.
    let mixed = "X=1 trap '2>&1; echo ok' EXIT";
    let mixed_eval = engine.evaluate(mixed, ShellDialect::Bash).unwrap();
    let mixed_redirect = mixed_eval
        .commands
        .iter()
        .find(|command| command.program == ":redirect")
        .expect("first handler redirect carrier");
    assert_eq!(
        mixed_redirect.actions,
        vec![
            "set/unset environment variable(s): X".to_string(),
            "apply redirects: 2>&1".to_string()
        ],
        "carrier must show both env mutation and redirect action"
    );
    let echo = mixed_eval
        .commands
        .iter()
        .find(|command| command.program == "echo")
        .expect("later handler command");
    assert!(
        echo.actions
            .iter()
            .any(|action| action == "inherit environment variable mutation from prior assignment"),
        "later command must describe inherited mutation: {:?}",
        echo.actions
    );
    assert!(
        echo.actions.iter().all(|action| !action.ends_with(": ")),
        "later command action must not render an empty key list: {:?}",
        echo.actions
    );

    // Mixed synthetic redirects keep effectful write actions and add only the
    // otherwise unrepresented descriptor redirect description.
    let mixed_redirects = "X=1 trap 'echo ok; 2>&1 >out' EXIT";
    let mixed_redirects_eval = engine
        .evaluate(mixed_redirects, ShellDialect::Bash)
        .unwrap();
    let synthetic = mixed_redirects_eval
        .commands
        .iter()
        .find(|command| command.program == ":redirect")
        .expect("mixed synthetic redirect command");
    assert_eq!(
        synthetic.actions,
        vec![
            "write file(s): out".to_string(),
            "inherit environment variable mutation from prior assignment".to_string(),
            "apply redirects: 2>&1".to_string()
        ],
        "effectful and descriptor redirect actions must both remain readable"
    );

    // No prefix assignment means no marker; real empty env operations do not
    // synthesize an empty EnvMutation.
    let no_prefix = engine
        .evaluate("trap 'echo ok; 2>&1' EXIT", ShellDialect::Bash)
        .unwrap();
    assert!(
        no_prefix.intent_ir.intents.iter().all(|intent| !intent
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::EnvMutation { .. }))),
        "no prefix assignment must not emit env mutation markers"
    );
    let no_prefix_redirect = no_prefix
        .commands
        .iter()
        .find(|command| command.program == ":redirect")
        .expect("handler redirect without prefix assignment");
    assert_eq!(
        no_prefix_redirect.actions,
        vec!["apply redirects: 2>&1".to_string()],
        "standalone redirect action must not mention env inheritance"
    );
    for script in ["env", "export", "set"] {
        let program = parse_script(script, ShellDialect::Sh)
            .unwrap_or_else(|err| panic!("real empty env command should parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Sh);
        assert!(
            lowered.intents.iter().all(|intent| !intent
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. }))),
            "real empty env command must not emit an empty EnvMutation: {script}: {:?}",
            lowered.intents
        );
    }
}

#[test]
fn repeated_placeholder_here_string_payloads_stay_bounded() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let expected_action = "apply redirects: <<< <here-string payload omitted>";
    let placeholder_payload = "{{x}}".repeat(100_000);
    let sensitive_payload = format!(
        "{}https://alice:password@example.org/report?token=secret",
        placeholder_payload
    );
    for raw in [placeholder_payload, sensitive_payload] {
        assert!(
            raw.len() <= 524_288,
            "repeated payload fits the target cap: {}",
            raw.len()
        );
        let script = format!("<<< '{raw}'");
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("repeated placeholder payload should evaluate: {err}"));
        assert_eq!(
            evaluation.commands[0].actions,
            vec![expected_action.to_string()],
            "here-string action must stay bounded for a huge payload"
        );
        assert_eq!(
            evaluation.all_actions,
            vec![format!(":redirect: {expected_action}")],
            "all_actions must stay bounded for a huge payload"
        );
        assert_eq!(
            evaluation.commands[0].affected_paths,
            Vec::<String>::new(),
            "here-string metadata must not invent paths"
        );
        assert!(
            evaluation
                .intent_ir
                .intents
                .iter()
                .flat_map(|intent| intent.redirects.iter())
                .any(|redirect| redirect.kind == RedirectKind::HereString
                    && redirect.target == raw),
            "structured here-string payload must stay policy-visible"
        );
        let all_actions = evaluation.all_actions.join(" ");
        for forbidden in ["{{x}}", "alice", "password", "token=secret", "example.org"] {
            assert!(
                !all_actions.contains(forbidden),
                "bounded description leaked `{forbidden}`: {all_actions}"
            );
        }
    }
}

#[test]
fn enclosing_trap_and_compound_writes_reserve_before_body_metadata() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");

    let build = |near_emoji: usize, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        let near_target = "😀".repeat(near_emoji);
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    for tail in [
        ">out trap '<<< ok' EXIT",
        "trap '<<< ok' EXIT >out",
        "{ <<< ok; } >out",
        "{ <<< ok; } <<< top >out",
        "{ <<< ok; } >out <<< top",
    ] {
        let script = build(131_071, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let write_index = lowered
            .intents
            .iter()
            .position(|intent| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .unwrap_or_else(|| panic!("known enclosing write out must survive: {tail}"));
        assert!(
            lowered.intents[write_index]
                .affected_paths()
                .iter()
                .any(|path| path == "out"),
            "known write path must remain visible: {tail}: {:?}",
            lowered.intents[write_index].effects
        );
        let marker_index = lowered
            .intents
            .iter()
            .position(|intent| {
                intent.redirects.iter().any(|redirect| {
                    !redirect.is_write
                        && redirect.target.contains("truncated")
                        && redirect.target.len() < 1024
                })
            })
            .unwrap_or_else(|| {
                panic!("overflowed body metadata must keep a bounded marker: {tail}")
            });
        assert!(
            marker_index < write_index,
            "body metadata must lower before the enclosing write intent: {tail}"
        );
        assert!(
            lowered.intents.iter().any(|intent| intent.has_unknown()),
            "overflowed body metadata must fail closed: {tail}"
        );
        for intent in &lowered.intents {
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024 && reason.contains("redirect evidence"),
                        "unknown evidence must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside body metadata overflow: {tail}: {:?}",
            result.violations
        );
    }
}

#[test]
fn trap_prefix_evidence_defers_until_nested_write_targets_reserve() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Seven saturating here-strings plus 131,071 emoji leave eight synthesis
    // bytes. The nested write `out` needs six bytes, and prefix key `ABC` also
    // needs six; nested writes must reserve first so the prefix overflows
    // instead of turning the known write into an overflow marker.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, order, expect_marker) in [
        ("ABC=1 trap \"$(>out)\" EXIT", "out_before_trap", false),
        ("ABC=1 trap - EXIT <<< \"$(>out)\"", "trap_before_out", true),
        (
            "ABC=1 trap \"$(>out)\" EXIT <<< value",
            "out_before_trap",
            true,
        ),
        (
            "ABC=1 trap 'echo ok' EXIT <<< \"$(>out)\"",
            "echo_before_out",
            true,
        ),
        (
            "ABC=1 trap ' ' EXIT <<< \"$(>out)\"",
            "out_before_trap",
            true,
        ),
        (
            "ABC=1 trap - EXIT 2>&1 <<< \"$(>out)\"",
            "trap_before_out",
            false,
        ),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (out_index, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive prefix charging: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("prefix assignment evidence")
                    )
                })
            }),
            "prefix evidence overflow must stay bounded and fail closed: {tail}: {:?}",
            lowered.intents
        );
        for intent in &lowered.intents {
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        if expect_marker {
            assert!(
                lowered
                    .intents
                    .iter()
                    .flat_map(|intent| intent.redirects.iter())
                    .any(|redirect| !redirect.is_write
                        && redirect.target.contains("truncated")
                        && redirect.target.len() < 1024),
                "overflowed redirect metadata must keep a bounded marker: {tail}"
            );
            assert!(
                lowered.intents.iter().any(|intent| {
                    intent.effects.iter().any(|effect| {
                        matches!(
                            effect,
                            Effect::Unknown { reason }
                                if reason.len() < 1024 && reason.contains("redirect evidence")
                        )
                    })
                }),
                "overflowed redirect metadata must fail closed: {tail}: {:?}",
                lowered.intents
            );
        }
        let retained: usize = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .map(|redirect| redirect.target.len())
            .sum();
        assert!(
            retained <= wide.len() * 8 + 1024,
            "retained redirect evidence must stay bounded: {tail}: {retained}"
        );
        let carrier_index = match order {
            "out_before_trap" => lowered
                .intents
                .iter()
                .rposition(|intent| intent.program == "trap")
                .unwrap_or_else(|| panic!("synthetic trap carrier missing: {tail}")),
            "trap_before_out" => lowered
                .intents
                .iter()
                .rposition(|intent| intent.program == "trap")
                .unwrap_or_else(|| panic!("trap carrier missing: {tail}")),
            "echo_before_out" => lowered
                .intents
                .iter()
                .position(|intent| intent.program == "echo")
                .unwrap_or_else(|| panic!("handler echo carrier missing: {tail}")),
            _ => unreachable!(),
        };
        if order == "out_before_trap" {
            assert!(
                out_index < carrier_index,
                "nested write must lower before its trap carrier: {tail}"
            );
        } else {
            assert!(
                carrier_index < out_index,
                "action carrier must emit before redirect target substitutions: {tail}"
            );
        }

        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside prefix/redirect overflow: {tail}: {:?}",
            result.violations
        );
    }

    // Exact-fit variants prove prefix evidence is charged once: one nested
    // write plus one prefix key fit exactly, while double-charging the prefix
    // would overflow.
    let fitted_dynamic_near = format!("{}ab", "😀".repeat(131_070));
    let fitted_dynamic = build(&fitted_dynamic_near, "ABC=1 trap \"$(>out)\" EXIT");
    let fitted_dynamic_program = parse_script(&fitted_dynamic, ShellDialect::Bash).unwrap();
    let fitted_dynamic_lowered = lower_to_intent(&fitted_dynamic_program, ShellDialect::Bash);
    assert!(
        fitted_dynamic_lowered.intents.iter().all(|intent| {
            !intent.effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("evidence")
                )
            })
        }),
        "fitted dynamic trap must not overflow or double-charge: {:?}",
        fitted_dynamic_lowered
            .intents
            .iter()
            .filter(|intent| intent.has_unknown())
            .collect::<Vec<_>>()
    );
    let fitted_dynamic_trap = fitted_dynamic_lowered
        .intents
        .iter()
        .rev()
        .find(|intent| intent.program == "trap")
        .expect("fitted dynamic trap intent missing");
    assert_eq!(fitted_dynamic_trap.env_keys, vec!["ABC".to_string()]);
    assert!(fitted_dynamic_trap.effects.iter().any(|effect| matches!(
        effect,
        Effect::EnvMutation { keys } if keys == &vec!["ABC".to_string()]
    )));
    assert!(fitted_dynamic_lowered.intents.iter().any(|intent| {
        intent
            .redirects
            .iter()
            .any(|redirect| redirect.is_write && redirect.target == "out")
            && intent.affected_paths().iter().any(|path| path == "out")
    }));

    let fitted_reset_near = format!("{}abc", "😀".repeat(131_068));
    let fitted_reset = build(&fitted_reset_near, "ABC=1 trap - EXIT <<< \"$(>out)\"");
    let fitted_reset_program = parse_script(&fitted_reset, ShellDialect::Bash).unwrap();
    let fitted_reset_lowered = lower_to_intent(&fitted_reset_program, ShellDialect::Bash);
    assert!(
        fitted_reset_lowered.intents.iter().all(|intent| {
            !intent.effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("evidence")
                )
            })
        }),
        "fitted reset trap must not overflow or double-charge: {:?}",
        fitted_reset_lowered
            .intents
            .iter()
            .filter(|intent| intent.has_unknown())
            .collect::<Vec<_>>()
    );
    let fitted_reset_trap = fitted_reset_lowered
        .intents
        .iter()
        .rev()
        .find(|intent| intent.program == "trap")
        .expect("fitted reset trap intent missing");
    assert_eq!(fitted_reset_trap.env_keys, vec!["ABC".to_string()]);
    assert!(
        fitted_reset_trap.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString && redirect.target == "$(...)"
        }),
        "fitted reset redirects must remain structured: {:?}",
        fitted_reset_trap.redirects
    );
    assert!(fitted_reset_lowered.intents.iter().any(|intent| {
        intent
            .redirects
            .iter()
            .any(|redirect| redirect.is_write && redirect.target == "out")
            && intent.affected_paths().iter().any(|path| path == "out")
    }));
}

#[test]
fn truncated_trap_prefix_key_evidence_is_distinguished_from_inheritance() {
    let huge_key = "A".repeat(524_289);
    let truncated_action =
        "environment variable mutation from assignment with truncated key evidence";
    let inherited_action = "inherit environment variable mutation from prior assignment";

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.effects.contains("env_mutation") && context.env_keys.isEmpty()
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Oversized key only: the original assignment evidence was truncated, so
    // the resulting empty-key marker must not claim inheritance from a prior
    // assignment while keeping Cedar's empty-key env_mutation marker semantics.
    let reset_script = format!("{huge_key}=1 trap - EXIT");
    let reset_program = parse_script(&reset_script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("oversized-key reset trap should parse: {err}"));
    let reset_lowered = lower_to_intent(&reset_program, ShellDialect::Bash);
    let reset_trap = reset_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap")
        .expect("reset trap intent must lower");
    assert!(reset_trap.env_keys.is_empty());
    assert!(reset_trap
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { keys } if keys.is_empty())));
    assert!(reset_trap.has_unknown());
    let reset_actions = reset_trap.describe_actions();
    assert!(
        reset_actions
            .iter()
            .any(|action| action == truncated_action),
        "truncated original evidence must be described as truncated: {reset_actions:?}"
    );
    assert!(
        reset_actions
            .iter()
            .all(|action| !action.contains("inherit")),
        "truncated original evidence must not claim inheritance: {reset_actions:?}"
    );
    let reset_eval = engine.evaluate(&reset_script, ShellDialect::Bash).unwrap();
    assert!(
        reset_eval.allowed,
        "Cedar must still observe empty-key env_mutation marker: {:?}",
        reset_eval.commands
    );
    assert!(
        !reset_eval
            .all_actions
            .iter()
            .any(|action| action.contains("inherit")),
        "all_actions must not claim inheritance for truncated evidence: {:?}",
        reset_eval.all_actions
    );
    assert!(
        reset_eval
            .all_actions
            .iter()
            .any(|action| action.contains(truncated_action)),
        "all_actions must retain truncated evidence wording: {:?}",
        reset_eval.all_actions
    );

    // Handler carrier with oversized key only: first command is truncated
    // original evidence, later handler commands remain genuinely inherited
    // key-free markers.
    let handler_script = format!("{huge_key}=1 trap 'echo first; echo second' EXIT");
    let handler_eval = engine
        .evaluate(&handler_script, ShellDialect::Bash)
        .unwrap();
    let echoes: Vec<_> = handler_eval
        .commands
        .iter()
        .filter(|command| command.program == "echo")
        .collect();
    assert_eq!(echoes.len(), 2);
    assert!(
        echoes[0]
            .actions
            .iter()
            .any(|action| action == truncated_action),
        "first handler intent must describe truncated original evidence: {:?}",
        echoes[0].actions
    );
    assert!(
        echoes[0]
            .actions
            .iter()
            .all(|action| !action.contains("inherit")),
        "first handler intent must not claim inheritance: {:?}",
        echoes[0].actions
    );
    assert!(
        echoes[1]
            .actions
            .iter()
            .any(|action| action == inherited_action),
        "later handler intent must keep inherited marker wording: {:?}",
        echoes[1].actions
    );
    assert!(
        echoes[1]
            .actions
            .iter()
            .all(|action| !action.contains("truncated")),
        "later handler intent must not claim original truncation: {:?}",
        echoes[1].actions
    );

    // Mixed oversized plus valid keys: the first intent carries the real key
    // plus overflow Unknown; later intents inherit with key-free wording.
    let mixed_script = format!("{huge_key}=1 X=two trap 'echo first; echo second' EXIT");
    let mixed_eval = engine.evaluate(&mixed_script, ShellDialect::Bash).unwrap();
    let mixed_echoes: Vec<_> = mixed_eval
        .commands
        .iter()
        .filter(|command| command.program == "echo")
        .collect();
    assert_eq!(mixed_echoes.len(), 2);
    assert!(
        mixed_echoes[0]
            .actions
            .iter()
            .any(|action| action == "set/unset environment variable(s): X"),
        "first mixed handler intent must keep the valid key: {:?}",
        mixed_echoes[0].actions
    );
    assert!(
        mixed_echoes[0]
            .actions
            .iter()
            .all(|action| !action.contains("inherit")),
        "first mixed handler intent must not claim inheritance: {:?}",
        mixed_echoes[0].actions
    );
    assert!(
        mixed_echoes[1]
            .actions
            .iter()
            .any(|action| action == inherited_action),
        "later mixed handler intent must keep inherited wording: {:?}",
        mixed_echoes[1].actions
    );
    assert!(
        mixed_eval
            .all_actions
            .iter()
            .any(|action| action.contains("truncated key evidence") || action.contains("X")),
        "mixed actions must retain key and overflow evidence: {:?}",
        mixed_eval.all_actions
    );
}

#[test]
fn sibling_redirect_substitution_metadata_defers_to_effectful_targets() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Seven saturating here-strings plus 131,071 emoji leave eight synthesis
    // bytes. The nested write `out` needs six bytes, and the sibling prefix key
    // `ABC` also needs six; nested effectful targets across the enclosing
    // redirect must reserve first so known writes survive and metadata overflows.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, order) in [
        (
            "trap - EXIT <<< \"$(ABC=1 trap - EXIT)$(>out)\"",
            "prefix_before_out",
        ),
        (
            "trap - EXIT <<< \"$(>out)$(ABC=1 trap - EXIT)\"",
            "out_before_prefix",
        ),
        (
            "trap - EXIT <<< \"$(ABC=1 trap - EXIT)$(XYZ=1 trap - EXIT)$(>out)\"",
            "prefix_before_out",
        ),
        (
            "trap - EXIT <<< \"$(ABC=1 trap - EXIT)\" <<< \"$(>out)\"",
            "prefix_before_out",
        ),
        (
            "trap - EXIT <<< \"$(ABC=1 trap - EXIT <<< \"$(>out)\")\"",
            "prefix_before_out",
        ),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (out_index, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive sibling prefix charging: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        let prefix_index = lowered
            .intents
            .iter()
            .position(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("prefix assignment evidence")
                    )
                })
            })
            .unwrap_or_else(|| {
                panic!(
                    "sibling prefix metadata must overflow fail closed: {tail}: {:?}",
                    lowered.intents
                )
            });
        if order == "prefix_before_out" {
            assert!(
                prefix_index < out_index,
                "prefix carrier must emit before later nested write: {tail}: {prefix_index} vs {out_index}"
            );
        } else {
            assert!(
                out_index < prefix_index,
                "nested write must emit before later prefix carrier: {tail}: {out_index} vs {prefix_index}"
            );
        }
        let marker_count = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .filter(|redirect| redirect.target.contains("truncated"))
            .count();
        assert!(
            marker_count >= 1,
            "overflowed enclosing redirect metadata must keep a bounded marker: {tail}"
        );
        for intent in &lowered.intents {
            for redirect in &intent.redirects {
                if redirect.target.contains("truncated") {
                    assert!(
                        redirect.target.len() < 1024,
                        "overflow marker must stay bounded: {tail}: {:?}",
                        redirect.target
                    );
                }
            }
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        assert!(
            lowered.intents.iter().any(|intent| intent.has_unknown()),
            "overflowed sibling metadata must fail closed: {tail}"
        );
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside sibling prefix/redirect overflow: {tail}: {:?}",
            result.violations
        );
    }

    // Twelve remaining bytes fit nested `out` (6) plus prefix `ABC` (6) but not
    // the enclosing here-string metadata (24): pre-reservation must not
    // double-charge `out`, and prefix evidence must survive.
    let twelve_near = format!("{}ab", "😀".repeat(131_070));
    let twelve_tail = "trap - EXIT <<< \"$(ABC=1 trap - EXIT)$(>out)\"";
    let twelve_script = build(&twelve_near, twelve_tail);
    let twelve_program = parse_script(&twelve_script, ShellDialect::Bash)
        .expect("twelve-byte near-exhausted sibling redirect script should parse");
    let twelve_lowered = lower_to_intent(&twelve_program, ShellDialect::Bash);
    assert!(
        twelve_lowered.intents.iter().all(|intent| {
            !intent.effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("prefix assignment evidence")
                )
            })
        }),
        "fitted prefix evidence must not overflow or double-charge: {:?}",
        twelve_lowered
            .intents
            .iter()
            .filter(|intent| intent.has_unknown())
            .collect::<Vec<_>>()
    );
    let twelve_trap = twelve_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap" && !intent.env_keys.is_empty())
        .expect("fitted inner trap prefix carrier missing");
    assert_eq!(twelve_trap.env_keys, vec!["ABC".to_string()]);
    assert!(twelve_lowered.intents.iter().any(|intent| {
        intent
            .redirects
            .iter()
            .any(|redirect| redirect.is_write && redirect.target == "out")
            && intent.affected_paths().iter().any(|path| path == "out")
    }));
    assert!(
        twelve_lowered
            .intents
            .iter()
            .any(|intent| intent.has_unknown()),
        "enclosing metadata still fails closed within twelve-byte budget"
    );

    // Thirty-six remaining bytes fit the enclosing here-string (24), prefix
    // `ABC` (6), and nested `out` (6) exactly, proving each reservation is
    // charged once.
    let exact_near = format!("{}ab", "😀".repeat(131_067));
    let exact_script = build(&exact_near, twelve_tail);
    let exact_program = parse_script(&exact_script, ShellDialect::Bash)
        .expect("exact-fit sibling redirect script should parse");
    let exact_lowered = lower_to_intent(&exact_program, ShellDialect::Bash);
    assert!(
        exact_lowered
            .intents
            .iter()
            .all(|intent| !intent.has_unknown()),
        "exact-fit sibling redirect budget must not overflow: {:?}",
        exact_lowered
            .intents
            .iter()
            .filter(|intent| intent.has_unknown())
            .collect::<Vec<_>>()
    );
    let exact_trap = exact_lowered
        .intents
        .iter()
        .find(|intent| intent.program == "trap" && !intent.env_keys.is_empty())
        .expect("exact-fit inner trap prefix carrier missing");
    assert_eq!(exact_trap.env_keys, vec!["ABC".to_string()]);
    assert!(exact_lowered.intents.iter().any(|intent| {
        intent
            .redirects
            .iter()
            .any(|redirect| redirect.is_write && redirect.target == "out")
            && intent.affected_paths().iter().any(|path| path == "out")
    }));
    assert!(exact_lowered.intents.iter().any(|intent| {
        intent.redirects.iter().any(|redirect| {
            redirect.kind == RedirectKind::HereString && redirect.target == "$(...)$(...)"
        })
    }));
    let exact_result = engine
        .check(&exact_script, ShellDialect::Bash)
        .expect("exact-fit sibling Cedar check must complete");
    assert!(
        exact_result.allowed,
        "Cedar must observe fitted out path without overflow: {:?}",
        exact_result.violations
    );
}

#[test]
fn ordinary_command_redirect_targets_reserve_before_sibling_metadata() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Seven saturating here-strings plus 131,071 emoji leave eight synthesis
    // bytes. The nested write `out` needs six bytes and prefix key `ABC` also
    // needs six; ordinary-command redirect target substitutions must pre-scan
    // so the known write survives and prefix evidence overflows.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, order) in [
        (
            "echo hi <<< \"$(ABC=1 trap - EXIT)$(>out)\"",
            "prefix_before_out",
        ),
        (
            "echo hi <<< \"$(>out)$(ABC=1 trap - EXIT)\"",
            "out_before_prefix",
        ),
        (
            "echo \"$(ABC=1 trap - EXIT)\" <<< \"$(>out)\"",
            "prefix_before_out",
        ),
        (
            "echo hi 2>&1 <<< \"$(ABC=1 trap - EXIT)$(>out)\"",
            "prefix_before_out",
        ),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (out_index, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive sibling prefix charging: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        let prefix_index = lowered
            .intents
            .iter()
            .position(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("prefix assignment evidence")
                    )
                })
            })
            .unwrap_or_else(|| panic!("sibling prefix metadata must overflow fail closed: {tail}"));
        if order == "prefix_before_out" {
            assert!(
                prefix_index < out_index,
                "prefix carrier must emit before later nested write: {tail}: {prefix_index} vs {out_index}"
            );
        } else {
            assert!(
                out_index < prefix_index,
                "nested write must emit before later prefix carrier: {tail}: {out_index} vs {prefix_index}"
            );
        }
        let command_index = lowered
            .intents
            .iter()
            .position(|intent| intent.program == "echo")
            .unwrap_or_else(|| panic!("ordinary command intent missing: {tail}"));
        assert!(
            out_index < command_index,
            "redirect target substitution must emit before its ordinary command intent: {tail}"
        );
        for intent in &lowered.intents {
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside overflowing prefix metadata: {tail}: {:?}",
            result.violations
        );
    }

    // Twelve remaining bytes fit nested `out` (6) plus prefix `ABC` (6) exactly,
    // proving the redirect target reservation is charged once.
    let exact_near = format!("{}ab", "😀".repeat(131_070));
    for tail in [
        "echo hi <<< \"$(ABC=1 trap - EXIT)$(>out)\"",
        "echo hi <<< \"$(>out)$(ABC=1 trap - EXIT)\"",
        "echo \"$(ABC=1 trap - EXIT)\" <<< \"$(>out)\"",
    ] {
        let script = build(&exact_near, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("exact-fit {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            lowered.intents.iter().all(|intent| !intent.has_unknown()),
            "exact-fit ordinary redirect target must not overflow or double-charge: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .filter(|intent| intent.has_unknown())
                .collect::<Vec<_>>()
        );
        let trap = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap" && !intent.env_keys.is_empty())
            .unwrap_or_else(|| panic!("fitted inner trap prefix carrier missing: {tail}"));
        assert_eq!(trap.env_keys, vec!["ABC".to_string()], "{tail}");
        assert!(lowered.intents.iter().any(|intent| {
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.is_write && redirect.target == "out")
                && intent.affected_paths().iter().any(|path| path == "out")
        }));
    }
}

#[test]
fn ordinary_command_words_reserve_effectful_targets_across_substitutions() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Seven saturating here-strings plus 131,071 emoji leave eight synthesis
    // bytes. The nested write `out` needs six bytes and the sibling trap prefix
    // key `ABC` also needs six; ordinary command-word substitutions must
    // pre-scan command-wide effectful targets so the known write survives and
    // prefix evidence overflows.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, order) in [
        ("echo \"$(ABC=1 trap - EXIT)$(>out)\"", "prefix_before_out"),
        ("echo \"$(>out)$(ABC=1 trap - EXIT)\"", "out_before_prefix"),
        (
            "echo hi \"$(ABC=1 trap - EXIT)\" \"$(>out)\"",
            "prefix_before_out",
        ),
        (
            "X=$(ABC=1 trap - EXIT) echo \"$(>out)\"",
            "prefix_before_out",
        ),
        ("$(ABC=1 trap - EXIT) \"$(>out)\"", "prefix_before_out"),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (out_index, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive sibling prefix charging: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        let prefix_index = lowered
            .intents
            .iter()
            .position(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("prefix assignment evidence")
                    )
                })
            })
            .unwrap_or_else(|| panic!("sibling prefix metadata must overflow fail closed: {tail}"));
        if order == "prefix_before_out" {
            assert!(
                prefix_index < out_index,
                "prefix carrier must emit before later nested write: {tail}: {prefix_index} vs {out_index}"
            );
        } else {
            assert!(
                out_index < prefix_index,
                "nested write must emit before later prefix carrier: {tail}: {out_index} vs {prefix_index}"
            );
        }
        let command_index = lowered
            .intents
            .iter()
            .position(|intent| intent.program == "echo" || intent.program.contains("$("))
            .unwrap_or_else(|| panic!("ordinary command intent missing: {tail}"));
        assert!(
            out_index < command_index,
            "command-word substitution must emit before its ordinary command intent: {tail}"
        );
        for intent in &lowered.intents {
            for redirect in &intent.redirects {
                if redirect.target.contains("truncated") {
                    assert!(
                        redirect.target.len() < 1024,
                        "overflow marker must stay bounded: {tail}: {:?}",
                        redirect.target
                    );
                }
            }
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside overflowing prefix metadata: {tail}: {:?}",
            result.violations
        );
    }

    // Twelve remaining bytes fit nested `out` (6) plus prefix `ABC` (6) exactly,
    // proving command-wide pre-scan reservations are charged once.
    let exact_near = format!("{}ab", "😀".repeat(131_070));
    for (tail, expect_unmodeled_program) in [
        ("echo \"$(ABC=1 trap - EXIT)$(>out)\"", false),
        ("echo \"$(>out)$(ABC=1 trap - EXIT)\"", false),
        ("echo hi \"$(ABC=1 trap - EXIT)\" \"$(>out)\"", false),
        ("X=$(ABC=1 trap - EXIT) echo \"$(>out)\"", false),
        ("$(ABC=1 trap - EXIT) \"$(>out)\"", true),
    ] {
        let script = build(&exact_near, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("exact-fit {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        if expect_unmodeled_program {
            // A command-substitution program is an unmodeled external command,
            // but the exact budget must still leave no metadata overflow.
            assert!(
                lowered.intents.iter().all(|intent| {
                    intent.effects.iter().all(|effect| match effect {
                        Effect::Unknown { reason } => {
                            reason.contains("is not fully modeled by the catalog")
                        }
                        _ => true,
                    })
                }),
                "exact-fit program-word target must not overflow or double-charge: {tail}: {:?}",
                lowered
                    .intents
                    .iter()
                    .filter(|intent| intent.has_unknown())
                    .collect::<Vec<_>>()
            );
        } else {
            assert!(
                lowered.intents.iter().all(|intent| !intent.has_unknown()),
                "exact-fit command-word target must not overflow or double-charge: {tail}: {:?}",
                lowered
                    .intents
                    .iter()
                    .filter(|intent| intent.has_unknown())
                    .collect::<Vec<_>>()
            );
        }
        let trap = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap" && !intent.env_keys.is_empty())
            .unwrap_or_else(|| panic!("fitted inner trap prefix carrier missing: {tail}"));
        assert_eq!(trap.env_keys, vec!["ABC".to_string()], "{tail}");
        assert!(lowered.intents.iter().any(|intent| {
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.is_write && redirect.target == "out")
                && intent.affected_paths().iter().any(|path| path == "out")
        }));
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| {
                panic!("Cedar evaluation for exact-fit {tail} must complete: {err}")
            });
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out for exact-fit: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for exact-fit {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path in exact-fit command-word budget: {tail}: {:?}",
            result.violations
        );
    }
}

#[test]
fn standalone_compound_header_words_reserve_effectful_targets() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Seven saturating here-strings plus 131,071 emoji leave eight synthesis
    // bytes. The nested write `out` needs six bytes and the sibling trap prefix
    // key `ABC` also needs six; standalone extended-test, loop-item, and case
    // header words must pre-scan sibling effectful targets so the known write
    // survives and prefix evidence overflows.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, order) in [
        (
            r#"[[ -n "$(ABC=1 trap - EXIT)$(>out)" ]]"#,
            "prefix_before_out",
        ),
        (
            r#"[[ -n "$(>out)$(ABC=1 trap - EXIT)" ]]"#,
            "out_before_prefix",
        ),
        (
            r#"[[ "$(ABC=1 trap - EXIT)" == "$(>out)" ]]"#,
            "prefix_before_out",
        ),
        (
            r#"for x in "$(ABC=1 trap - EXIT)$(>out)"; do :; done"#,
            "prefix_before_out",
        ),
        (
            r#"for x in "$(ABC=1 trap - EXIT)" "$(>out)"; do :; done"#,
            "prefix_before_out",
        ),
        (
            r#"for x in "$(>out)" "$(ABC=1 trap - EXIT)"; do :; done"#,
            "out_before_prefix",
        ),
        (
            r#"select x in "$(ABC=1 trap - EXIT)" "$(>out)"; do :; done"#,
            "prefix_before_out",
        ),
        (
            r#"case "$(ABC=1 trap - EXIT)" in "$(>out)") ;; esac"#,
            "prefix_before_out",
        ),
        (
            r#"case x in "$(ABC=1 trap - EXIT)"|"$(>out)") ;; esac"#,
            "prefix_before_out",
        ),
        (
            r#"case x in "$(>out)"|"$(ABC=1 trap - EXIT)") ;; esac"#,
            "out_before_prefix",
        ),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (out_index, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive sibling prefix charging: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        let prefix_index = lowered
            .intents
            .iter()
            .position(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("prefix assignment evidence")
                    )
                })
            })
            .unwrap_or_else(|| panic!("sibling prefix metadata must overflow fail closed: {tail}"));
        if order == "prefix_before_out" {
            assert!(
                prefix_index < out_index,
                "prefix carrier must emit before later nested write: {tail}: {prefix_index} vs {out_index}"
            );
        } else {
            assert!(
                out_index < prefix_index,
                "nested write must emit before later prefix carrier: {tail}: {out_index} vs {prefix_index}"
            );
        }
        for intent in &lowered.intents {
            for redirect in &intent.redirects {
                assert!(
                    !redirect.target.contains("truncated"),
                    "effectful write target must not truncate under overflow: {tail}: {:?}",
                    redirect.target
                );
            }
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside overflowing prefix metadata: {tail}: {:?}",
            result.violations
        );
    }

    // Twelve remaining bytes fit nested `out` (6) plus prefix `ABC` (6)
    // exactly, proving header word reservations are charged once.
    let exact_near = format!("{}ab", "😀".repeat(131_070));
    for tail in [
        r#"[[ -n "$(ABC=1 trap - EXIT)$(>out)" ]]"#,
        r#"for x in "$(ABC=1 trap - EXIT)" "$(>out)"; do :; done"#,
        r#"select x in "$(>out)" "$(ABC=1 trap - EXIT)"; do :; done"#,
        r#"case "$(ABC=1 trap - EXIT)" in "$(>out)") ;; esac"#,
        r#"case x in "$(ABC=1 trap - EXIT)"|"$(>out)") ;; esac"#,
    ] {
        let script = build(&exact_near, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("exact-fit {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            lowered.intents.iter().all(|intent| !intent.has_unknown()),
            "exact-fit header word targets must not overflow or double-charge: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .filter(|intent| intent.has_unknown())
                .collect::<Vec<_>>()
        );
        let trap = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "trap" && !intent.env_keys.is_empty())
            .unwrap_or_else(|| panic!("fitted inner trap prefix carrier missing: {tail}"));
        assert_eq!(trap.env_keys, vec!["ABC".to_string()], "{tail}");
        assert!(
            lowered.intents.iter().any(|intent| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
                    && intent.affected_paths().iter().any(|path| path == "out")
            }),
            "fitted header word write out missing: {tail}"
        );
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for exact-fit {tail} failed: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out for exact-fit: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for exact-fit {tail} failed: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path in exact-fit header word budget: {tail}: {:?}",
            result.violations
        );
    }
}

#[test]
fn enclosing_redirect_targets_pre_reserve_nested_writes_before_body_metadata() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect && !context.affected_paths.contains("out")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Eight remaining bytes: the body here-string `<<< ok` needs four and
    // nested `>out` needs six. Enclosing redirect targets must pre-reserve
    // nested writes before descending into compound/trap bodies so `out`
    // survives and body/enclosing metadata fails closed.
    let near_exhausted = "😀".repeat(131_071);
    for tail in [
        "{ <<< ok; } <<< \"$(>out)\"",
        "{ <<< ok; } <<< top <<< \"$(>out)\"",
        "{ <<< ok; } <<< \"$(>out)\" <<< top",
        "trap '<<< ok' EXIT <<< \"$(>out)\"",
        "trap '<<< ok' EXIT <<< top <<< \"$(>out)\"",
        "trap '<<< ok' EXIT <<< \"$(>out)\" <<< top",
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (out_index, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive body metadata: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        let body_index = lowered
            .intents
            .iter()
            .position(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| panic!("body redirect-only intent missing: {tail}"));
        assert!(
            body_index < out_index,
            "body intent must still emit before enclosing target substitutions: {tail}: {body_index} vs {out_index}"
        );
        assert!(
            lowered
                .intents
                .iter()
                .flat_map(|intent| intent.redirects.iter())
                .any(|redirect| {
                    !redirect.is_write
                        && redirect.target.contains("truncated")
                        && redirect.target.len() < 1024
                }),
            "overflowed body/enclosing metadata must keep a bounded marker: {tail}"
        );
        assert!(
            lowered.intents.iter().any(|intent| intent.has_unknown()),
            "overflowed metadata must fail closed: {tail}"
        );
        for intent in &lowered.intents {
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024 && reason.contains("redirect evidence"),
                        "Unknown evidence must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside overflowing body metadata: {tail}: {:?}",
            result.violations
        );
    }

    // Ten remaining bytes fit nested `out` (6) and body `<<< ok` metadata (4)
    // exactly for metadata-only compounds (their effect-free enclosing
    // redirect metadata is discarded), while trap metadata survives.
    let compound_exact_near = format!("{}abcdefghijklmno", "😀".repeat(131_067));
    // Twenty-two remaining bytes fit nested `out` (6), body `<<< ok` metadata
    // (4), and enclosing trap `<<< "$(>out)"` normalized display `"$(...)"`
    // metadata (12) exactly; double-charging the nested target reservation
    // would overflow.
    let trap_exact_near = format!("{}abcdefghi", "😀".repeat(131_067));
    for (near_target, tail, expect_enclosing) in [
        (
            compound_exact_near.as_str(),
            "{ <<< ok; } <<< \"$(>out)\"",
            false,
        ),
        (
            compound_exact_near.as_str(),
            "{ <<< ok; } <<< \"$(>out)\" <<< top",
            false,
        ),
        (
            trap_exact_near.as_str(),
            "trap '<<< ok' EXIT <<< \"$(>out)\"",
            true,
        ),
    ] {
        let script = build(near_target, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("exact-fit {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        assert!(
            lowered.intents.iter().all(|intent| !intent.has_unknown()),
            "exact-fit enclosing/body budget must not overflow or double-charge: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .filter(|intent| intent.has_unknown())
                .collect::<Vec<_>>()
        );
        assert!(
            lowered.intents.iter().any(|intent| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
                    && intent.affected_paths().iter().any(|path| path == "out")
            }),
            "exact-fit nested write out must remain structured: {tail}"
        );
        assert!(
            lowered
                .intents
                .iter()
                .flat_map(|intent| intent.redirects.iter())
                .any(|redirect| {
                    redirect.kind == RedirectKind::HereString && redirect.target == "ok"
                }),
            "exact-fit body here-string metadata must be retained: {tail}"
        );
        let enclosing_here_string_retained = lowered
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .any(|redirect| {
                redirect.kind == RedirectKind::HereString && redirect.target == "$(...)"
            });
        if expect_enclosing {
            assert!(
                enclosing_here_string_retained,
                "exact-fit enclosing here-string metadata must be retained: {tail}"
            );
        } else {
            assert!(
                !enclosing_here_string_retained,
                "metadata-only compound redirect evidence must stay discarded: {tail}"
            );
        }
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path in exact-fit enclosing/body budget: {tail}: {:?}",
            result.violations
        );
    }
}

#[test]
fn descriptor_redirect_descriptions_omit_arbitrary_operands_and_keep_raw_targets() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    for (script, fd, kind, target, expected_action) in [
        (
            "2>&'url=https://alice:password@example.org/report?token=secret'",
            Some(2),
            RedirectKind::DupOut,
            "url=https://alice:password@example.org/report?token=secret",
            "apply redirects: 2>& <descriptor operand omitted>",
        ),
        (
            "3>&\"password@example.org?token=secret\"",
            Some(3),
            RedirectKind::DupOut,
            "password@example.org?token=secret",
            "apply redirects: 3>& <descriptor operand omitted>",
        ),
        (
            "2<&'url=https://alice:password@example.org/report?token=secret'",
            Some(2),
            RedirectKind::DupIn,
            "url=https://alice:password@example.org/report?token=secret",
            "apply redirects: 2<& <descriptor operand omitted>",
        ),
        (
            "2>&word",
            Some(2),
            RedirectKind::DupOut,
            "word",
            "apply redirects: 2>& <descriptor operand omitted>",
        ),
        (
            "3>&notes",
            Some(3),
            RedirectKind::DupOut,
            "notes",
            "apply redirects: 3>& <descriptor operand omitted>",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("descriptor operand script should parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let redirect_intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .unwrap_or_else(|| panic!("descriptor redirect must lower to :redirect: {script}"));
        assert_eq!(redirect_intent.redirects.len(), 1, "{script}");
        assert_eq!(redirect_intent.redirects[0].fd, fd, "{script}");
        assert_eq!(redirect_intent.redirects[0].kind, kind, "{script}");
        assert_eq!(
            redirect_intent.redirects[0].target, target,
            "structured descriptor operand must remain raw: {script}"
        );

        let evaluation = engine
            .evaluate(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("descriptor script should evaluate: {script}: {err}"));
        assert_eq!(
            evaluation.commands[0].actions,
            vec![expected_action.to_string()],
            "arbitrary descriptor operand must be omitted from actions: {script}"
        );
        assert_eq!(
            evaluation.all_actions,
            vec![format!(":redirect: {expected_action}")],
            "arbitrary descriptor operand must be omitted from all_actions: {script}"
        );
        assert!(
            evaluation
                .intent_ir
                .intents
                .iter()
                .flat_map(|intent| intent.redirects.iter())
                .any(|redirect| redirect.kind == kind && redirect.target == target),
            "structured descriptor target must stay policy-visible: {script}"
        );
        let actions = evaluation.all_actions.join(" ");
        for forbidden in ["alice", "password", "token=secret", "example.org"] {
            if target.contains(forbidden) {
                assert!(
                    !actions.contains(forbidden),
                    "descriptor description leaked `{forbidden}`: {script}: {actions}"
                );
            }
        }
    }

    // Oversized digit operands are not representable descriptor numbers: they
    // must use the bounded omitted-operand description instead of reproducing
    // the payload in actions/all_actions, while the raw structured target stays
    // policy-visible.
    let huge_digits = "9".repeat(100_000);
    let huge_script = format!("2>&'{huge_digits}'");
    let huge_program = parse_script(&huge_script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("huge digit descriptor script should parse: {err}"));
    let huge_lowered = lower_to_intent(&huge_program, ShellDialect::Bash);
    let huge_redirect = huge_lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .expect("huge digit descriptor redirect must lower to :redirect");
    assert_eq!(huge_redirect.redirects.len(), 1);
    assert_eq!(huge_redirect.redirects[0].fd, Some(2));
    assert_eq!(huge_redirect.redirects[0].kind, RedirectKind::DupOut);
    assert_eq!(
        huge_redirect.redirects[0].target, huge_digits,
        "structured huge digit descriptor operand must remain raw"
    );
    let huge_evaluation = engine
        .evaluate(&huge_script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("huge digit descriptor script should evaluate: {err}"));
    assert_eq!(
        huge_evaluation.commands[0].actions,
        vec!["apply redirects: 2>& <descriptor operand omitted>".to_string()],
        "huge digit operand must use bounded omitted-operand description"
    );
    assert_eq!(
        huge_evaluation.all_actions,
        vec![":redirect: apply redirects: 2>& <descriptor operand omitted>".to_string()],
        "huge digit operand must be omitted from all_actions"
    );
    assert!(
        huge_evaluation
            .all_actions
            .iter()
            .all(|action| action.len() < 1024 && !action.contains(&huge_digits)),
        "huge digit operand must not be reproduced in actions"
    );
    assert!(
        huge_evaluation
            .intent_ir
            .intents
            .iter()
            .flat_map(|intent| intent.redirects.iter())
            .any(|redirect| redirect.kind == RedirectKind::DupOut && redirect.target == huge_digits),
        "structured huge digit descriptor target must stay policy-visible"
    );

    // Ordinary descriptor numbers and close/move syntax remain readable.
    for (script, expected_action) in [
        ("2>&1", "apply redirects: 2>&1"),
        ("2>&01", "apply redirects: 2>&01"),
        ("2>&4294967295", "apply redirects: 2>&4294967295"),
        (">&2", "apply redirects: >&2"),
        (r#">&-"#, "apply redirects: >&-"),
        ("2>&-", "apply redirects: 2>&-"),
        ("1>&2-", "apply redirects: 1>&2-"),
        ("2<&0", "apply redirects: 2<&0"),
    ] {
        let evaluation = engine
            .evaluate(script, ShellDialect::Bash)
            .unwrap_or_else(|err| {
                panic!("normal descriptor script should evaluate: {script}: {err}")
            });
        assert_eq!(
            evaluation.commands[0].actions,
            vec![expected_action.to_string()],
            "normal descriptor syntax must remain readable: {script}"
        );
        assert_eq!(
            evaluation.all_actions,
            vec![format!(":redirect: {expected_action}")],
            "normal descriptor syntax must remain readable in all_actions: {script}"
        );
    }
}

#[test]
fn redirect_overflow_network_marker_uses_reserved_unknown_evidence() {
    let huge = "a".repeat(524_288);
    let marker = "<truncated redirect target>";
    let engine = Abalone::new(ValidationSpec::from_policy(
        r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.domains.contains("<truncated redirect target>")
            };
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                !context.has_unknown
            };
        "#,
    ))
    .unwrap();

    // Exact repro: the first redirect exhausts the effectful target budget and
    // the second /dev/tcp network redirect overflows to the truncation marker.
    for (script, expect_send) in [
        (format!(">{huge} >/dev/tcp/example.org/443"), true),
        (format!(">{huge} >/dev/udp/example.org/53"), true),
        (format!(">{huge} < /dev/udp/example.org/53"), false),
    ] {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("oversized redirect-only script should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .expect("redirect-only overflow must emit a :redirect intent");
        assert_eq!(
            intent.has_network_send(),
            expect_send,
            "network send operation must survive truncation: {script}"
        );
        assert_eq!(
            intent.has_network_receive(),
            !expect_send,
            "network receive operation must survive truncation: {script}"
        );
        assert!(
            intent.redirects.iter().any(|redirect| {
                redirect.target == marker && redirect.network_operation.is_some()
            }),
            "overflowed network redirect must retain marker plus operation: {:?}",
            intent.redirects
        );
        assert!(
            intent.has_unknown(),
            "overflowed network redirect must fail closed: {script}"
        );
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.len() < 1024
            )),
            "overflow Unknown reason must remain bounded: {script}"
        );
        assert!(
            intent
                .network_domains()
                .iter()
                .all(|domain| domain == "unknown.invalid")
                && intent
                    .network_domains()
                    .iter()
                    .any(|domain| domain == "unknown.invalid"),
            "truncation marker must map to reserved unknown domain, not a fake host: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_targets().iter().all(|target| {
                target == "https://unknown.invalid/unresolved"
                    && !target.contains("truncated")
                    && !target.contains('<')
            }),
            "truncation marker must map to reserved unknown network target: {:?}",
            intent.network_targets()
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains(marker) && !actions.contains("truncated redirect"),
            "action descriptions must not classify the marker as a target: {actions}"
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| {
                panic!("Cedar check for oversized redirect must complete: {err}")
            });
        assert!(
            result.allowed,
            "Cedar must see Unknown and reserved domain but no marker-derived domain: {:?}",
            result.violations
        );
    }

    // Oversized targets themselves truncate during classification and must
    // preserve both send and receive network operations without fake hosts.
    for (script, expect_send) in [
        (format!(">/dev/tcp/{huge}/443"), true),
        (format!(">/dev/udp/{huge}/53"), true),
        (format!("</dev/tcp/{huge}/443"), false),
    ] {
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("oversized dev-network target should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .expect("oversized dev-network redirect must emit :redirect");
        assert_eq!(
            intent.has_network_send(),
            expect_send,
            "oversized target must preserve network operation: {}",
            &script[..32.min(script.len())]
        );
        assert_eq!(
            intent.has_network_receive(),
            !expect_send,
            "oversized target must preserve receive operation: {}",
            &script[..32.min(script.len())]
        );
        assert!(
            intent.redirects.iter().any(|redirect| {
                redirect.target == marker && redirect.network_operation.is_some()
            }),
            "oversized dev-network target must keep bounded marker: {:?}",
            intent.redirects
        );
        assert!(intent.has_unknown());
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "oversized dev-network target must not derive marker domain"
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "oversized dev-network target must use reserved unknown marker"
        );
    }

    // Dynamic hosts are policy-visible but not valid DNS names, so they must
    // not synthesize fake domains while still reporting Unknown.
    for (script, target_text, expect_send) in [
        (">/dev/tcp/$HOST/443", "/dev/tcp/$HOST/443", true),
        (">/dev/udp/${HOST}/53", "/dev/udp/$HOST/53", true),
        ("</dev/tcp/$HOST/443", "/dev/tcp/$HOST/443", false),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("dynamic dev-network target should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .expect("dynamic dev-network redirect must emit :redirect");
        assert_eq!(
            intent.has_network_send(),
            expect_send,
            "dynamic target must preserve network operation: {script}"
        );
        assert_eq!(
            intent.has_network_receive(),
            !expect_send,
            "dynamic target must preserve receive operation: {script}"
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == target_text),
            "dynamic target text must remain policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.network_domains().is_empty(),
            "dynamic host must not synthesize a fake domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.has_unknown(),
            "dynamic network target must fail closed: {script}"
        );
        assert!(intent.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("unresolved network target")
        )));
    }

    // Static /dev/tcp and /dev/udp targets retain their host/IP, port, and raw
    // target exactly, with no Unknown fallback.
    for (script, expect_send, domain, ip, port) in [
        (
            ">/dev/tcp/example.org/443",
            true,
            Some("example.org"),
            None,
            443,
        ),
        ("</dev/udp/192.0.2.1/53", false, None, Some("192.0.2.1"), 53),
        (
            ">out >/dev/tcp/example.org/443",
            true,
            Some("example.org"),
            None,
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("static dev-network target should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":redirect")
            .expect("static dev-network redirect must emit :redirect");
        assert_eq!(intent.has_network_send(), expect_send, "{script}");
        assert_eq!(intent.has_network_receive(), !expect_send, "{script}");
        if let Some(domain) = domain {
            assert_eq!(
                intent.network_domains(),
                vec![domain.to_string()],
                "{script}"
            );
        } else {
            assert!(intent.network_domains().is_empty(), "{script}");
        }
        if let Some(ip) = ip {
            assert_eq!(
                intent.network_ip_addresses(),
                vec![ip.to_string()],
                "{script}"
            );
        }
        assert!(intent.affected_ports().contains(&port), "{script}");
        assert!(
            intent
                .network_targets()
                .iter()
                .any(
                    |target| target.starts_with("/dev/") && target.contains("/443")
                        || target.starts_with("/dev/") && target.contains("/53")
                ),
            "{script}"
        );
        assert!(
            !intent.has_unknown(),
            "static network target must not fail closed: {script}: {:?}",
            intent.effects
        );
    }
}

#[test]
fn dynamic_trap_action_substitutions_reserve_effectful_targets() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect &&
            !context.affected_paths.contains("out") &&
            !context.redirect_targets.contains("<truncated redirect target>")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Seven saturating here-strings plus 131,071 emoji leave eight synthesis
    // bytes. The action here-string `<<< ok` needs four metadata bytes and the
    // nested write `>out` needs six; effectful targets across the whole
    // dynamic trap action word must reserve before lowering any substitution
    // so `out` survives regardless of substitution order, extra siblings, or
    // trap metadata overflow.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, expect_prefix_overflow) in [
        ("trap \"$(<<< ok)$(>out)\" EXIT", false),
        ("trap \"$(>out)$(<<< ok)\" EXIT", false),
        ("trap \"$(<<< ok)$(<<< top)$(>out)\" EXIT", false),
        ("trap \"$(>out)$(<<< ok)$(<<< top)\" EXIT", false),
        ("trap \"$(<<< ok)$(>out)$(>err)\" EXIT", false),
        ("trap $(<<< ok)$(>out) EXIT", false),
        ("ABC=1 trap \"$(<<< ok)$(>out)\" EXIT", true),
        ("trap \"$(<<< ok)$(>out)\" EXIT <<< ok", false),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (_, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known nested write path must survive action metadata: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known nested write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("redirect evidence")
                    )
                })
            }),
            "overflowed action metadata must fail closed with bounded Unknown: {tail}: {:?}",
            lowered.intents
        );
        if expect_prefix_overflow {
            assert!(
                lowered.intents.iter().any(|intent| {
                    intent.effects.iter().any(|effect| {
                        matches!(
                            effect,
                            Effect::Unknown { reason }
                                if reason.len() < 1024
                                    && reason.contains("prefix assignment evidence")
                        )
                    })
                }),
                "overflowed prefix evidence must stay bounded: {tail}: {:?}",
                lowered.intents
            );
        }
        if tail.contains("$(>err)") {
            assert!(
                lowered
                    .intents
                    .iter()
                    .flat_map(|intent| intent.redirects.iter())
                    .any(|redirect| redirect.target.contains("truncated")
                        && redirect.target.len() < 1024),
                "overflowing sibling effectful target must keep a bounded marker: {tail}"
            );
        }
        for intent in &lowered.intents {
            for redirect in &intent.redirects {
                if redirect.target.contains("truncated") {
                    assert!(
                        redirect.target.len() < 1024,
                        "overflow marker must stay bounded: {tail}: {:?}",
                        redirect.target
                    );
                }
            }
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside overflowing action metadata: {tail}: {:?}",
            result.violations
        );
    }
}

#[test]
fn trap_prefix_substitutions_reserve_action_targets() {
    let wide = "😀".repeat(131_072);
    assert_eq!(wide.len(), 524_288, "four-byte Unicode here-string target");
    let build = |near_target: &str, tail: &str| {
        let mut script = String::new();
        for _ in 0..7 {
            script.push_str(&format!("trap - EXIT <<< \"{wide}\"; "));
        }
        script.push_str(&format!("trap - EXIT <<< \"{near_target}\"; "));
        script.push_str(tail);
        script
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_write_redirect &&
            !context.affected_paths.contains("out") &&
            !context.redirect_targets.contains("<truncated redirect target>")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();

    // Eight remaining bytes: prefix substitution `X=$(<<< ok)` costs four
    // metadata bytes while the nested action write `>out` needs six. Prefix
    // assignment values and the action word must reserve effectful targets
    // together before either lowers, so `out` survives regardless of the
    // prefix metadata overflow.
    let near_exhausted = "😀".repeat(131_071);
    for (tail, expect_prefix_overflow) in [
        ("X=$(<<< ok) trap \"$(>out)\" EXIT", false),
        ("X=$(<<< ok) trap $(>out) EXIT", false),
        ("X=$(<<< ok) Y=$(<<< top) trap \"$(>out)\" EXIT", true),
        ("X=$(<<< ok) trap '>out' EXIT", false),
    ] {
        let script = build(&near_exhausted, tail);
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("near-exhausted {tail} should parse: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let out_intents: Vec<_> = lowered
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| {
                intent
                    .redirects
                    .iter()
                    .any(|redirect| redirect.is_write && redirect.target == "out")
            })
            .collect();
        assert_eq!(
            out_intents.len(),
            1,
            "nested write out must lower exactly once: {tail}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.program.clone())
                .collect::<Vec<_>>()
        );
        let (_, out_intent) = out_intents[0];
        assert!(
            out_intent.affected_paths().iter().any(|path| path == "out"),
            "known action write path must survive prefix metadata: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            out_intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, append } if !append && paths == &vec!["out".to_string()]
            )),
            "known action write effect must remain structured: {tail}: {:?}",
            out_intent.effects
        );
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024 && reason.contains("redirect evidence")
                    )
                })
            }),
            "overflowed prefix metadata must fail closed with bounded Unknown: {tail}: {:?}",
            lowered.intents
        );
        if expect_prefix_overflow {
            assert!(
                lowered.intents.iter().any(|intent| {
                    intent.effects.iter().any(|effect| {
                        matches!(
                            effect,
                            Effect::Unknown { reason }
                                if reason.len() < 1024
                                    && reason.contains("prefix assignment evidence")
                        )
                    })
                }),
                "overflowed prefix keys must stay bounded: {tail}: {:?}",
                lowered.intents
            );
        } else {
            assert!(
                lowered
                    .intents
                    .iter()
                    .any(|intent| intent.env_keys.iter().any(|key| key == "X")),
                "fitted prefix key must survive: {tail}: {:?}",
                lowered
                    .intents
                    .iter()
                    .map(|intent| &intent.env_keys)
                    .collect::<Vec<_>>()
            );
        }
        for intent in &lowered.intents {
            for redirect in &intent.redirects {
                if redirect.target.contains("truncated") {
                    assert!(
                        redirect.target.len() < 1024,
                        "overflow marker must stay bounded: {tail}: {:?}",
                        redirect.target
                    );
                }
            }
            for effect in &intent.effects {
                if let Effect::Unknown { reason } = effect {
                    assert!(
                        reason.len() < 1024,
                        "Unknown reason must stay bounded: {tail}: {reason}"
                    );
                }
            }
        }
        let evaluation = engine
            .evaluate(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar evaluation for {tail} must complete: {err}"));
        assert!(
            evaluation.commands.iter().any(|command| {
                command.program == ":redirect" && command.affected_paths.iter().any(|p| p == "out")
            }),
            "Cedar command context must keep affected_paths out: {tail}: {:?}",
            evaluation
                .commands
                .iter()
                .map(|command| (&command.program, &command.affected_paths))
                .collect::<Vec<_>>()
        );
        let result = engine
            .check(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check for {tail} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar must observe out path beside prefix metadata overflow: {tail}: {:?}",
            result.violations
        );
    }

    // Twelve remaining bytes fit the handler action write `out` (6), prefix
    // here-string metadata `ok` (4), and prefix key `X` (2) exactly, proving
    // the combined pre-scan reservation is charged once with no Unknown.
    let exact_near = format!("{}ab", "😀".repeat(131_070));
    let handler_tail = "X=$(<<< ok) trap '>out' EXIT";
    let handler_script = build(&exact_near, handler_tail);
    let handler_program = parse_script(&handler_script, ShellDialect::Bash)
        .expect("exact-fit trap prefix handler script should parse");
    let handler_lowered = lower_to_intent(&handler_program, ShellDialect::Bash);
    assert!(
        handler_lowered
            .intents
            .iter()
            .all(|intent| !intent.has_unknown()),
        "exact-fit trap prefix/handler action budget must not overflow or double-charge: {:?}",
        handler_lowered
            .intents
            .iter()
            .filter(|intent| intent.has_unknown())
            .collect::<Vec<_>>()
    );
    assert!(handler_lowered.intents.iter().any(|intent| {
        intent
            .redirects
            .iter()
            .any(|redirect| redirect.is_write && redirect.target == "out")
            && intent.affected_paths().iter().any(|path| path == "out")
            && intent.env_keys.iter().any(|key| key == "X")
    }));
    assert!(handler_lowered
        .intents
        .iter()
        .flat_map(|intent| intent.redirects.iter())
        .any(|redirect| redirect.kind == RedirectKind::HereString && redirect.target == "ok"));

    // Fourteen remaining bytes fit prefix write `pre` (6), action write `out`
    // (6), and prefix key `X` (2) exactly. Combined pre-reservation preserves
    // source emission order (prefix substitution, action substitution, trap)
    // without charging either nested write twice.
    let ordered_near = format!("{}a", "😀".repeat(131_070));
    let ordered_tail = "X=$(>pre) trap \"$(>out)\" EXIT";
    let ordered_script = build(&ordered_near, ordered_tail);
    let ordered_program = parse_script(&ordered_script, ShellDialect::Bash)
        .expect("exact-fit ordered trap prefix/action script should parse");
    let ordered_lowered = lower_to_intent(&ordered_program, ShellDialect::Bash);
    assert!(
        ordered_lowered.intents.iter().all(|intent| {
            intent.effects.iter().all(|effect| match effect {
                Effect::Unknown { reason } => {
                    reason.len() < 1024
                        && !reason.contains("redirect evidence")
                        && !reason.contains("prefix assignment evidence")
                }
                _ => true,
            })
        }),
        "exact-fit ordered trap budget must not overflow or double-charge: {:?}",
        ordered_lowered
            .intents
            .iter()
            .filter(|intent| intent.has_unknown())
            .collect::<Vec<_>>()
    );
    let pre_index = ordered_lowered
        .intents
        .iter()
        .position(|intent| {
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.is_write && redirect.target == "pre")
        })
        .expect("prefix write pre missing");
    let out_index = ordered_lowered
        .intents
        .iter()
        .position(|intent| {
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.is_write && redirect.target == "out")
        })
        .expect("action write out missing");
    let trap_index = ordered_lowered
        .intents
        .iter()
        .position(|intent| {
            intent.program == "trap"
                && intent
                    .intents
                    .iter()
                    .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. }))
        })
        .expect("dynamic trap intent missing");
    assert!(
        pre_index < out_index && out_index < trap_index,
        "intent emission order must remain prefix, action, trap: {pre_index}, {out_index}, {trap_index}"
    );
    assert!(ordered_lowered.intents[pre_index]
        .affected_paths()
        .iter()
        .any(|path| path == "pre"));
    assert!(ordered_lowered.intents[out_index]
        .affected_paths()
        .iter()
        .any(|path| path == "out"));
    assert!(ordered_lowered.intents[trap_index]
        .env_keys
        .iter()
        .any(|key| key == "X"));
}

#[test]
fn dev_network_static_host_aliases_preserve_domain_evidence() {
    for (script, expect_send, expected_domains, expected_ips, expected_port, expected_target) in [
        (
            "echo hi >/dev/tcp/db_service/5432",
            true,
            vec!["db_service"],
            Vec::<&str>::new(),
            5432,
            "/dev/tcp/db_service/5432",
        ),
        (
            "echo hi >/dev/tcp/db/5432",
            true,
            vec!["db"],
            Vec::<&str>::new(),
            5432,
            "/dev/tcp/db/5432",
        ),
        (
            "echo hi >/dev/tcp/DB_Service.Internal./5432",
            true,
            vec!["db_service.internal"],
            Vec::<&str>::new(),
            5432,
            "/dev/tcp/DB_Service.Internal./5432",
        ),
        (
            "echo hi >/dev/tcp/db-service/5432",
            true,
            vec!["db-service"],
            Vec::<&str>::new(),
            5432,
            "/dev/tcp/db-service/5432",
        ),
        (
            "echo hi >/dev/udp/192.0.2.1/53",
            true,
            Vec::<&str>::new(),
            vec!["192.0.2.1"],
            53,
            "/dev/udp/192.0.2.1/53",
        ),
        (
            "cat </dev/udp/192.0.2.1/53",
            false,
            Vec::<&str>::new(),
            vec!["192.0.2.1"],
            53,
            "/dev/udp/192.0.2.1/53",
        ),
        (
            "echo hi >/dev/tcp/[2001:db8::1]/443",
            true,
            Vec::<&str>::new(),
            vec!["2001:db8::1"],
            443,
            "/dev/tcp/[2001:db8::1]/443",
        ),
        (
            "cat </dev/tcp/2001:db8::1/443",
            false,
            Vec::<&str>::new(),
            vec!["2001:db8::1"],
            443,
            "/dev/tcp/2001:db8::1/443",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("static dev-network script should parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("static dev-network intent missing: {script}"));
        assert_eq!(intent.has_network_send(), expect_send, "{script}");
        assert_eq!(intent.has_network_receive(), !expect_send, "{script}");
        assert_eq!(
            intent.network_domains(),
            expected_domains
                .iter()
                .map(|domain| domain.to_string())
                .collect::<Vec<_>>(),
            "{script}"
        );
        assert_eq!(
            intent.network_ip_addresses(),
            expected_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>(),
            "{script}"
        );
        assert_eq!(intent.affected_ports(), vec![expected_port], "{script}");
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == expected_target),
            "raw dev-network target must remain policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            !intent.has_unknown(),
            "static dev-network host evidence must not silently fail closed: {script}: {:?}",
            intent.effects
        );
    }

    // Malformed static hosts must stay unresolved instead of publishing
    // arbitrary redirect text (queries, fragments, credentials, whitespace, or
    // empty/malformed labels) as a fabricated domain.
    for (script, raw_target, forbidden) in [
        (
            "> '/dev/tcp/db_service?note=placeholder/443'",
            "/dev/tcp/db_service?note=placeholder/443",
            "placeholder",
        ),
        (
            ">/dev/tcp/db_service#fragment/443",
            "/dev/tcp/db_service#fragment/443",
            "fragment",
        ),
        (
            ">/dev/tcp/db_service:443/443",
            "/dev/tcp/db_service:443/443",
            "db_service:443",
        ),
        (
            "> '/dev/tcp/db service/443'",
            "/dev/tcp/db service/443",
            "db service",
        ),
        (
            ">/dev/udp/db_service%20alias/53",
            "/dev/udp/db_service%20alias/53",
            "db_service%20alias",
        ),
        (">/dev/tcp/-bad/443", "/dev/tcp/-bad/443", "-bad"),
        (">/dev/tcp/bad-/443", "/dev/tcp/bad-/443", "bad-"),
        (
            ">/dev/tcp/.leading/443",
            "/dev/tcp/.leading/443",
            ".leading",
        ),
        (
            ">/dev/tcp/bad..alias/443",
            "/dev/tcp/bad..alias/443",
            "bad..alias",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("malformed dev-network script should parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("malformed dev-network intent missing: {script}"));
        assert!(intent.has_network_send(), "{script}");
        assert!(!intent.has_network_receive(), "{script}");
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "malformed host must map to reserved unknown domain, not a fake host: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "malformed host must use reserved unresolved target: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.has_unknown(),
            "malformed host must fail closed: {script}"
        );
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "malformed host must report bounded unresolved network target: {script}: {:?}",
            intent.effects
        );
        assert!(
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.target == raw_target),
            "structured raw redirect target must stay intact: {script}: {:?}",
            intent.redirects
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains(forbidden) && !actions.contains("unknown.invalid?"),
            "malformed host fragment must not leak into actions: {script}: {actions}"
        );
    }

    // Dynamic hosts must stay out of DNS domains and still fail closed with
    // bounded Unknown evidence rather than fabricating a hostname.
    for (script, target_fragment) in [
        (">/dev/tcp/$HOST/443", "$HOST"),
        ("</dev/udp/${HOST}/53", "$HOST"),
        (">/dev/tcp/$(printf db_service)/5432", "$"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("dynamic dev-network script should parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("dynamic dev-network intent missing: {script}"));
        assert!(
            intent.network_domains().is_empty(),
            "dynamic host must not fabricate DNS domains: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "dynamic host must not fabricate IP addresses: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains(target_fragment)),
            "dynamic network target text must stay policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.has_unknown(),
            "dynamic dev-network host must fail closed: {script}: {:?}",
            intent.effects
        );
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "dynamic dev-network host must report bounded unresolved network target: {script}: {:?}",
            intent.effects
        );
    }

    // Cedar domain policies must see static underscore/single-label aliases
    // and must not be altered by fabricated domains for dynamic hosts.
    let domain_engine = Abalone::new(ValidationSpec::from_policy(
        r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.domains.contains("db_service") ||
                context.domains.contains("db")
            };
        "#,
    ))
    .unwrap();
    for script in [
        "echo hi >/dev/tcp/db_service/5432",
        "echo hi >/dev/tcp/db/5432",
    ] {
        let result = domain_engine
            .check(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar domain check for {script} must complete: {err}"));
        assert!(
            !result.allowed,
            "Cedar domain policy must observe static alias for {script}: {:?}",
            result.violations
        );
    }
    for script in [
        "echo hi >/dev/tcp/other_service/5432",
        "echo hi >/dev/udp/192.0.2.1/53",
    ] {
        let result = domain_engine
            .check(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar domain check for {script} must complete: {err}"));
        assert!(
            result.allowed,
            "Cedar domain policy must not match unrelated static host for {script}: {:?}",
            result.violations
        );
    }
    let dynamic_domain_engine = Abalone::new(ValidationSpec::from_policy(
        r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.domains.contains("$HOST") ||
                context.domains.contains("HOST") ||
                context.domains.contains("db_service")
            };
        "#,
    ))
    .unwrap();
    for script in [
        "echo hi >/dev/tcp/$HOST/443",
        "echo hi >/dev/tcp/$(printf db_service)/5432",
    ] {
        let result = dynamic_domain_engine
            .check(script, ShellDialect::Bash)
            .unwrap_or_else(|err| {
                panic!("Cedar dynamic domain check for {script} must complete: {err}")
            });
        assert!(
            result.allowed,
            "Cedar domain policy must not be altered by fabricated dynamic domains for {script}: {:?}",
            result.violations
        );
    }
}

#[test]
fn dev_network_hosts_validate_complete_ip_and_ipv6_only_zones() {
    // Valid IPv4, IPv6, bracketed, zoned IPv6, and static alias hosts retain
    // their structured evidence without failing closed.
    for (script, expect_send, expected_domains, expected_ips, expected_port) in [
        (
            "echo hi >/dev/tcp/192.0.2.1/443",
            true,
            Vec::<&str>::new(),
            vec!["192.0.2.1"],
            443,
        ),
        (
            "cat </dev/udp/192.0.2.1/53",
            false,
            Vec::<&str>::new(),
            vec!["192.0.2.1"],
            53,
        ),
        (
            "echo hi >/dev/tcp/[2001:db8::1]/443",
            true,
            Vec::<&str>::new(),
            vec!["2001:db8::1"],
            443,
        ),
        (
            "echo hi >/dev/tcp/fe80::1%eth0/443",
            true,
            Vec::<&str>::new(),
            vec!["fe80::1"],
            443,
        ),
        (
            "cat </dev/tcp/[fe80::1%eth0]/443",
            false,
            Vec::<&str>::new(),
            vec!["fe80::1"],
            443,
        ),
        (
            "echo hi >/dev/tcp/db_service/5432",
            true,
            vec!["db_service"],
            Vec::<&str>::new(),
            5432,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("valid dev-network script should parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("valid dev-network intent missing: {script}"));
        assert_eq!(intent.has_network_send(), expect_send, "{script}");
        assert_eq!(intent.has_network_receive(), !expect_send, "{script}");
        assert_eq!(
            intent.network_domains(),
            expected_domains
                .iter()
                .map(|domain| domain.to_string())
                .collect::<Vec<_>>(),
            "{script}"
        );
        assert_eq!(
            intent.network_ip_addresses(),
            expected_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>(),
            "{script}"
        );
        assert_eq!(intent.affected_ports(), vec![expected_port], "{script}");
        assert!(
            !intent.has_unknown(),
            "valid dev-network host must not fail closed: {script}: {:?}",
            intent.effects
        );
    }

    // Malformed `%` hosts (IPv4 zones, empty/extra/invalid zone text, and
    // bracketed IPv4 zones) must become reserved unresolved/Unknown evidence
    // instead of resolving a prefix IP.
    for (script, raw_target, forbidden) in [
        (
            "> '/dev/tcp/[fe80::1%eth0/443'",
            "/dev/tcp/[fe80::1%eth0/443",
            "fe80",
        ),
        (
            "> '/dev/tcp/192.0.2.1 /443'",
            "/dev/tcp/192.0.2.1 /443",
            "192.0.2.1",
        ),
        (
            "> '/dev/tcp/ 192.0.2.1/443'",
            "/dev/tcp/ 192.0.2.1/443",
            "192.0.2.1",
        ),
        (">/dev/tcp/fe80::1]/443", "/dev/tcp/fe80::1]/443", "fe80"),
        (
            ">/dev/tcp/[[fe80::1]]/443",
            "/dev/tcp/[[fe80::1]]/443",
            "fe80",
        ),
        (
            "> '/dev/tcp/[fe80::1]extra/443'",
            "/dev/tcp/[fe80::1]extra/443",
            "fe80",
        ),
        (
            "> '/dev/tcp/[fe80::1%eth0 ]/443'",
            "/dev/tcp/[fe80::1%eth0 ]/443",
            "fe80",
        ),
        (
            ">/dev/tcp/[db_service]/443",
            "/dev/tcp/[db_service]/443",
            "db_service",
        ),
        (
            "> '/dev/tcp/db_service /443'",
            "/dev/tcp/db_service /443",
            "db_service",
        ),
        (
            "> '/dev/tcp/192.0.2.1%placeholder/443'",
            "/dev/tcp/192.0.2.1%placeholder/443",
            "placeholder",
        ),
        (
            ">/dev/udp/192.0.2.1%eth0/53",
            "/dev/udp/192.0.2.1%eth0/53",
            "eth0",
        ),
        (
            ">/dev/tcp/[192.0.2.1%eth0]/443",
            "/dev/tcp/[192.0.2.1%eth0]/443",
            "eth0",
        ),
        (
            ">/dev/tcp/fe80::1%/443",
            "/dev/tcp/fe80::1%/443",
            "fe80::1%",
        ),
        (
            ">/dev/tcp/fe80::1%eth0%extra/443",
            "/dev/tcp/fe80::1%eth0%extra/443",
            "extra",
        ),
        (
            ">/dev/tcp/fe80::1%bad?query/443",
            "/dev/tcp/fe80::1%bad?query/443",
            "query",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("malformed dev-network script should parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("malformed dev-network intent missing: {script}"));
        assert!(intent.has_network_send(), "{script}");
        assert!(!intent.has_network_receive(), "{script}");
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "malformed host must map to reserved unknown domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "malformed host must not fabricate IP evidence: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "malformed host must use reserved unresolved target: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.has_unknown(),
            "malformed host must fail closed: {script}"
        );
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "malformed host must report bounded unresolved network target: {script}: {:?}",
            intent.effects
        );
        assert!(
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.target == raw_target),
            "structured raw redirect target must stay intact: {script}: {:?}",
            intent.redirects
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains(forbidden) && !actions.contains("unknown.invalid?"),
            "malformed host fragment must not leak into actions: {script}: {actions}"
        );
    }

    // Dynamic hosts, including dynamic or dynamic-zone IPv6 and IPv4-looking
    // prefixes before `%`, must not publish a fake IP or domain and must fail
    // closed with bounded Unknown evidence.
    for (script, target_fragment) in [
        (">/dev/tcp/192.0.2.1%$ZONE/443", "$ZONE"),
        (">/dev/tcp/fe80::1%$ZONE/443", "$ZONE"),
        (">/dev/tcp/192.0.2.1%$(printf zone)/443", "$("),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("dynamic dev-network script should parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("dynamic dev-network intent missing: {script}"));
        assert!(
            intent.network_domains().is_empty(),
            "dynamic host must not fabricate DNS domains: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "dynamic host must not fabricate IP addresses: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains(target_fragment)),
            "dynamic network target text must stay policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.has_unknown(),
            "dynamic dev-network host must fail closed: {script}: {:?}",
            intent.effects
        );
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "dynamic dev-network host must report bounded unresolved network target: {script}: {:?}",
            intent.effects
        );
    }
}

#[test]
fn ipv6_zone_targets_preserve_ip_and_reject_malformed_zones() {
    for (script, expected_target, expected_ip, expected_port) in [
        (
            "ssh demo@fe80::1%lan~0",
            "demo@fe80::1%lan~0",
            "fe80::1",
            22,
        ),
        (
            "ssh demo@fe80::1%eth-0",
            "demo@fe80::1%eth-0",
            "fe80::1",
            22,
        ),
        (
            "ssh demo@fe80::1%eth_0",
            "demo@fe80::1%eth_0",
            "fe80::1",
            22,
        ),
        (
            "ssh demo@fe80::1%eth.0",
            "demo@fe80::1%eth.0",
            "fe80::1",
            22,
        ),
        (
            "ssh demo@fe80::1%eth%30",
            "demo@fe80::1%eth%30",
            "fe80::1",
            22,
        ),
        (
            "ssh demo@fe80::1%lan~0%20",
            "demo@fe80::1%lan~0%20",
            "fe80::1",
            22,
        ),
        (
            "ssh demo@[fe80::1%lan~0]",
            "demo@[fe80::1%lan~0]",
            "fe80::1",
            22,
        ),
        ("ssh demo@fe80::1", "demo@fe80::1", "fe80::1", 22),
        ("ssh demo@[fe80::1]", "demo@[fe80::1]", "fe80::1", 22),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("valid IPv6 destination must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            Vec::<String>::new(),
            "valid IPv6 zone must not publish a DNS domain: {script}"
        );
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert!(
            intent
                .network_targets()
                .contains(&expected_target.to_string()),
            "{script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.affected_ports().contains(&expected_port), "{script}");
        assert!(
            !intent.has_unknown(),
            "valid IPv6 destination must not fail closed: {script}: {:?}",
            intent.effects
        );
    }

    for (script, forbidden) in [
        ("ssh 'demo@fe80::1%lan~0%zz'", "fe80"),
        ("ssh demo@fe80::1%", "fe80"),
        ("ssh demo@fe80::1%eth0%extra", "fe80"),
        ("ssh 'demo@fe80::1%eth 0'", "fe80"),
        ("ssh 'demo@[fe80::1%eth 0]'", "fe80"),
        ("ssh demo@192.0.2.1%eth0", "192.0.2.1"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("malformed IPv6 destination must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "malformed IPv6 destination must stay unresolved: {script}"
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "malformed IPv6 destination must not publish an IP prefix: {script}"
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "{script}"
        );
        assert!(intent.has_unknown(), "{script}");
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "{script}: {:?}",
            intent.effects
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains(forbidden),
            "malformed destination must not leak prefix into actions: {script}: {actions}"
        );
    }
}

#[test]
fn dev_network_malformed_dynamic_hosts_stay_unresolved_and_redacted() {
    for (script, raw_target) in [
        (
            r#"echo hi >"/dev/tcp/https://demo:PLACEHOLDER@$HOST/443""#,
            "/dev/tcp/https://demo:PLACEHOLDER@$HOST/443",
        ),
        (
            r#"echo hi >"/dev/tcp/demo:PLACEHOLDER@$HOST/443""#,
            "/dev/tcp/demo:PLACEHOLDER@$HOST/443",
        ),
        (
            r#"echo hi >"/dev/tcp/https:/demo:PLACEHOLDER@$HOST/443""#,
            "/dev/tcp/https:/demo:PLACEHOLDER@$HOST/443",
        ),
        (
            r#"echo hi >"/dev/tcp/$USER:PLACEHOLDER@$HOST/443""#,
            "/dev/tcp/$USER:PLACEHOLDER@$HOST/443",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("malformed dynamic host must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "{script}"
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "{script}"
        );
        assert!(intent.has_unknown(), "{script}");
        assert!(
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.target == raw_target),
            "structured raw redirect target must stay intact: {script}: {:?}",
            intent.redirects
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains("PLACEHOLDER"),
            "embedded URL userinfo must not leak into actions: {script}: {actions}"
        );
    }

    // Normal dynamic hosts keep their raw target, known port, no fabricated
    // domain, and bounded Unknown evidence.
    let program = parse_script("echo hi >/dev/tcp/$HOST/443", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert!(intent.network_domains().is_empty());
    assert!(intent.network_ip_addresses().is_empty());
    assert_eq!(
        intent.network_targets(),
        vec!["/dev/tcp/$HOST/443".to_string()]
    );
    assert_eq!(intent.affected_ports(), vec![443]);
    assert!(intent.has_unknown());

    // Valid static aliases remain resolved without Unknown.
    let program = parse_script("echo hi >/dev/tcp/db_service/443", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert_eq!(intent.network_domains(), vec!["db_service".to_string()]);
    assert_eq!(
        intent.network_targets(),
        vec!["/dev/tcp/db_service/443".to_string()]
    );
    assert_eq!(intent.affected_ports(), vec![443]);
    assert!(!intent.has_unknown());
}

#[test]
fn dev_network_rejects_repeated_trailing_host_separators() {
    for script in [
        "echo hi >/dev/tcp/db_service../443",
        "echo hi >/dev/tcp/db_service.../443",
        "echo hi >/dev/tcp/example.org../443",
        "echo hi >/dev/udp/DB_Service.Internal../53",
        "echo hi >/dev/tcp/$HOST../443",
        "ssh demo@example.org..",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("malformed trailing dots must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "{script}"
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "{script}: {:?}",
            intent.network_ip_addresses()
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "{script}"
        );
        assert!(intent.has_unknown(), "{script}");
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "{script}: {:?}",
            intent.effects
        );
    }

    for (script, expected_target, expected_domain, expected_port) in [
        (
            "echo hi >/dev/tcp/db_service./443",
            "/dev/tcp/db_service./443",
            "db_service",
            443,
        ),
        (
            "echo hi >/dev/tcp/DB_Service.Internal./5432",
            "/dev/tcp/DB_Service.Internal./5432",
            "db_service.internal",
            5432,
        ),
        (
            "echo hi >/dev/tcp/example.org./443",
            "/dev/tcp/example.org./443",
            "example.org",
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec![expected_domain.to_string()],
            "{script}"
        );
        assert_eq!(
            intent.network_targets(),
            vec![expected_target.to_string()],
            "{script}"
        );
        assert_eq!(intent.affected_ports(), vec![expected_port], "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    let program = parse_script("ssh demo@example.org.", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert_eq!(intent.network_domains(), vec!["example.org".to_string()]);
    assert!(!intent.has_unknown());
}

#[test]
fn dev_network_bracketed_dynamic_hosts_preserve_target_and_port() {
    for (script, expect_send, raw_target, fragment, expected_port) in [
        (
            r#"echo hi >"/dev/tcp/[$ADDR]/443""#,
            true,
            "/dev/tcp/[$ADDR]/443",
            "$ADDR",
            443,
        ),
        (
            "cat </dev/udp/[$ADDR]/53",
            false,
            "/dev/udp/[$ADDR]/53",
            "$ADDR",
            53,
        ),
        (
            r#"echo hi >"/dev/tcp/[fe80::$ADDR]/443""#,
            true,
            "/dev/tcp/[fe80::$ADDR]/443",
            "$ADDR",
            443,
        ),
        (
            r#"echo hi >"/dev/tcp/[${ADDR}]/443""#,
            true,
            "/dev/tcp/[$ADDR]/443",
            "$ADDR",
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("bracketed dynamic host must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(intent.has_network_send(), expect_send, "{script}");
        assert_eq!(intent.has_network_receive(), !expect_send, "{script}");
        assert!(
            intent.network_domains().is_empty(),
            "bracketed dynamic host must not fabricate a domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert_eq!(
            intent.network_targets(),
            vec![raw_target.to_string()],
            "{script}"
        );
        assert_eq!(intent.affected_ports(), vec![expected_port], "{script}");
        assert!(intent.has_unknown(), "{script}");
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "{script}: {:?}",
            intent.effects
        );
        assert!(
            intent
                .redirects
                .iter()
                .any(|redirect| redirect.target == raw_target),
            "{script}: {:?}",
            intent.redirects
        );
        let actions = intent.describe_actions().join(" ");
        assert!(actions.contains(fragment), "{script}: {actions}");
        assert!(!actions.contains("unknown.invalid"), "{script}: {actions}");
    }

    // Valid static bracketed IPv6 literals remain resolved with no Unknown.
    for (script, expected_target, expected_ip, expected_port) in [
        (
            "echo hi >/dev/tcp/[2001:db8::1]/443",
            "/dev/tcp/[2001:db8::1]/443",
            "2001:db8::1",
            443,
        ),
        (
            "echo hi >/dev/tcp/[fe80::1%lan~0]/443",
            "/dev/tcp/[fe80::1%lan~0]/443",
            "fe80::1",
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(intent.network_domains().is_empty(), "{script}");
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert_eq!(
            intent.network_targets(),
            vec![expected_target.to_string()],
            "{script}"
        );
        assert_eq!(intent.affected_ports(), vec![expected_port], "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Malformed static bracketed hosts stay unresolved.
    for script in [
        "echo hi >/dev/tcp/[db_service]/443",
        "echo hi >/dev/tcp/[fe80::1/443",
        "echo hi >/dev/tcp/[[fe80::1]]/443",
        "echo hi >/dev/tcp/[fe80::1]extra/443",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "{script}"
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "{script}"
        );
        assert!(intent.has_unknown(), "{script}");
    }
}

#[test]
fn cedar_exposes_arithmetic_for_and_arithmetic_variable_expansions() {
    let script = "for ((i=0; i<$LIMIT; i++)); do :; done";
    for dialect in [
        ShellDialect::Bash,
        ShellDialect::Zsh,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
    ] {
        let program = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("arithmetic for must parse in {dialect}: {err}"));
        let dynamic = program.collect_dynamic_expressions();
        for role in ["arith_for_init", "arith_for_cond", "arith_for_step"] {
            assert!(
                dynamic.iter().any(|expr| {
                    expr.role == role
                        && matches!(expr.kind, DynamicKind::ArithmeticExpansion { .. })
                }),
                "{dialect}: missing arithmetic clause role {role}: {dynamic:?}"
            );
        }
        assert!(
            dynamic.iter().any(|expr| {
                expr.role == "arith_for_cond"
                    && matches!(
                        &expr.kind,
                        DynamicKind::VariableExpansion { name, .. } if name == "LIMIT"
                    )
            }),
            "{dialect}: missing condition variable expansion: {dynamic:?}"
        );
        let lowered = lower_to_intent(&program, dialect);
        let colon = lowered
            .intents
            .iter()
            .find(|intent| intent.program == ":")
            .unwrap_or_else(|| panic!("{dialect}: loop body intent missing"));
        assert!(colon.has_variable, "{dialect}: {colon:?}");
        assert!(
            colon.variables_used.iter().any(|name| name == "LIMIT"),
            "{dialect}: {colon:?}"
        );
    }

    let syntax_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_variable
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(syntax_policy)).unwrap();
    let denied = engine
        .check(script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("arithmetic-for Cedar check failed: {err}"));
    assert!(!denied.allowed, "{:?}", denied.violations);
    assert!(
        denied
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_syntax_deny"),
        "{:?}",
        denied.violations
    );

    let execute_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_variable && context.variables.contains("LIMIT")
        };
    "#;
    let execute_engine = Abalone::new(ValidationSpec::from_policy(execute_policy)).unwrap();
    let denied = execute_engine.check(script, ShellDialect::Bash).unwrap();
    assert!(!denied.allowed, "{:?}", denied.violations);
    assert!(denied
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_deny"));

    // Static clauses remain valid without fabricating variable evidence.
    let static_script = "for ((i=0; i<3; i++)); do :; done";
    let program = parse_script(static_script, ShellDialect::Bash).unwrap();
    assert!(program
        .collect_dynamic_expressions()
        .iter()
        .all(|expr| { !matches!(expr.kind, DynamicKind::VariableExpansion { .. }) }));
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let colon = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":")
        .unwrap();
    assert!(!colon.has_variable);
    assert!(colon.variables_used.is_empty());
    let syntax_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_variable
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(syntax_policy)).unwrap();
    let allowed = engine.check(static_script, ShellDialect::Bash).unwrap();
    assert!(allowed.allowed, "{:?}", allowed.violations);

    // Variables in other arithmetic forms are visible too, while static
    // arithmetic does not claim variable evidence.
    let program =
        parse_script("for ((i=0; i<3; i+=$STEP)); do :; done", ShellDialect::Bash).unwrap();
    assert!(program.collect_dynamic_expressions().iter().any(|expr| {
        expr.role == "arith_for_step"
            && matches!(
                &expr.kind,
                DynamicKind::VariableExpansion { name, .. } if name == "STEP"
            )
    }));

    for (arithmetic_script, role, expected_name) in [
        ("(( $LIMIT + 1 )); echo ok", "arithmetic_cmd", "LIMIT"),
        ("echo $(($LIMIT + 1))", "arg", "LIMIT"),
    ] {
        let program = parse_script(arithmetic_script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("arithmetic script must parse: {err}"));
        assert!(
            program.collect_dynamic_expressions().iter().any(|expr| {
                expr.role == role
                    && matches!(
                        &expr.kind,
                        DynamicKind::VariableExpansion { name, .. } if name == expected_name
                    )
            }),
            "{arithmetic_script}: missing variable evidence"
        );
        let denied = engine.check(arithmetic_script, ShellDialect::Bash).unwrap();
        assert!(!denied.allowed, "{arithmetic_script}");
        assert!(denied
            .violations
            .iter()
            .any(|violation| violation.rule == "cedar_syntax_deny"));
    }
    let expansion = parse_script("echo $(($LIMIT + 1))", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&expansion, ShellDialect::Bash);
    let echo = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "echo")
        .unwrap();
    assert!(echo.has_variable);
    assert!(echo.variables_used.iter().any(|name| name == "LIMIT"));

    let static_arithmetic = "((1 + 2)); echo ok";
    let program = parse_script(static_arithmetic, ShellDialect::Bash).unwrap();
    assert!(program
        .collect_dynamic_expressions()
        .iter()
        .all(|expr| { !matches!(expr.kind, DynamicKind::VariableExpansion { .. }) }));
    let allowed = engine.check(static_arithmetic, ShellDialect::Bash).unwrap();
    assert!(allowed.allowed, "{:?}", allowed.violations);

    for rejected in [
        "for ((i=0; i<${LIMIT}; i++)); do :; done",
        "(( ${LIMIT} ))",
        "echo $((${LIMIT}))",
    ] {
        assert!(
            parse_script(rejected, ShellDialect::Bash).is_err(),
            "unsupported braced arithmetic expansion must reject: {rejected}"
        );
    }
}

#[test]
fn arithmetic_for_variable_evidence_is_bounded_and_policy_visible() {
    // Oversized identifier: evidence must be clamped, presence preserved, and
    // overflow fail closed without multiplying copies across body intents.
    let huge = "L".repeat(530_000);
    let body = ":; ".repeat(256);
    let huge_script = format!("for ((i=0; i<${huge}; i++)); do {body}done");
    let program = parse_script(&huge_script, ShellDialect::Bash)
        .expect("oversized arithmetic-for header should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let body_intents: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| intent.program == ":")
        .collect();
    assert_eq!(body_intents.len(), 256, "{:?}", lowered.intents.len());
    assert!(
        body_intents.iter().all(|intent| intent.has_variable),
        "every loop body intent must keep has_variable presence"
    );
    assert!(
        body_intents
            .iter()
            .all(|intent| intent.variables_used.is_empty()),
        "oversized loop identifier must not be retained"
    );
    assert!(
        body_intents.iter().any(|intent| {
            intent.has_unknown()
                && intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Unknown { reason }
                            if reason.len() < 1024
                                && reason.contains("arithmetic loop")
                                && reason.contains("bounded synthesis budget")
                    )
                })
        }),
        "arithmetic loop evidence overflow must fail closed: {:?}",
        body_intents.first()
    );
    let retained: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.variables_used.iter())
        .map(String::len)
        .sum();
    assert!(
        retained <= 1024 * 1024,
        "loop variable evidence must stay bounded: {retained}"
    );

    let missing_variable_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_variable
        };
    "#;
    let variable_engine =
        Abalone::new(ValidationSpec::from_policy(missing_variable_policy)).unwrap();
    let allowed = variable_engine
        .check(&huge_script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("loop variable policy check failed: {err}"));
    assert!(
        allowed.allowed,
        "Cedar must observe has_variable on every loop body intent: {:?}",
        allowed.violations
    );

    let unknown_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_variable && context.has_unknown
        };
    "#;
    let unknown_engine = Abalone::new(ValidationSpec::from_policy(unknown_policy)).unwrap();
    let denied = unknown_engine
        .check(&huge_script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("loop overflow policy check failed: {err}"));
    assert!(
        !denied.allowed,
        "Cedar must observe overflow Unknown on the loop carrier"
    );
    let variable_factors: Vec<_> = denied
        .risk
        .factors
        .iter()
        .filter(|factor| factor.category == "variable")
        .collect();
    assert!(
        variable_factors.len() >= body_intents.len(),
        "scoring must retain variable evidence per body intent: {}",
        variable_factors.len()
    );
    let factor_bytes: usize = variable_factors
        .iter()
        .map(|factor| factor.reason.len())
        .sum();
    assert!(
        factor_bytes < 64 * 1024,
        "overflowed scoring reasons must stay bounded: {factor_bytes}"
    );
    assert!(variable_factors
        .iter()
        .all(|factor| factor.reason.len() < 1024));

    // Retained identifier under the cap is attached once to the carrier, not
    // cloned onto every body intent.
    let large = "M".repeat(150_000);
    let body = ":; ".repeat(128);
    let script = format!("for ((i=0; i<${large}; i++)); do {body}done");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("retainable arithmetic-for header should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let body_intents: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| intent.program == ":")
        .collect();
    assert_eq!(body_intents.len(), 128);
    assert!(body_intents.iter().all(|intent| intent.has_variable));
    let carriers: Vec<_> = lowered
        .intents
        .iter()
        .filter(|intent| intent.variables_used.iter().any(|name| name == &large))
        .collect();
    assert_eq!(
        carriers.len(),
        1,
        "loop variable evidence must attach to a single carrier"
    );
    let retained: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.variables_used.iter())
        .map(String::len)
        .sum();
    assert_eq!(
        retained,
        large.len(),
        "retained loop variable bytes must not multiply per body intent"
    );
    assert!(body_intents.iter().all(|intent| !intent.has_unknown()));
}

#[test]
fn dynamic_ssh_jump_destinations_preserve_known_port_and_unknown() {
    let dynamic_jumps = ["demo@[fe80::1%$ZONE]:2200"];
    for jump in dynamic_jumps {
        for script in [
            format!("ssh -J \"{jump}\" destination.example"),
            format!("ssh \"-J{jump}\" destination.example"),
            format!("ssh -o \"ProxyJump={jump}\" destination.example"),
        ] {
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("dynamic jump must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "ssh")
                .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
            assert!(
                intent.network_targets().iter().any(|target| target == jump),
                "dynamic jump destination must stay policy-visible: {script}: {:?}",
                intent.network_targets()
            );
            assert!(
                intent.network_ip_addresses().is_empty(),
                "dynamic zone must not manufacture an IP: {script}: {:?}",
                intent.network_ip_addresses()
            );
            assert_eq!(
                intent.network_domains(),
                vec!["destination.example".to_string()],
                "dynamic jump must not manufacture a domain: {script}: {:?}",
                intent.network_domains()
            );
            assert!(
                intent.affected_ports().contains(&2200),
                "known jump port must survive dynamic zone: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(
                intent.has_unknown(),
                "dynamic jump must fail closed: {script}"
            );
            assert!(
                intent.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::Unknown { reason }
                        if reason.len() < 1024 && reason.contains("unresolved network target")
                )),
                "dynamic jump must report bounded unresolved network reason: {script}"
            );
        }
    }

    for script in [
        r#"ssh -J "demo@[fe80::1%$ZONE]" destination.example"#,
        r#"ssh "-Jdemo@[fe80::1%$ZONE]" destination.example"#,
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap();
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == "demo@[fe80::1%$ZONE]"),
            "{script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert_eq!(
            intent.network_domains(),
            vec!["destination.example".to_string()],
            "{script}"
        );
        assert!(intent.affected_ports().contains(&22), "{script}");
        assert!(intent.has_unknown(), "{script}");
    }

    // Static bracketed/unbracketed zones keep resolved IP evidence and known
    // port/no-unknown behavior.
    for (script, expected_ip, expected_port) in [
        (
            r#"ssh -J "demo@[fe80::1%lan~0]:2200" destination.example"#,
            "fe80::1",
            2200,
        ),
        (
            r#"ssh "-Jdemo@fe80::1%lan~0" destination.example"#,
            "fe80::1",
            22,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("static jump must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap();
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert!(intent.affected_ports().contains(&expected_port), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Malformed static jump host still loses the host to the unresolved
    // fallback but preserves its independently known port and fails closed.
    let malformed = r#"ssh -J "demo@[fe80::1%lan~0%zz]:2200" destination.example"#;
    let program = parse_script(malformed, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "ssh")
        .unwrap();
    assert!(intent.network_ip_addresses().is_empty(), "{:?}", intent);
    assert!(
        intent
            .network_domains()
            .contains(&"destination.example".to_string())
            && intent
                .network_domains()
                .contains(&"unknown.invalid".to_string())
            && intent.network_domains().len() == 2,
        "{:?}",
        intent.network_domains()
    );
    assert!(intent
        .network_targets()
        .contains(&"https://unknown.invalid/unresolved".to_string()));
    assert!(
        intent.affected_ports().contains(&2200),
        "{:?}",
        intent.affected_ports()
    );
    assert!(intent.has_unknown(), "{:?}", intent.effects);
}

#[test]
fn rejected_bare_network_hosts_are_marked_unresolved_and_unknown() {
    for script in ["ssh fe80::1%", "ssh example.org.."] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("malformed bare host must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "rejected bare host must use reserved unknown domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "rejected bare host must not publish an IP prefix: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "rejected bare host must use reserved unresolved target: {script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.affected_ports().contains(&22), "{script}");
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
        assert!(intent.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason }
                if reason.len() < 1024 && reason.contains("unresolved network target")
        )));
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains("fe80") && !actions.contains("example.org"),
            "rejected bare host prefix must not leak into actions: {script}: {actions}"
        );
    }

    for (script, expected_domain, expected_ip) in [
        ("ssh example.org", Some("example.org"), None),
        ("ssh example.org.", Some("example.org"), None),
        ("ssh fe80::1%lan~0", None, Some("fe80::1")),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            expected_domain
                .map(|domain| vec![domain.to_string()])
                .unwrap_or_default(),
            "{script}"
        );
        assert_eq!(
            intent.network_ip_addresses(),
            expected_ip
                .map(|ip| vec![ip.to_string()])
                .unwrap_or_default(),
            "{script}"
        );
        assert!(intent.affected_ports().contains(&22), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn transfer_remote_paths_preserve_host_and_ports() {
    for (script, raw_remote, expected_port) in [
        (
            "scp demo@files.example:archive:2026 ./copy",
            "demo@files.example:archive:2026",
            22,
        ),
        (
            "sftp demo@files.example:/srv/files:archive ./copy",
            "demo@files.example:/srv/files:archive",
            22,
        ),
        (
            "scp demo@files.example:2026 ./copy",
            "demo@files.example:2026",
            22,
        ),
        (
            "rsync demo@files.example::module ./copy",
            "demo@files.example::module",
            873,
        ),
        (
            "rsync files.example::module ./copy",
            "files.example::module",
            873,
        ),
        (
            "rsync rsync://files.example/module ./copy",
            "rsync://files.example/module",
            873,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("transfer script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| {
                panic!(
                    "network intent missing: {script}: {:?}",
                    lowered
                        .intents
                        .iter()
                        .map(|intent| (&intent.program, &intent.intents, &intent.effects))
                        .collect::<Vec<_>>()
                )
            });
        assert!(
            intent
                .network_domains()
                .contains(&"files.example".to_string()),
            "transfer host must resolve: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == raw_remote),
            "remote operand must stay policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "expected port {expected_port}: {script}: {:?}",
            intent.affected_ports()
        );
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for (script, expected_ip) in [
        ("scp demo@fe80::1%lan~0:/srv/file ./copy", "fe80::1"),
        ("scp demo@[2001:db8::1]:/tmp/file ./copy", "2001:db8::1"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert!(intent.affected_ports().contains(&22), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for script in [
        "scp demo@fe80::1%:/srv/file ./copy",
        "rsync demo@[fe80::1%lan~0%zz]::module ./copy",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent.network_ip_addresses().is_empty(),
            "malformed transfer host must not resolve: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            intent
                .network_domains()
                .contains(&"unknown.invalid".to_string()),
            "malformed transfer host must be unresolved: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent
                .network_targets()
                .contains(&"https://unknown.invalid/unresolved".to_string()),
            "{script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{script}");
    }
}

#[test]
fn dev_network_dynamic_expansion_operators_are_not_literal_paths() {
    for (script, expected_target, expected_port) in [
        (
            r#"echo hi >"/dev/tcp/[2001:db8::$((8/2))]/443""#,
            "/dev/tcp/[2001:db8::$((8/2))]/443",
            443,
        ),
        (
            r#"echo hi >"/dev/tcp/$((8/2))/443""#,
            "/dev/tcp/$((8/2))/443",
            443,
        ),
        (
            r#"echo hi >"/dev/tcp/[2001:db8::${HOST:-/}]/443""#,
            "/dev/tcp/[2001:db8::$HOST]/443",
            443,
        ),
        (
            r#"cat </dev/udp/[2001:db8::$((8/2))]/53"#,
            "/dev/udp/[2001:db8::$((8/2))]/53",
            53,
        ),
        (
            r#"echo hi >"/dev/tcp/$(printf files.example)/443""#,
            "/dev/tcp/$(...)/443",
            443,
        ),
        (
            r#"echo hi >"/dev/tcp/{{HOST/x/y}}/443""#,
            "/dev/tcp/{{HOST/x/y}}/443",
            443,
        ),
        (
            r#"echo hi >/dev/tcp/'${HOST/x/y}'/443"#,
            "/dev/tcp/${HOST/x/y}/443",
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("dynamic expansion host must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_targets(),
            vec![expected_target.to_string()],
            "dynamic expansion target must stay policy-visible: {script}"
        );
        assert!(
            intent.network_domains().is_empty(),
            "dynamic expansion host must not fabricate a domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_ip_addresses().is_empty(),
            "dynamic expansion host must not fabricate an IP: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert_eq!(
            intent.affected_ports(),
            vec![expected_port],
            "known port must survive expansion operators: {script}"
        );
        assert!(
            intent.has_unknown(),
            "dynamic host must fail closed: {script}"
        );
        assert!(intent
            .redirects
            .iter()
            .any(|redirect| redirect.target == expected_target));
    }

    // Literal path separators outside expansions still fail closed.
    for script in [
        r#"echo hi >"/dev/tcp/example.org/extra/443""#,
        r#"echo hi >"/dev/tcp/[$((8/2))]extra/443""#,
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "{script}: {:?}",
            intent.network_domains()
        );
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "{script}"
        );
        assert!(intent.has_unknown(), "{script}");
    }
}

#[test]
fn dev_network_repeated_dots_allowed_in_ipv6_zones_but_rejected_for_dns() {
    for (script, expected_target, expected_ip, expected_port) in [
        (
            "echo hi >/dev/tcp/fe80::1%lan../443",
            "/dev/tcp/fe80::1%lan../443",
            "fe80::1",
            443,
        ),
        (
            "echo hi >/dev/tcp/fe80::1%lan..x/53",
            "/dev/tcp/fe80::1%lan..x/53",
            "fe80::1",
            53,
        ),
        (
            "echo hi >/dev/tcp/[fe80::1%lan..]/443",
            "/dev/tcp/[fe80::1%lan..]/443",
            "fe80::1",
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("zoned IPv6 host must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            Vec::<String>::new(),
            "zoned IPv6 host must not publish a domain: {script}"
        );
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert_eq!(
            intent.network_targets(),
            vec![expected_target.to_string()],
            "{script}"
        );
        assert_eq!(intent.affected_ports(), vec![expected_port], "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for script in [
        "echo hi >/dev/tcp/example.org../443",
        "echo hi >/dev/tcp/db_service../443",
        "echo hi >/dev/tcp/fe80::1%bad%zz../443",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "{script}"
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert_eq!(
            intent.network_targets(),
            vec!["https://unknown.invalid/unresolved".to_string()],
            "{script}"
        );
        assert!(intent.has_unknown(), "{script}");
    }
}

#[test]
fn arithmetic_for_overflow_without_body_carrier_fails_closed() {
    let huge = "L".repeat(530_000);
    let script = format!("for ((i=0; i<${huge}; i++)); do ((1)); done");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("oversized arithmetic-for with arithmetic body should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let carrier = lowered
        .intents
        .iter()
        .find(|intent| intent.has_variable && intent.has_unknown())
        .unwrap_or_else(|| {
            panic!(
                "synthetic loop carrier missing: {:?}",
                lowered
                    .intents
                    .iter()
                    .map(|intent| (&intent.program, &intent.effects))
                    .collect::<Vec<_>>()
            )
        });
    assert!(
        carrier.variables_used.is_empty(),
        "oversized loop identifier must not be retained: {}",
        carrier.variables_used.len()
    );
    assert!(
        carrier.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason }
                if reason.len() < 1024
                    && reason.contains("arithmetic loop")
                    && reason.contains("bounded synthesis budget")
        )),
        "overflow evidence must stay bounded: {:?}",
        carrier.effects
    );
    let retained: usize = lowered
        .intents
        .iter()
        .flat_map(|intent| intent.variables_used.iter())
        .map(String::len)
        .sum();
    assert!(
        retained <= 1024 * 1024,
        "loop variable evidence must stay bounded: {retained}"
    );

    let unknown_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_unknown
        };
    "#;
    let unknown_engine = Abalone::new(ValidationSpec::from_policy(unknown_policy)).unwrap();
    let denied = unknown_engine
        .check(&script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("loop overflow policy check failed: {err}"));
    assert!(
        !denied.allowed,
        "Cedar must observe overflow Unknown without a body carrier"
    );

    let variable_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_variable
        };
    "#;
    let variable_engine = Abalone::new(ValidationSpec::from_policy(variable_policy)).unwrap();
    let allowed = variable_engine
        .check(&script, ShellDialect::Bash)
        .unwrap_or_else(|err| panic!("loop variable policy check failed: {err}"));
    assert!(
        allowed.allowed,
        "synthetic carrier must preserve has_variable: {:?}",
        allowed.violations
    );

    // A small header without a body carrier keeps its retainable identifier and
    // does not report overflow.
    let small_script = "for ((i=0; i<$LIMIT; i++)); do ((1)); done";
    let program = parse_script(small_script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let carrier = lowered
        .intents
        .iter()
        .find(|intent| intent.has_variable)
        .expect("small arithmetic-for should emit evidence");
    assert_eq!(carrier.variables_used, vec!["LIMIT".to_string()]);
    assert!(!carrier.has_unknown(), "{:?}", carrier.effects);
}

#[test]
fn dev_network_unmatched_dynamic_openers_scan_linearly() {
    let openers = "{{".repeat(20_000);
    let target = format!("/dev/tcp/{openers}/443");
    let script = format!("echo hi >\"{target}\"");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("large unmatched placeholder host should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .expect("network effect missing");
    assert_eq!(intent.network_targets(), vec![target]);
    assert!(intent.network_domains().is_empty());
    assert!(intent.network_ip_addresses().is_empty());
    assert_eq!(intent.affected_ports(), vec![443]);
    assert!(intent.has_unknown());

    // Valid structured expansions keep slashes and operators inside them, even
    // after an unmatched overlapping opener prefix.
    let script = r#"echo hi >"/dev/tcp/{{{{}}{{HOST/x/y}}/443""#;
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert_eq!(
        intent.network_targets(),
        vec!["/dev/tcp/{{{{}}{{HOST/x/y}}/443".to_string()]
    );
    assert!(intent.network_domains().is_empty());
    assert!(intent.network_ip_addresses().is_empty());
    assert_eq!(intent.affected_ports(), vec![443]);
    assert!(intent.has_unknown());
}

#[test]
fn transfer_colon_heavy_paths_remain_linear_and_preserve_host() {
    let remote = format!("files.example:{}", "archive:".repeat(5_000));
    let script = format!("scp {remote} ./copy");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("colon-heavy transfer destination should parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .expect("network effect missing");
    assert_eq!(intent.network_domains(), vec!["files.example".to_string()]);
    assert!(intent.network_ip_addresses().is_empty());
    assert!(intent
        .network_targets()
        .iter()
        .any(|target| target == &remote));
    assert!(intent.affected_ports().contains(&22));
    assert!(!intent.has_unknown(), "{:?}", intent.effects);
}

#[test]
fn transfer_ipv6_destinations_preserve_complete_address() {
    for (script, expected_ip, expected_port) in [
        (
            "scp demo@2001:db8::1:2:/srv/file ./copy",
            "2001:db8::1:2",
            22,
        ),
        (
            "scp demo@2001:db8::1:2:3:/srv/file ./copy",
            "2001:db8::1:2:3",
            22,
        ),
        ("scp 2001:db8::1:2:/srv/file ./copy", "2001:db8::1:2", 22),
        (
            "scp demo@[2001:db8::1:2]:/srv/file ./copy",
            "2001:db8::1:2",
            22,
        ),
        (
            "sftp demo@2001:db8::1:2:/srv/file ./copy",
            "2001:db8::1:2",
            22,
        ),
        (
            "rsync demo@2001:db8::1:2::module ./copy",
            "2001:db8::1:2",
            873,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("IPv6 transfer must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "complete IPv6 host must be published: {script}"
        );
        assert!(
            intent.network_domains().is_empty(),
            "IPv6 host must not publish a domain or wrong prefix: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "{script}: {:?}",
            intent.affected_ports()
        );
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for script in [
        "scp demo@2001:db8::1:2:3:4:5:6:7:8:/srv/file ./copy",
        "scp demo@2001:db8::1:2:3:4:5:6:7:8 ./copy",
        "scp demo@2001:db8::1::2:/srv/file ./copy",
        "scp demo@fe80::1%bad%zz:/srv/file ./copy",
        "scp demo@fe80::1%:file ./copy",
        "rsync demo@2001:db8::1:2%bad%zz::module ./copy",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent.network_ip_addresses().is_empty(),
            "malformed IPv6 must not publish a wrong prefix: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            intent
                .network_domains()
                .contains(&"unknown.invalid".to_string()),
            "malformed IPv6 must be unresolved: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.has_unknown(), "{script}");
    }
}

#[test]
fn rejected_dns_and_url_hosts_produce_unresolved_evidence() {
    for (script, raw_operand) in [
        ("dig example.org..", "example.org.."),
        ("host bad..alias", "bad..alias"),
        ("nslookup example.org..", "example.org.."),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("DNS script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_dns_resolve())
            .unwrap_or_else(|| panic!("DNS intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "rejected DNS name must not fabricate a normalized domain: {script}"
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(
            intent.has_unknown(),
            "rejected DNS name must fail closed: {script}: {:?}",
            intent.effects
        );
        assert!(
            intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason }
                    if reason.len() < 1024 && reason.contains("unresolved network target")
            )),
            "{script}: {:?}",
            intent.effects
        );
        assert!(
            intent
                .network_raw_operands()
                .contains(&raw_operand.to_string()),
            "rejected DNS operand must stay policy-visible: {script}: {:?}",
            intent.network_raw_operands()
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            actions.contains(raw_operand),
            "rejected DNS operand must appear in actions: {script}: {actions}"
        );
        let policy = format!(
            r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource)
            when {{ context.network_raw_operands.contains("{raw_operand}") }};
            "#
        );
        let engine = Abalone::new(ValidationSpec::from_policy(&policy)).unwrap();
        let denied = engine
            .check(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("Cedar check failed for {script}: {err}"));
        assert!(
            !denied.allowed,
            "Cedar must observe rejected DNS raw operand for {script}"
        );
    }

    for (script, raw_target) in [
        (
            "curl https://example.org../report",
            "https://example.org../report",
        ),
        ("curl http://bad..alias/report", "http://bad..alias/report"),
        (
            "wget https://example.org../report",
            "https://example.org../report",
        ),
        (
            "http https://example.org../report",
            "https://example.org../report",
        ),
        ("curl example.org../report", "example.org../report"),
        ("https example.org../report", "example.org../report"),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("URL script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_send())
            .unwrap_or_else(|| panic!("URL network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "rejected URL host must use reserved unknown domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == raw_target),
            "raw URL operand must stay policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == "https://unknown.invalid/unresolved"),
            "rejected URL host must add unresolved marker: {script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for (script, expected_domain) in [
        ("dig example.org.", "example.org"),
        ("curl https://example.org./report", "example.org"),
        ("curl example.org./report", "example.org"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec![expected_domain.to_string()],
            "valid rooted domain must stay unchanged: {script}"
        );
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn hex_like_transfer_hostnames_keep_host_and_default_ports() {
    for (script, expected_domain, expected_port, daemon) in [
        ("rsync db::module ./copy", "db", 873, true),
        ("rsync ab::module ./copy", "ab", 873, true),
        ("rsync cafe::module ./copy", "cafe", 873, true),
        ("rsync dead::module ./copy", "dead", 873, true),
        ("scp db:archive:2026 ./copy", "db", 22, false),
        ("scp cafe:beef:cafe ./copy", "cafe", 22, false),
        ("sftp dead:archive:2026 ./copy", "dead", 22, false),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("hex-like transfer must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec![expected_domain.to_string()],
            "hex-like hostname must resolve: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(
            intent.affected_ports().contains(&expected_port),
            "{script}: {:?}",
            intent.affected_ports()
        );
        if daemon {
            assert!(intent
                .network_targets()
                .iter()
                .any(|target| target.contains("::")));
        }
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for script in ["rsync db::module ./copy", "scp db:archive:2026 ./copy"] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            !intent
                .network_targets()
                .iter()
                .any(|target| target == "https://unknown.invalid/unresolved"),
            "{script}: {:?}",
            intent.network_targets()
        );
    }
}

#[test]
fn sftp_transfer_operands_are_not_reclassified_as_bare_hosts() {
    for (script, raw_remote) in [
        ("sftp files.example:archive ./copy", "files.example:archive"),
        (
            "sftp demo@files.example:/srv/files:archive ./copy",
            "demo@files.example:/srv/files:archive",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("sftp script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["files.example".to_string()],
            "sftp remote must not add conflicting unresolved evidence: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == raw_remote),
            "{script}: {:?}",
            intent.network_targets()
        );
        assert!(
            !intent
                .network_targets()
                .iter()
                .any(|target| target == "https://unknown.invalid/unresolved"),
            "{script}"
        );
        assert!(intent.affected_ports().contains(&22), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Bare sftp hosts still resolve without a transfer separator.
    let program = parse_script("sftp files.example", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert_eq!(intent.network_domains(), vec!["files.example".to_string()]);
    assert!(intent.affected_ports().contains(&22));
    assert!(!intent.has_unknown(), "{:?}", intent.effects);
}

#[test]
fn dynamic_ssh_jump_ports_survive_structured_expressions_with_slashes() {
    let jumps = [
        "demo@[fe80::1%$((8/2))]:2200",
        "demo@[fe80::1%${ZONE:-a/b/c}]:2200",
        "demo@[fe80::1%$(printf a/b)]:2200",
        "demo@[fe80::1%`printf a/b`]:2200",
    ];
    for jump in jumps {
        for script in [
            format!("ssh -J \"{jump}\" destination.example"),
            format!("ssh \"-J{jump}\" destination.example"),
            format!("ssh -o \"ProxyJump={jump}\" destination.example"),
        ] {
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("dynamic jump must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "ssh")
                .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
            assert!(
                intent.affected_ports().contains(&2200),
                "known jump port must survive structured dynamic syntax: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(
                intent.network_ip_addresses().is_empty(),
                "dynamic jump must not manufacture an IP: {script}: {:?}",
                intent.network_ip_addresses()
            );
            assert!(
                intent
                    .network_domains()
                    .contains(&"destination.example".to_string())
                    && !intent
                        .network_domains()
                        .iter()
                        .any(|domain| domain.contains("fe80")),
                "dynamic jump must not manufacture a domain: {script}: {:?}",
                intent.network_domains()
            );
            assert!(
                intent
                    .network_targets()
                    .iter()
                    .any(|target| target.contains("fe80::1%") && target.contains("2200")),
                "dynamic jump destination must stay policy-visible: {script}: {:?}",
                intent.network_targets()
            );
            assert!(
                intent.has_unknown(),
                "dynamic jump must fail closed: {script}: {:?}",
                intent.effects
            );
        }
    }

    // Single-quoted parameter modifiers keep literal slashes inside the
    // structured expression rendered in the authority.
    let script = "ssh -J 'demo@[fe80::1%${ZONE/x/y}]:2200' destination.example";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "ssh")
        .unwrap();
    assert!(
        intent.affected_ports().contains(&2200),
        "{:?}",
        intent.affected_ports()
    );
    assert!(intent.network_ip_addresses().is_empty());
    assert!(intent.has_unknown(), "{:?}", intent.effects);

    // A dynamic destination itself keeps its known port too.
    let script = "ssh \"demo@[fe80::1%$((8/2))]:2200\"";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "ssh")
        .unwrap();
    assert!(
        intent.affected_ports().contains(&2200),
        "{:?}",
        intent.affected_ports()
    );
    assert!(intent.network_ip_addresses().is_empty());
    assert!(intent.has_unknown(), "{:?}", intent.effects);
}

#[test]
fn rsync_daemon_default_port_respects_explicit_port_option() {
    for (script, expected_port, forbidden_default) in [
        ("rsync --port=8873 files.example::module ./copy", 8873, true),
        ("rsync --port 8873 files.example::module ./copy", 8873, true),
        ("rsync files.example::module --port=8873 ./copy", 8873, true),
        (
            "rsync --port=8873 -- files.example::module ./copy",
            8873,
            true,
        ),
        ("rsync files.example::module ./copy", 873, false),
        ("rsync -P files.example::module ./copy", 873, false),
        ("rsync rsync://files.example/module ./copy", 873, false),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("rsync script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["files.example".to_string()],
            "{script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "{script}: {:?}",
            intent.affected_ports()
        );
        if forbidden_default {
            assert!(
                !intent.affected_ports().contains(&873),
                "explicit rsync daemon port must suppress default 873: {script}: {:?}",
                intent.affected_ports()
            );
        }
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Daemon URL port and SSH-style colon remote keep their own semantics.
    for (script, expected_domain, expected_port, absent_port) in [
        (
            "rsync rsync://files.example:8873/module ./copy",
            "files.example",
            8873,
            Some(873),
        ),
        (
            "rsync files.example:path ./copy",
            "files.example",
            22,
            Some(873),
        ),
        (
            "rsync --port=8873 files.example:path ./copy",
            "files.example",
            8873,
            Some(873),
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec![expected_domain.to_string()],
            "{script}"
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "{script}: {:?}",
            intent.affected_ports()
        );
        if let Some(absent) = absent_port {
            assert!(
                !intent.affected_ports().contains(&absent),
                "{script}: {:?}",
                intent.affected_ports()
            );
        }
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn network_userinfo_expansion_redaction_sanitizes_structured_expansions() {
    let expansions = [
        r#"demo:PLACEHOLDER$((8/2))@files.example:8443/report"#,
        r#"demo:PLACEHOLDER${ZONE/x/y}@files.example:8443/report"#,
        r#"demo:PLACEHOLDER${ZONE:-a/b}@files.example:8443/report"#,
        r#"demo:PLACEHOLDER$(printf a/b)@files.example:8443/report"#,
        r#"demo:PLACEHOLDER`printf a/b`@files.example:8443/report"#,
        r#"demo:PLACEHOLDER{{HOST/x/y}}@files.example:8443/report"#,
    ];
    let policy = r#"permit(principal, action == Abalone::Action::"syntax", resource);
           permit(principal, action == Abalone::Action::"execute", resource);"#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    for target in expansions {
        for script in [
            format!("curl \"{target}\""),
            format!("curl \"https://{target}\""),
        ] {
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("userinfo expansion must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.has_network_effect())
                .unwrap_or_else(|| panic!("network intent missing: {script}"));
            assert_eq!(
                intent.network_domains(),
                vec!["files.example".to_string()],
                "{script}: {:?}",
                intent.network_domains()
            );
            assert!(
                intent.affected_ports().contains(&8443),
                "known port must survive userinfo expansion: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(
                intent
                    .network_targets()
                    .iter()
                    .any(|raw| raw.contains("files.example:8443")),
                "raw target evidence must retain host/port: {script}: {:?}",
                intent.network_targets()
            );
            let actions = intent.describe_actions().join(" ");
            assert!(
                !actions.contains("PLACEHOLDER"),
                "userinfo secret leaked into actions: {script}: {actions}"
            );
            assert!(
                actions.contains("files.example") && actions.contains("8443"),
                "actions must preserve host and port evidence: {script}: {actions}"
            );
            let evaluation = engine.evaluate(&script, ShellDialect::Bash).unwrap();
            let all_actions = format!(
                "{} {}",
                evaluation.commands[0].actions.join(" "),
                evaluation.all_actions.join(" ")
            );
            assert!(
                !all_actions.contains("PLACEHOLDER"),
                "userinfo secret leaked into evaluation actions: {script}: {all_actions}"
            );
        }
    }
}

#[test]
fn rejected_explicit_network_endpoints_preserve_raw_target_and_ports() {
    for (script, raw_fragment, expected_domain, expected_port, forbidden_domain) in [
        (
            "curl --proxy https://proxy.example..:8123 https://destination.example/report",
            "proxy.example..:8123",
            "destination.example",
            443,
            "proxy.example",
        ),
        (
            "curl --proxy=https://proxy.example..:8123 https://destination.example/report",
            "proxy.example..:8123",
            "destination.example",
            443,
            "proxy.example",
        ),
        (
            "curl --doh-url https://doh.example..:8443/dns-query https://destination.example",
            "doh.example..:8443",
            "destination.example",
            443,
            "doh.example",
        ),
        (
            "ssh ssh://files.example..",
            "ssh://files.example..",
            "unknown.invalid",
            22,
            "files.example",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("rejected endpoint must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        let domains = intent.network_domains();
        assert!(
            domains.contains(&expected_domain.to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&forbidden_domain.to_string()),
            "rejected host must not fabricate a normalized domain: {script}: {domains:?}"
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "destination/default port missing: {script}: {:?}",
            intent.affected_ports()
        );
        if script.contains(":8123") || script.contains(":8443") {
            let explicit = if script.contains(":8123") { 8123 } else { 8443 };
            assert!(
                intent.affected_ports().contains(&explicit),
                "explicit rejected endpoint port missing: {script}: {:?}",
                intent.affected_ports()
            );
        }
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains(raw_fragment)),
            "raw rejected endpoint target missing: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.has_unknown(),
            "rejected endpoint must fail closed: {script}: {:?}",
            intent.effects
        );
    }

    for (script, domains, port) in [
        (
            "curl --proxy https://proxy.example:8123 https://destination.example/report",
            vec!["proxy.example", "destination.example"],
            8123,
        ),
        ("ssh ssh://files.example:2222", vec!["files.example"], 2222),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            domains.into_iter().map(str::to_string).collect::<Vec<_>>(),
            "{script}"
        );
        assert!(intent.affected_ports().contains(&port), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn rsync_daemon_modules_distinguish_from_ipv6_literals() {
    for (script, expected_domain, expected_ip) in [
        ("rsync db::abc/archive ./copy", Some("db"), None),
        ("rsync db::abc ./copy", Some("db"), None),
        ("rsync demo@db::abc/archive ./copy", Some("db"), None),
        ("rsync cafe::beef/archive ./copy", Some("cafe"), None),
        (
            "rsync [2001:db8::1]::module ./copy",
            None,
            Some("2001:db8::1"),
        ),
        (
            "rsync demo@2001:db8::1:2::module ./copy",
            None,
            Some("2001:db8::1:2"),
        ),
        (
            "rsync 2001:db8::1::module ./copy",
            None,
            Some("2001:db8::1"),
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("rsync daemon script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            expected_domain
                .map(|domain| vec![domain.to_string()])
                .unwrap_or_default(),
            "{script}: {:?}",
            intent.network_domains()
        );
        assert_eq!(
            intent.network_ip_addresses(),
            expected_ip
                .map(|ip| vec![ip.to_string()])
                .unwrap_or_default(),
            "{script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            intent.affected_ports().contains(&873),
            "rsync daemon module port 873 missing: {script}: {:?}",
            intent.affected_ports()
        );
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for (script, expected_domain, expected_port) in [
        ("scp db:archive ./copy", "db", 22),
        ("scp db:archive:2026 ./copy", "db", 22),
        ("scp demo@db::archive ./copy", "db", 22),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec![expected_domain.to_string()],
            "{script}"
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(intent.affected_ports().contains(&expected_port), "{script}");
        assert!(!intent.affected_ports().contains(&873), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn dynamic_userless_ssh_jumps_preserve_expansion_boundaries_and_ports() {
    for (jump, expected_jump) in [
        ("[fe80::1%$((8/2))]:2200", "[fe80::1%$((8/2))]:2200"),
        ("[fe80::1%${ZONE/x/y}]:2200", "[fe80::1%${ZONE/x/y}]:2200"),
        ("[fe80::1%${ZONE:-a/b}]:2200", "[fe80::1%$ZONE]:2200"),
        ("[fe80::1%$(printf a/b)]:2200", "[fe80::1%$(...)]:2200"),
        ("[fe80::1%`printf a/b`]:2200", "[fe80::1%$(...)]:2200"),
        ("[fe80::1%{{HOST/x/y}}]:2200", "[fe80::1%{{HOST/x/y}}]:2200"),
    ] {
        for script in [
            format!("ssh -J \"{jump}\" destination.example"),
            format!("ssh \"-J{jump}\" destination.example"),
            format!("ssh -o \"ProxyJump={jump}\" destination.example"),
        ] {
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("dynamic jump must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "ssh")
                .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
            assert!(
                intent
                    .network_targets()
                    .iter()
                    .any(|target| target == expected_jump),
                "jump target boundary wrong: {script}: {:?}",
                intent.network_targets()
            );
            assert!(
                intent.affected_ports().contains(&2200),
                "jump port lost: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(intent.network_ip_addresses().is_empty(), "{script}");
            assert_eq!(
                intent.network_domains(),
                vec!["destination.example".to_string()],
                "{script}"
            );
            assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
        }
    }
}

#[test]
fn braced_substitution_operators_preserve_authority_and_ports() {
    let operators = [
        "/a/b", "//a/b", "#a/b", "##a/b", "%a/b", "%%a/b", ":-a/b", "-a/b", ":=a/b", "=a/b",
        ":?a/b", "?a/b", ":+a/b", "+a/b", "^a/b", ",a/b",
    ];
    for op in operators {
        let expansion = format!("${{ZONE{op}}}");
        let expected_fragment = if matches!(
            op.as_bytes().first(),
            Some(b'/' | b'#' | b'%' | b'^' | b',')
        ) {
            expansion.clone()
        } else {
            "$ZONE".to_string()
        };
        for script in [
            format!("ssh -J \"demo@[fe80::1%{expansion}]:2200\" destination.example"),
            format!("ssh -J demo@[fe80::1%{expansion}]:2200 destination.example"),
        ] {
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("braced operator must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "ssh")
                .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
            assert!(
                intent
                    .network_targets()
                    .iter()
                    .any(|target| target.contains(&expected_fragment)),
                "braced expansion boundary lost for {op}: {script}: {:?}",
                intent.network_targets()
            );
            assert!(
                intent
                    .network_targets()
                    .iter()
                    .any(|target| target.contains(":2200")),
                "port boundary lost for {op}: {script}: {:?}",
                intent.network_targets()
            );
            assert!(
                intent.affected_ports().contains(&2200),
                "port 2200 lost for {op}: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(intent.network_ip_addresses().is_empty(), "{script}");
            assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
        }
    }

    for expansion in [r"${ZONE/a\/b}", r"${ZONE/a\}b}"] {
        let script = format!("ssh -J \"demo@[fe80::1%{expansion}]:2200\" destination.example");
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("escaped braced pattern must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains(expansion)),
            "escaped braced boundary lost: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.affected_ports().contains(&2200),
            "escaped braced port lost: {script}: {:?}",
            intent.affected_ports()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn httpie_request_data_is_not_treated_as_rejected_network_hosts() {
    for name in ["http", "https", "xh"] {
        for method in ["", "POST ", "GET "] {
            for request in ["name=value", "field:=json", "X-Header:9999", "@payload.txt"] {
                let script = format!("{name} {method}https://api.example/report {request}");
                let program = parse_script(&script, ShellDialect::Bash)
                    .unwrap_or_else(|err| panic!("HTTPie script must parse: {script}: {err}"));
                let lowered = lower_to_intent(&program, ShellDialect::Bash);
                let intent = lowered
                    .intents
                    .iter()
                    .find(|intent| intent.has_network_effect())
                    .unwrap_or_else(|| panic!("HTTPie network intent missing: {script}"));
                assert_eq!(
                    intent.network_domains(),
                    vec!["api.example".to_string()],
                    "request item must not become a host: {script}: {:?}",
                    intent.network_domains()
                );
                assert!(
                    intent.affected_ports().contains(&443),
                    "{script}: {:?}",
                    intent.affected_ports()
                );
                assert!(
                    !intent.affected_ports().contains(&9999),
                    "header value port must not be collected: {script}: {:?}",
                    intent.affected_ports()
                );
                assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
                assert!(
                    !intent
                        .network_targets()
                        .iter()
                        .any(|target| target == request),
                    "request item must not be a network target: {script}: {:?}",
                    intent.network_targets()
                );
            }
        }

        let valid_schemeless = format!("{name} POST api.example:8443/report name=value");
        let program = parse_script(&valid_schemeless, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["api.example".to_string()],
            "{valid_schemeless}"
        );
        assert!(intent.affected_ports().contains(&8443));
        assert!(
            !intent.has_unknown(),
            "{valid_schemeless}: {:?}",
            intent.effects
        );

        let dynamic = format!("{name} POST \"https://$HOST/report\" name=value");
        let program = parse_script(&dynamic, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains("$HOST")),
            "{dynamic}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{dynamic}: {:?}", intent.effects);

        let malformed = format!("{name} POST https://api.example../report name=value");
        let program = parse_script(&malformed, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "malformed destination must still fail closed: {malformed}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains("api.example..")),
            "{malformed}: {:?}",
            intent.network_targets()
        );
        assert!(
            !intent
                .network_targets()
                .iter()
                .any(|target| target == "name=value"),
            "{malformed}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{malformed}: {:?}", intent.effects);
    }
}

#[test]
fn dev_network_literal_dollar_punctuation_preserves_host_and_port() {
    for (script, expected_target, expected_port) in [
        (r#"echo ok >'/dev/tcp/$/443'"#, "/dev/tcp/$/443", 443),
        (
            r#"echo ok >/dev/tcp/example.org$/443"#,
            "/dev/tcp/example.org$/443",
            443,
        ),
        (
            r#"echo ok >/dev/tcp/example.org\$/443"#,
            "/dev/tcp/example.org$/443",
            443,
        ),
        (r#"echo ok >/dev/tcp/$-/443"#, "/dev/tcp/$-/443", 443),
        (r#"echo ok >/dev/tcp/$?/443"#, "/dev/tcp/$?/443", 443),
        (
            r#"echo ok >/dev/tcp/$HOST$/443"#,
            "/dev/tcp/$HOST$/443",
            443,
        ),
        (
            r#"echo ok >/dev/tcp/$HOST\$/443"#,
            "/dev/tcp/$HOST$/443",
            443,
        ),
        (
            r#"echo ok >/dev/tcp/example.org$,/443"#,
            "/dev/tcp/example.org$,/443",
            443,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("literal dollar dev target must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("dev network intent missing: {script}"));
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == expected_target),
            "literal dollar host/port boundary lost: {script}: {:?}",
            intent.network_targets()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "port must remain visible: {script}: {:?}",
            intent.affected_ports()
        );
    }
}

#[test]
fn adjacent_dynamic_expansions_preserve_boundaries_and_ports() {
    let count = 1024usize;
    let suffix_expansion = "${ZONE/x/y}";
    let arithmetic_expansion = "$((8/2))";
    let placeholder_expansion = "{{HOST/x/y}}";
    for (host_body, expected_host_body) in [
        (
            format!("[fe80::1%{}]:2200", suffix_expansion.repeat(count)),
            format!("[fe80::1%{}]:2200", suffix_expansion.repeat(count)),
        ),
        (
            format!("[fe80::1%{}]:2200", arithmetic_expansion.repeat(count)),
            format!("[fe80::1%{}]:2200", arithmetic_expansion.repeat(count)),
        ),
        (
            format!("[fe80::1%{}]:2200", placeholder_expansion.repeat(count)),
            format!("[fe80::1%{}]:2200", placeholder_expansion.repeat(count)),
        ),
    ] {
        let jump = format!("demo@{host_body}");
        let expected_jump = format!("demo@{expected_host_body}");
        let script = format!("ssh -J \"{jump}\" destination.example");
        let program = parse_script(&script, ShellDialect::Bash)
            .expect("adjacent dynamic expansion jump should parse");
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .expect("ssh intent missing");
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == &expected_jump),
            "adjacent expansions must keep complete boundaries: {:?}",
            intent.network_targets().first().map(|s| s.len())
        );
        assert!(
            intent.affected_ports().contains(&2200),
            "adjacent expansions must preserve known port: {:?}",
            intent.affected_ports()
        );
        assert!(intent.has_unknown(), "{:?}", intent.effects);
    }
}

#[test]
fn quoted_literal_dollar_delimiters_keep_network_redaction() {
    let policy = r#"permit(principal, action == Abalone::Action::"syntax", resource);
           permit(principal, action == Abalone::Action::"execute", resource);"#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    for (script, expected_domain, expected_port, secret) in [
        (
            "curl 'https://demo:PLACEHOLDER$@files.example:8443/report'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl \"https://demo:PLACEHOLDER$@files.example:8443/report\"",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            r#"curl https://demo:PLACEHOLDER\$@files.example:8443/report"#,
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://demo:PLACEHOLDER$'@files.example:8443/report",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example:8443/report$?token=PLACEHOLDER'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example:8443/report$'?token=PLACEHOLDER",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example:8443/report$#fragment=PLACEHOLDER'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl \"https://demo:PLACEHOLDER$HOST@files.example:8443/report\"",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("dollar delimiter script must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert!(
            intent
                .network_domains()
                .contains(&expected_domain.to_string()),
            "destination domain must remain visible: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "known port must remain visible: {script}: {:?}",
            intent.affected_ports()
        );
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains(secret),
            "secret leaked into describe_actions: {script}: {actions}"
        );
        let effect_descriptions = intent
            .effects
            .iter()
            .map(Effect::describe)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            !effect_descriptions.contains(secret),
            "secret leaked into effect descriptions: {script}: {effect_descriptions}"
        );
        let evaluation = engine.evaluate(script, ShellDialect::Bash).unwrap();
        let all_actions = format!(
            "{} {}",
            evaluation.commands[0].actions.join(" "),
            evaluation.all_actions.join(" ")
        );
        assert!(
            !all_actions.contains(secret),
            "secret leaked into evaluation actions: {script}: {all_actions}"
        );
        assert!(
            all_actions.contains(expected_domain),
            "destination domain missing from actions: {script}: {all_actions}"
        );
    }

    // Quoted literal dollar characters outside URL delimiters render as
    // literal characters rather than being over-redacted.
    for (script, literal_fragment) in [
        ("curl 'https://files.example:8443/report/$*'", "/report/$*"),
        ("curl 'https://files.example:8443/report/$@'", "/report/$@"),
        ("curl 'https://files.example:8443/report/$?'", "/report/$"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        let actions = intent.describe_actions().join(" ");
        assert!(
            actions.contains("files.example:8443") && actions.contains(literal_fragment),
            "ordinary quoted literal URL must not be over-redacted: {script}: {actions}"
        );
    }

    // Embedded URL redaction in file/redirect targets also handles literal
    // dollar userinfo delimiters.
    let redirect_script = "echo ok > '/tmp/https://demo:PLACEHOLDER$@files.example/report'";
    let program = parse_script(redirect_script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let actions = lowered
        .intents
        .iter()
        .map(|intent| intent.describe_actions().join(" "))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !actions.contains("PLACEHOLDER"),
        "file target leaked placeholder userinfo: {actions}"
    );
    assert!(
        actions.contains("files.example"),
        "file target lost sanitized host: {actions}"
    );
}

#[test]
fn dns_query_options_preserve_rejected_and_dynamic_operands() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.network_raw_operands.contains("example.org..") };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    for name in ["dig", "host", "nslookup"] {
        for option in [
            "-q example.org..",
            "-qexample.org..",
            "--query=example.org..",
            "--query example.org..",
        ] {
            let script = format!("{name} {option}");
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("DNS option script must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.has_dns_resolve())
                .unwrap_or_else(|| panic!("DNS intent missing: {script}"));
            assert_eq!(
                intent.network_domains(),
                vec!["unknown.invalid".to_string()],
                "rejected query option must stay unresolved: {script}: {:?}",
                intent.network_domains()
            );
            assert!(
                intent
                    .network_raw_operands()
                    .contains(&"example.org..".to_string()),
                "rejected query option must retain raw operand: {script}: {:?}",
                intent.network_raw_operands()
            );
            assert!(
                !intent
                    .network_raw_operands()
                    .iter()
                    .any(|operand| operand.starts_with('-')),
                "option token must not become a raw operand: {script}: {:?}",
                intent.network_raw_operands()
            );
            let actions = intent.describe_actions().join(" ");
            assert!(
                actions.contains("example.org.."),
                "rejected query option must appear in actions: {script}: {actions}"
            );
            assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
            let evaluation = engine.evaluate(&script, ShellDialect::Bash).unwrap();
            assert!(
                !evaluation.allowed,
                "Cedar must observe rejected DNS query option: {script}"
            );
        }

        let dynamic_script = format!("{name} -q\"$NAME\"");
        let program = parse_script(&dynamic_script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_dns_resolve())
            .unwrap();
        assert!(
            intent.network_raw_operands().contains(&"$NAME".to_string()),
            "dynamic query option must retain raw operand: {dynamic_script}: {:?}",
            intent.network_raw_operands()
        );
        assert!(intent.has_unknown(), "{dynamic_script}");
        let actions = intent.describe_actions().join(" ");
        assert!(
            actions.contains("$NAME"),
            "dynamic query option must appear in actions: {dynamic_script}: {actions}"
        );

        for option in [
            "-q example.org",
            "-qexample.org",
            "--query=example.org",
            "--query example.org",
        ] {
            let script = format!("{name} {option}");
            let program = parse_script(&script, ShellDialect::Bash).unwrap();
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.has_dns_resolve())
                .unwrap();
            assert!(
                intent
                    .network_domains()
                    .contains(&"example.org".to_string()),
                "valid query option must resolve: {script}: {:?}",
                intent.network_domains()
            );
            assert!(
                intent.network_raw_operands().is_empty(),
                "valid query option must not add raw operands: {script}: {:?}",
                intent.network_raw_operands()
            );
            assert!(intent.affected_ports().contains(&53), "{script}");
            assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
        }
    }

    let multiple = "dig -q first.example -q second.example";
    let program = parse_script(multiple, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_dns_resolve())
        .unwrap();
    assert_eq!(
        intent.network_domains(),
        vec!["first.example".to_string(), "second.example".to_string()],
        "{:?}",
        intent.network_domains()
    );
    assert!(intent.network_raw_operands().is_empty());
    assert!(!intent.has_unknown(), "{:?}", intent.effects);

    let duplicate = "dig -q example.org.. example.org..";
    let program = parse_script(duplicate, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_dns_resolve())
        .unwrap();
    assert_eq!(
        intent.network_raw_operands(),
        vec!["example.org..".to_string()],
        "duplicate positional/option DNS evidence must not be repeated"
    );

    let reverse = "dig -x 192.0.2.1";
    let program = parse_script(reverse, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_dns_resolve())
        .unwrap();
    assert!(intent
        .network_ip_addresses()
        .contains(&"192.0.2.1".to_string()));
    assert!(intent.network_raw_operands().is_empty());
    assert!(!intent.has_unknown(), "{:?}", intent.effects);
}

#[test]
fn httpie_lowercase_and_mixed_methods_retain_destination() {
    use abalone::{IntentKind, NetworkOperation};
    for name in ["http", "https", "xh"] {
        for method in [
            "get", "post", "put", "delete", "patch", "GeT", "Post", "DELETE", "PATCH",
        ] {
            let script = format!(
                "{name} {method} https://api.example:8443/report name=value X-Header:9999 @payload.txt"
            );
            let program = parse_script(&script, ShellDialect::Bash)
                .unwrap_or_else(|err| panic!("HTTPie script must parse: {script}: {err}"));
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.has_network_send())
                .unwrap_or_else(|| panic!("HTTPie network intent missing: {script}"));
            assert_eq!(
                intent.network_domains(),
                vec!["api.example".to_string()],
                "{script}: {:?}",
                intent.network_domains()
            );
            assert!(
                intent.affected_ports().contains(&8443),
                "{script}: {:?}",
                intent.affected_ports()
            );
            assert!(
                !intent.affected_ports().contains(&9999),
                "header value port must not be collected: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(
                intent
                    .network_targets()
                    .contains(&"https://api.example:8443/report".to_string()),
                "{script}: {:?}",
                intent.network_targets()
            );
            assert!(
                intent
                    .network_targets()
                    .iter()
                    .all(|target| !target.eq_ignore_ascii_case(method)
                        && target != "name=value"
                        && target != "@payload.txt"),
                "method/request items must not become targets: {script}: {:?}",
                intent.network_targets()
            );
            assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
            assert!(intent
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::NetworkSend { .. })));
            let actions = intent.describe_actions().join(" ");
            assert!(
                actions.contains("api.example") && actions.contains("8443"),
                "{script}: {actions}"
            );
        }

        let schemeless = format!("{name} get api.example:8443/report name=value");
        let program = parse_script(&schemeless, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["api.example".to_string()],
            "{schemeless}"
        );
        assert!(intent.affected_ports().contains(&8443), "{schemeless}");
        assert!(!intent.has_unknown(), "{schemeless}");

        let method_only_destination = format!("{name} get https://api.example:8443/report");
        let program = parse_script(&method_only_destination, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["api.example".to_string()],
            "{method_only_destination}"
        );
        assert!(
            intent.affected_ports().contains(&8443),
            "{method_only_destination}"
        );
        assert!(!intent.has_unknown(), "{method_only_destination}");

        let malformed = format!("{name} get https://api.example../report name=value");
        let program = parse_script(&malformed, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["unknown.invalid".to_string()],
            "{malformed}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains("api.example..")),
            "{malformed}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{malformed}");

        let dynamic = format!("{name} post \"https://$HOST/report\" name=value");
        let program = parse_script(&dynamic, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains("$HOST")),
            "{dynamic}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{dynamic}: {:?}", intent.effects);

        // A sole alphabetic operand remains a destination, matching HTTPie's
        // ambiguity handling rather than dropping it as a method.
        let sole = format!("{name} get");
        let program = parse_script(&sole, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent.network_domains().contains(&"get".to_string()),
            "{sole}: {:?}",
            intent.network_domains()
        );
        let _ = NetworkOperation::Send;
    }
}

#[test]
fn rejected_ipv6_endpoint_hosts_preserve_ports_but_malformed_ports_stay_malformed() {
    for (script, raw_fragment, expected_port, extra_domain) in [
        (
            "curl --proxy 'https://[fe80::1%lan%zz]:8123' https://destination.example",
            "[fe80::1%lan%zz]:8123",
            8123,
            Some("destination.example"),
        ),
        (
            "curl --doh-url 'https://[fe80::1%lan%zz]:8443/dns-query' https://destination.example",
            "[fe80::1%lan%zz]:8443",
            8443,
            Some("destination.example"),
        ),
        (
            "ssh 'ssh://[fe80::1%lan%zz]:8123'",
            "ssh://[fe80::1%lan%zz]:8123",
            8123,
            None,
        ),
        (
            "curl 'https://[fe80::1%lan%zz]:8123/report'",
            "https://[fe80::1%lan%zz]:8123/report",
            8123,
            None,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("rejected IPv6 endpoint must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert!(
            intent.network_ip_addresses().is_empty(),
            "rejected IPv6 zone must not publish an IP: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            intent
                .network_domains()
                .contains(&"unknown.invalid".to_string()),
            "rejected IPv6 endpoint must be unresolved: {script}: {:?}",
            intent.network_domains()
        );
        if let Some(domain) = extra_domain {
            assert!(
                intent.network_domains().contains(&domain.to_string()),
                "{script}: {:?}",
                intent.network_domains()
            );
        }
        assert!(
            !intent
                .network_domains()
                .iter()
                .any(|domain| domain.contains("fe80")),
            "rejected IPv6 host must not become a domain: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "independently parsed port must survive: {script}: {:?}",
            intent.affected_ports()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains(raw_fragment)),
            "raw rejected endpoint must stay policy-visible: {script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Invalid zone with missing port remains unresolved without fabricating a
    // domain or IP.
    for script in [
        "curl --proxy 'https://[fe80::1%lan%zz]' https://destination.example",
        "ssh 'ssh://[fe80::1%lan%zz]'",
        "curl 'https://[fe80::1%lan%zz]/report'",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(intent
            .network_domains()
            .contains(&"unknown.invalid".to_string()));
        assert!(intent.has_unknown(), "{script}");
    }

    // Valid bracketed IPv6 zones keep their normalized IP and explicit port.
    for (script, expected_ip, expected_port, extra_domain) in [
        (
            "curl --proxy 'https://[2001:db8::1%lan]:8123' https://destination.example",
            "2001:db8::1",
            8123,
            Some("destination.example"),
        ),
        (
            "curl --doh-url 'https://[2001:db8::1%lan]:8443/dns-query' https://destination.example",
            "2001:db8::1",
            8443,
            Some("destination.example"),
        ),
        (
            "ssh 'ssh://[2001:db8::1%lan]:2222'",
            "2001:db8::1",
            2222,
            None,
        ),
        (
            "curl 'https://[2001:db8::1%lan]:8123/report'",
            "2001:db8::1",
            8123,
            None,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "{script}: {:?}",
            intent.affected_ports()
        );
        if let Some(domain) = extra_domain {
            assert!(intent.network_domains().contains(&domain.to_string()));
        }
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Genuinely malformed or out-of-range port fields stay malformed for
    // explicit endpoints (no fabricated endpoint evidence) and for
    // destinations/SSH URIs (raw target plus unresolved evidence, no IP/port).
    for script in [
        "curl --proxy 'https://proxy.example:not-a-port' https://destination.example",
        "curl --proxy 'https://proxy.example:8443:' https://destination.example",
        "curl --proxy 'https://[fe80::1%lan%zz]:not-a-port' https://destination.example",
        "curl --proxy 'https://[2001:db8::1%lan]:99999' https://destination.example",
        "curl --doh-url 'https://dns.example:99999/dns-query' https://destination.example",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert_eq!(
            intent.network_domains(),
            vec!["destination.example".to_string()],
            "malformed explicit port must not fabricate endpoint evidence: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(intent.affected_ports().contains(&443), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for (script, forbidden_ip) in [
        (
            "curl 'https://[2001:db8::1%lan]:99999/report'",
            "2001:db8::1",
        ),
        ("ssh 'ssh://[2001:db8::1%lan]:not-a-port'", "2001:db8::1"),
        (
            "curl 'https://[fe80::1%lan%zz]:not-a-port/report'",
            "fe80::1",
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent.network_ip_addresses().is_empty(),
            "malformed port must not classify host: {script}: {:?}",
            intent.network_ip_addresses()
        );
        assert!(
            !intent
                .network_ip_addresses()
                .iter()
                .any(|ip| ip.contains(forbidden_ip)),
            "{script}"
        );
        assert!(
            intent
                .network_domains()
                .contains(&"unknown.invalid".to_string()),
            "malformed port destination must stay unresolved: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Scheme-less URL-tool destinations and user-qualified SSH destinations
    // follow the same rejected-host vs malformed-port rules.
    let program = parse_script("curl '[fe80::1%lan%zz]:8123'", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert!(intent.network_ip_addresses().is_empty());
    assert!(intent
        .network_domains()
        .contains(&"unknown.invalid".to_string()));
    assert!(intent.affected_ports().contains(&8123));
    assert!(intent
        .network_targets()
        .iter()
        .any(|target| target.contains("[fe80::1%lan%zz]:8123")));
    assert!(intent.has_unknown());

    let program = parse_script("curl '[2001:db8::1%lan]:8123'", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert_eq!(
        intent.network_ip_addresses(),
        vec!["2001:db8::1".to_string()]
    );
    assert!(intent.affected_ports().contains(&8123));
    assert!(!intent.has_unknown());

    for script in [
        "curl '[2001:db8::1%lan]:not-a-port'",
        "curl '[2001:db8::1%lan]:99999'",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(intent.has_unknown(), "{script}");
    }

    for (script, expected_port) in [
        ("ssh 'demo@[fe80::1%lan%zz]:8123'", 8123u16),
        ("ssh 'demo@[fe80::1%lan%zz]:not-a-port'", 0u16),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(
            intent
                .network_domains()
                .contains(&"unknown.invalid".to_string()),
            "{script}: {:?}",
            intent.network_domains()
        );
        if expected_port != 0 {
            assert!(
                intent.affected_ports().contains(&expected_port),
                "{script}: {:?}",
                intent.affected_ports()
            );
        }
        assert!(intent.has_unknown(), "{script}");
    }
}

#[test]
fn rsync_daemon_separator_scanning_is_bounded_for_colon_heavy_modules() {
    let module = format!("{}x", "a::".repeat(2048));
    let script = format!("rsync files.example::module/{module} ./copy");
    let program =
        parse_script(&script, ShellDialect::Bash).expect("colon-heavy rsync module must parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .expect("rsync network intent missing");
    assert_eq!(
        intent.network_domains(),
        vec!["files.example".to_string()],
        "{:?}",
        intent.network_domains()
    );
    assert!(intent.affected_ports().contains(&873));
    assert!(intent
        .network_targets()
        .iter()
        .any(|target| target.starts_with("files.example::module/")));
    assert!(!intent.has_unknown(), "{:?}", intent.effects);

    // Colon-heavy module components also work for complete IPv6 daemon hosts
    // with and without brackets.
    let dense_module = format!("rsync files.example::module{} ./copy", "a::".repeat(2048));
    let program = parse_script(&dense_module, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert_eq!(intent.network_domains(), vec!["files.example".to_string()]);
    assert!(intent.affected_ports().contains(&873));
    assert!(!intent.has_unknown(), "{:?}", intent.effects);

    for (script, expected_ip) in [
        ("rsync 2001:db8::1::module/a::b::x ./copy", "2001:db8::1"),
        ("rsync fe80::1::module ./copy", "fe80::1"),
        ("rsync [2001:db8::1]::module/a::b::x ./copy", "2001:db8::1"),
        ("rsync demo@2001:db8::1::module/a::b ./copy", "2001:db8::1"),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("rsync intent missing: {script}"));
        assert_eq!(
            intent.network_ip_addresses(),
            vec![expected_ip.to_string()],
            "{script}"
        );
        assert!(intent.network_domains().is_empty(), "{script}");
        assert!(intent.affected_ports().contains(&873), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Malformed IPv6-like daemon hosts stay unresolved rather than grabbing a
    // prefix as a domain/IP and remain bounded for colon-heavy text.
    let malformed = format!("rsync 2001:db8:zz::module/{module} ./copy");
    let program = parse_script(&malformed, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_network_effect())
        .unwrap();
    assert!(intent.network_ip_addresses().is_empty(), "{:?}", intent);
    assert!(intent
        .network_domains()
        .contains(&"unknown.invalid".to_string()));
    assert!(intent.has_unknown());
}

#[test]
fn file_target_sanitizer_reuses_expansion_index_across_embedded_urls_and_preserves_semantics() {
    let count = 512usize;
    let embedded = "https://alice:SECRET@files.example/${X}/";
    let raw = format!("downloads/{}", embedded.repeat(count));
    let script = format!("echo ok > '{raw}'");
    let program = parse_script(&script, ShellDialect::Bash)
        .expect("repeated embedded URL file target must parse");
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_file_write())
        .expect("redirect write intent missing");
    let actions = intent.describe_actions().join(" ");
    assert!(
        !actions.contains("alice") && !actions.contains("SECRET"),
        "embedded URL credentials leaked into actions"
    );
    assert!(
        actions.contains("files.example") && actions.contains("${X}"),
        "embedded URL host/path semantics lost"
    );
    assert!(
        actions.matches("files.example").count() >= count,
        "every embedded URL must be sanitized and retained"
    );

    let query_script = "echo ok > 'downloads/https://example.org/report?token=MARKER'";
    let program = parse_script(query_script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_file_write())
        .unwrap();
    let actions = intent.describe_actions().join(" ");
    assert!(!actions.contains("MARKER"), "{actions}");
    assert!(
        actions.contains("downloads/https://example.org/report"),
        "{actions}"
    );
}

#[test]
fn ssh_expansion_aware_brackets_and_colons_preserve_jump_ports() {
    let jumps = [
        "demo@[fe80::1%${ZONE[0]}]:2200",
        "demo@[fe80::1%${ZONE:-a/b}]:2200",
        "demo@${JUMP:1}:2200",
        "demo@${JUMP:-a/b}:2200",
        "demo@${JUMP/x/y}:2200",
        "demo@${ARRAY[0]}:2200",
    ];
    for jump in jumps {
        for script in [
            format!("ssh -J \"{jump}\" destination.example"),
            format!("ssh \"-J{jump}\" destination.example"),
            format!("ssh \"{jump}\" destination.example"),
        ] {
            let program = parse_script(&script, ShellDialect::Bash).unwrap_or_else(|err| {
                panic!("dynamic jump/destination must parse: {script}: {err}")
            });
            let lowered = lower_to_intent(&program, ShellDialect::Bash);
            let intent = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "ssh")
                .unwrap_or_else(|| panic!("ssh intent missing: {script}"));
            assert!(
                intent.affected_ports().contains(&2200),
                "known port 2200 lost: {script}: {:?}",
                intent.affected_ports()
            );
            assert!(
                intent.network_ip_addresses().is_empty(),
                "dynamic host must not fabricate an IP: {script}: {:?}",
                intent.network_ip_addresses()
            );
            assert!(
                intent.network_targets().iter().any(|target| {
                    target.contains("2200") && (target.contains('$') || target.contains("{{"))
                }),
                "raw dynamic host target lost: {script}: {:?}",
                intent.network_targets()
            );
            if script.contains("-J") {
                assert!(
                    intent
                        .network_domains()
                        .contains(&"destination.example".to_string()),
                    "{script}: {:?}",
                    intent.network_domains()
                );
                assert!(
                    !intent
                        .network_domains()
                        .iter()
                        .any(|domain| domain.contains("fe80") || domain.contains("JUMP")),
                    "{script}: {:?}",
                    intent.network_domains()
                );
            }
            assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
        }
    }

    // Userless direct destinations with array subscripts or substitution
    // colons keep their port and dynamic evidence too.
    for script in [
        "ssh \"[fe80::1%${ZONE[0]}]:2200\"",
        "ssh \"demo@${JUMP:1}:2200\"",
        "ssh \"${ARRAY[0]}:2200\"",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("direct dynamic destination must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap();
        assert!(
            intent.affected_ports().contains(&2200),
            "{script}: {:?}",
            intent.affected_ports()
        );
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    // Malformed literal brackets still fail closed without a fabricated host.
    for script in [
        "ssh \"[fe80::1%${ZONE[0]}:2200\"",
        "ssh \"demo@[fe80::1%${ZONE[0]}]extra:2200\"",
        "ssh 'demo@[fe80::1%lan~0%zz]:2200'",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap_or_else(|err| {
            panic!("malformed bracket destination must parse: {script}: {err}")
        });
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "ssh")
            .unwrap();
        assert!(intent.network_ip_addresses().is_empty(), "{script}");
        assert!(
            !intent
                .network_domains()
                .iter()
                .any(|domain| domain.contains("fe80")),
            "{script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn quoted_literal_expansion_url_delimiters_are_redacted() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let cases = [
        (
            "curl 'https://demo:PLACEHOLDER$(tag@files.example:8443/report)'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl \"https://demo:PLACEHOLDER\\$(tag@files.example:8443/report)\"",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl https://demo:PLACEHOLDER\\$\\(tag@files.example:8443/report\\)",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://demo:PLACEHOLDER${tag@files.example:8443}/report'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://demo:PLACEHOLDER${tag:secret@files.example:8443}/report'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://demo:PLACEHOLDER{{tag@files.example:8443}}/report'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://demo:PLACEHOLDER`tag@files.example:8443/report`'",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report$(tag?token=PLACEHOLDER)'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl \"https://files.example/report\\$(tag?token=PLACEHOLDER)\"",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report${tag?token=PLACEHOLDER}'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report{{tag?token=PLACEHOLDER}}'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report`tag?token=PLACEHOLDER`'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report$(tag#fragment=PLACEHOLDER)'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report${tag#fragment=PLACEHOLDER}'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report{{tag#fragment=PLACEHOLDER}}'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl 'https://files.example/report`tag#fragment=PLACEHOLDER`'",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
        (
            "curl \"https://demo:PLACEHOLDER$(printf a/b)@files.example:8443/report\"",
            "files.example",
            8443,
            "PLACEHOLDER",
        ),
        (
            "curl \"https://files.example/report${ZONE/a/b}\"",
            "files.example",
            443,
            "PLACEHOLDER",
        ),
    ];
    for (script, expected_domain, expected_port, secret) in cases {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("quoted literal URL must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert!(
            intent
                .network_domains()
                .contains(&expected_domain.to_string()),
            "destination domain lost: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "known port lost: {script}: {:?}",
            intent.affected_ports()
        );
        assert!(
            !intent
                .network_domains()
                .iter()
                .any(|domain| domain.contains(secret)),
            "placeholder leaked into domains: {script}: {:?}",
            intent.network_domains()
        );
        let actions = intent.describe_actions().join(" ");
        let effect_descriptions = intent
            .effects
            .iter()
            .map(Effect::describe)
            .collect::<Vec<_>>()
            .join(" ");
        let evaluation = engine
            .evaluate(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("evaluation failed: {script}: {err}"));
        let all_actions = format!(
            "{} {}",
            evaluation.commands[0].actions.join(" "),
            evaluation.all_actions.join(" ")
        );
        for rendered in [&actions, &effect_descriptions, &all_actions] {
            assert!(
                !rendered.contains(secret),
                "placeholder/query leaked for {script}: {rendered}"
            );
            assert!(
                rendered.contains(expected_domain),
                "host missing from actions for {script}: {rendered}"
            );
        }
        assert!(
            actions.contains(&expected_port.to_string()),
            "port missing from actions for {script}: {actions}"
        );
    }

    // Embedded URL redaction in file/redirect targets handles literal
    // expansion-looking userinfo/query text the same way.
    for script in [
        "echo ok > '/tmp/https://demo:PLACEHOLDER$(tag@files.example:8443/report)'",
        "echo ok > '/tmp/https://demo:PLACEHOLDER${tag@files.example:8443}/report'",
        "echo ok > '/tmp/https://demo:PLACEHOLDER{{tag@files.example:8443}}/report'",
        "echo ok > '/tmp/https://demo:PLACEHOLDER`tag@files.example:8443/report`'",
        "echo ok > '/tmp/https://files.example/report$(tag?token=PLACEHOLDER)'",
        "echo ok > '/tmp/https://files.example/report${tag?token=PLACEHOLDER}'",
        "echo ok > '/tmp/https://files.example/report{{tag?token=PLACEHOLDER}}'",
        "echo ok > '/tmp/https://files.example/report`tag?token=PLACEHOLDER`'",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("quoted literal redirect must parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let actions = lowered
            .intents
            .iter()
            .map(|intent| intent.describe_actions().join(" "))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            !actions.contains("PLACEHOLDER"),
            "file target leaked placeholder/query: {script}: {actions}"
        );
        assert!(
            actions.contains("files.example"),
            "file target lost host: {script}: {actions}"
        );
    }
}

#[test]
fn dns_explicit_query_names_resembling_record_types_are_preserved() {
    for name in ["dig", "host", "nslookup"] {
        for query in ["ns", "hosts", "txt", "mx", "a"] {
            for spelling in [
                format!("-q {query}"),
                format!("-q{query}"),
                format!("--query {query}"),
                format!("--query={query}"),
            ] {
                let script = format!("{name} {spelling}");
                let program = parse_script(&script, ShellDialect::Bash)
                    .unwrap_or_else(|err| panic!("DNS explicit script parse: {script}: {err}"));
                let lowered = lower_to_intent(&program, ShellDialect::Bash);
                let intent = lowered
                    .intents
                    .iter()
                    .find(|intent| intent.has_dns_resolve())
                    .unwrap_or_else(|| panic!("DNS intent missing: {script}"));
                assert_eq!(
                    intent.network_domains(),
                    vec![query.to_string()],
                    "explicit query name must resolve even when it resembles a type: {script}"
                );
                assert!(
                    intent.network_raw_operands().is_empty(),
                    "valid explicit query name must not add raw operands: {script}: {:?}",
                    intent.network_raw_operands()
                );
                assert!(intent.affected_ports().contains(&53), "{script}");
                assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
            }
        }
    }

    for script in [
        "dig example.org mx",
        "dig -t mx example.org",
        "host -t mx example.org",
        "dig example.org hosts",
        "getent hosts example.org",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("DNS positional script parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_dns_resolve())
            .unwrap_or_else(|| panic!("DNS intent missing: {script}"));
        assert!(
            intent
                .network_domains()
                .contains(&"example.org".to_string()),
            "positional DNS query must resolve: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            !intent
                .network_domains()
                .iter()
                .any(|domain| domain == "mx" || domain == "hosts"),
            "positional type/database keyword must not become a target: {script}: {:?}",
            intent.network_domains()
        );
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
    }

    for (script, raw_operand) in [
        ("dig -q ns..", "ns.."),
        ("dig -q \"$NAME\"", "$NAME"),
        ("nslookup --query=hosts..", "hosts.."),
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("DNS malformed explicit parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_dns_resolve())
            .unwrap_or_else(|| panic!("DNS intent missing: {script}"));
        assert!(
            intent
                .network_raw_operands()
                .contains(&raw_operand.to_string()),
            "malformed/dynamic explicit query must remain raw: {script}: {:?}",
            intent.network_raw_operands()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn nslookup_query_type_switches_are_not_query_names() {
    for switch in [
        "-query=mx",
        "-querytype=MX",
        "-type=ns",
        "-ty=txt",
        "-query=hosts",
        "-q=mx",
        "-qu=a",
        "-TYPE=MX",
    ] {
        let script = format!("nslookup {switch} example.org");
        let program = parse_script(&script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("nslookup switch script parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_dns_resolve())
            .unwrap_or_else(|| panic!("DNS intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec!["example.org".to_string()],
            "nslookup query-type switch must be excluded and host preserved: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.network_raw_operands().is_empty(),
            "query-type switch must not add raw operands: {script}: {:?}",
            intent.network_raw_operands()
        );
        assert!(intent.affected_ports().contains(&53), "{script}");
        assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
        let actions = intent.describe_actions().join(" ");
        assert!(
            !actions.contains("uery=")
                && !actions.contains("ype=")
                && !actions.contains("=mx")
                && !actions.contains("=ns"),
            "query-type switch leaked as operand: {script}: {actions}"
        );
    }

    // `-q` remains a query name in dig; a separated nslookup `-q mx` query
    // name is also preserved by the generic query option collector.
    let dig = parse_script("dig -q ns example.org", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&dig, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.has_dns_resolve())
        .unwrap();
    assert!(
        intent.network_domains().contains(&"ns".to_string())
            && intent
                .network_domains()
                .contains(&"example.org".to_string()),
        "{:?}",
        intent.network_domains()
    );

    for script in [
        "nslookup -query=mx example.org..",
        "nslookup -query=mx \"$NAME\"",
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_dns_resolve())
            .unwrap();
        assert!(
            !intent
                .network_raw_operands()
                .iter()
                .any(|operand| operand.contains("uery=")),
            "query-type switch leaked into raw operands: {script}: {:?}",
            intent.network_raw_operands()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}

#[test]
fn httpie_value_options_are_consumed_before_request_item_truncation() {
    use abalone::IntentKind;
    let options = [
        vec!["--pretty", "all"],
        vec!["--pretty=all"],
        vec!["--style", "monokai"],
        vec!["-s", "monokai"],
        vec!["--print", "Hb"],
        vec!["-p", "Hb"],
        vec!["--boundary", "BOUNDARY"],
        vec!["--session", "session.json"],
        vec!["--session-read-only", "ro.json"],
        vec!["--auth", "user:pass"],
        vec!["-a", "user:pass"],
        vec!["--auth-type", "basic"],
        vec!["-A", "basic"],
        vec!["--proxy", "https:http://proxy.example:8080"],
        vec!["--verify", "no"],
        vec!["--cert", "cert.pem"],
        vec!["--cert-key", "key.pem"],
        vec!["--timeout", "5"],
        vec!["--output", "report.txt"],
        vec!["-o", "report.txt"],
        vec!["--response-charset", "utf-8"],
        vec!["--response-mime", "application/json"],
        vec!["--format-options", "json.indent:2"],
    ];
    for name in ["http", "https", "xh"] {
        for option in &options {
            for method in ["GET", "get", "GeT", "POST", "post"] {
                let script = format!(
                    "{name} {} {method} https://api.example:8443/report name=value X-Header:9999",
                    option.join(" ")
                );
                let program = parse_script(&script, ShellDialect::Bash)
                    .unwrap_or_else(|err| panic!("HTTPie option script parse: {script}: {err}"));
                let lowered = lower_to_intent(&program, ShellDialect::Bash);
                let intent = lowered
                    .intents
                    .iter()
                    .find(|intent| intent.has_network_send())
                    .unwrap_or_else(|| panic!("HTTPie network intent missing: {script}"));
                assert_eq!(
                    intent.network_domains(),
                    vec!["api.example".to_string()],
                    "HTTPie option value or method became destination: {script}: {:?}",
                    intent.network_domains()
                );
                assert!(
                    intent.affected_ports().contains(&8443),
                    "HTTPie destination port lost: {script}: {:?}",
                    intent.affected_ports()
                );
                assert!(
                    !intent.affected_ports().contains(&9999),
                    "HTTPie header value port collected: {script}: {:?}",
                    intent.affected_ports()
                );
                assert!(!intent.has_unknown(), "{script}: {:?}", intent.effects);
                assert!(
                    intent
                        .network_targets()
                        .contains(&"https://api.example:8443/report".to_string()),
                    "HTTPie destination lost: {script}: {:?}",
                    intent.network_targets()
                );
                assert!(
                    intent
                        .intents
                        .iter()
                        .any(|kind| matches!(kind, IntentKind::NetworkSend { .. })),
                    "{script}"
                );
                let actions = intent.describe_actions().join(" ");
                assert!(
                    actions.contains("api.example") && actions.contains("8443"),
                    "{script}: {actions}"
                );
            }
        }
    }

    // Explicit output writing still sees the output path after value options.
    let script = "http --pretty all --output report.txt GET https://api.example:8443/report";
    let program = parse_script(script, ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&program, ShellDialect::Bash);
    let intent = lowered
        .intents
        .iter()
        .find(|intent| intent.program == "http")
        .unwrap();
    assert!(
        intent
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::FileWrite { paths, .. } if paths.contains(&"report.txt".to_string()))),
        "HTTPie output path lost: {:?}",
        intent.effects
    );
    assert_eq!(
        intent.network_domains(),
        vec!["api.example".to_string()],
        "{:?}",
        intent.network_domains()
    );
    assert!(intent.affected_ports().contains(&8443));

    // Malformed/dynamic destinations still fail closed after option values.
    for (script, expected_raw, unresolved) in [
        (
            "http --pretty all GET https://api.example../report",
            "https://api.example../report",
            true,
        ),
        (
            "http --response-charset utf-8 GET \"https://$HOST/report\"",
            "https://$HOST/report",
            false,
        ),
    ] {
        let program = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap();
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target == expected_raw),
            "destination lost for {script}: {:?}",
            intent.network_targets()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
        if unresolved {
            assert!(
                intent
                    .network_domains()
                    .contains(&"unknown.invalid".to_string()),
                "{script}: {:?}",
                intent.network_domains()
            );
        }
    }
}

#[test]
fn transfer_usernames_ignore_expansion_internal_colons_and_keep_static_hosts() {
    let cases = [
        (
            "scp \"${LOGIN:-demo}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${LOGIN-demo}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${LOGIN/a:b}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${LOGIN#a:b}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${LOGIN%a:b}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${ARRAY[0]}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${LOGIN/a\\/b}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "rsync \"${LOGIN:-demo}@files.example::module\" ./copy",
            "files.example",
            873,
        ),
        (
            "rsync \"${LOGIN/a:b}@files.example::module\" ./copy",
            "files.example",
            873,
        ),
        (
            "sftp \"${LOGIN:-demo}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "scp '${LOGIN:-demo}@files.example:/srv/report' ./copy",
            "files.example",
            22,
        ),
        (
            "scp \"${LOGIN:1:2}@files.example:/srv/report\" ./copy",
            "files.example",
            22,
        ),
        (
            "rsync '${LOGIN/a:b}@files.example::module' ./copy",
            "files.example",
            873,
        ),
        (
            "ssh \"${LOGIN/a:b}@files.example:2200\"",
            "files.example",
            2200,
        ),
        (
            "ssh \"${LOGIN:-demo}@files.example:2200\"",
            "files.example",
            2200,
        ),
    ];
    for (script, expected_domain, expected_port) in cases {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("transfer expansion script parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert_eq!(
            intent.network_domains(),
            vec![expected_domain.to_string()],
            "static transfer host lost across expansion colons: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent.affected_ports().contains(&expected_port),
            "transfer port lost: {script}: {:?}",
            intent.affected_ports()
        );
        assert!(
            !intent
                .network_domains()
                .iter()
                .any(|domain| domain.contains("LOGIN") || domain.contains("ARRAY")),
            "expansion username leaked as a fake host: {script}: {:?}",
            intent.network_domains()
        );
        assert!(
            intent
                .network_targets()
                .iter()
                .any(|target| target.contains("files.example")),
            "raw transfer target evidence lost: {script}: {:?}",
            intent.network_targets()
        );
    }

    for script in [
        "scp \"${LOGIN:-demo}@[2001:db8::1]:/srv/report\" ./copy",
        "rsync \"${LOGIN/a:b}@[2001:db8::1]::module\" ./copy",
        "git clone \"${LOGIN/a:b}@files.example:repo.git\"",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("bracket/git transfer script parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert!(
            intent
                .network_domains()
                .iter()
                .any(|domain| domain == "files.example")
                || intent
                    .network_ip_addresses()
                    .iter()
                    .any(|ip| ip == "2001:db8::1"),
            "static host/IP lost: {script}: {:?} {:?}",
            intent.network_domains(),
            intent.network_ip_addresses()
        );
        assert!(
            !intent
                .network_domains()
                .iter()
                .any(|domain| domain.contains("LOGIN")),
            "username expansion leaked as host: {script}: {:?}",
            intent.network_domains()
        );
    }

    for script in [
        "scp \"${LOGIN/a:b}@files.example..:/srv/report\" ./copy",
        "rsync \"${LOGIN/a:b}@files.example..::module\" ./copy",
        "git clone \"${LOGIN/a:b}@files.example..:repo.git\"",
    ] {
        let program = parse_script(script, ShellDialect::Bash)
            .unwrap_or_else(|err| panic!("malformed transfer script parse: {script}: {err}"));
        let lowered = lower_to_intent(&program, ShellDialect::Bash);
        let intent = lowered
            .intents
            .iter()
            .find(|intent| intent.has_network_effect())
            .unwrap_or_else(|| panic!("network intent missing: {script}"));
        assert!(
            intent
                .network_domains()
                .contains(&"unknown.invalid".to_string()),
            "malformed transfer host must stay unresolved: {script}: {:?}",
            intent.network_domains()
        );
        assert!(intent.has_unknown(), "{script}: {:?}", intent.effects);
    }
}
