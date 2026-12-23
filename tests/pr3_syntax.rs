use std::str::FromStr;

use abalone::{
    lower_to_intent, parse_script, Abalone, Effect, IrPipelineElement, IrProgram, IrStatement,
    ShellDialect, TrapAction, ValidationSpec,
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
