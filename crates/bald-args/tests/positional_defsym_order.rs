use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_input_script::ImplicitScript;
use bald_script_expr::Expr;
use bald_script_sections::Command;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, options: &'a [&'a str]) -> Args<'a> {
    let ControlFlow::Continue(mut args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied(),
        Some(OsStr::new(program)),
    )
    .unwrap() else {
        panic!("unexpected informational option")
    };
    // The ELF frontend applies its selected personality after universal parsing.
    args.elf.linking.ld_lld = program == "ld.lld";
    args
}

fn script(position: usize, text: &[u8]) -> ImplicitScript {
    let mut parsed = bald_input_script::parse_for(text, None, true)
        .unwrap()
        .unwrap();
    let mut script = bald_input_script::directives("positional.ld", &mut parsed).unwrap();
    script.position = position;
    script
}

fn assignments(args: &Args<'_>) -> Vec<(Vec<u8>, Expr)> {
    let script = args.elf.script.script_sections.as_ref().unwrap();
    let mut ids = Vec::new();
    let values = script
        .commands()
        .iter()
        .filter_map(|command| {
            let Command::Assign(assign) = command else {
                return None;
            };
            ids.push(assign.id.get());
            Some((assign.name.as_bytes().to_vec(), assign.expr.clone()))
        })
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    values
}

#[test]
fn later_cli_values_do_not_rewrite_earlier_alias_history() {
    let options = [
        "--defsym=x=1",
        "one.ld",
        "--defsym=x=0x5678",
        "--defsym=b=a",
        "two.ld",
        "--defsym=x=9",
        "a.o",
    ];
    let mut args = parsed("ld.lld", &options);
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![
            script(0, b"x = 0x1234; a = x;"),
            script(1, b"x = 7; c = b;"),
        ],
    )
    .unwrap();
    assert!(args.elf.dynamic.defsyms.is_empty());
    assert!(args.elf.dynamic.defsym_aliases.is_empty());
    let expected = [
        ("x", Expr::Num(1)),
        ("x", Expr::Num(0x1234)),
        ("a", Expr::Sym("x".into())),
        ("x", Expr::Num(0x5678)),
        ("b", Expr::Sym("a".into())),
        ("x", Expr::Num(7)),
        ("c", Expr::Sym("b".into())),
        ("x", Expr::Num(9)),
    ]
    .into_iter()
    .map(|(name, expr)| (name.as_bytes().to_vec(), expr))
    .collect::<Vec<_>>();
    assert_eq!(assignments(&args), expected);
}

#[test]
fn explicit_commands_keep_their_position_among_implicit_definitions() {
    let path = std::env::temp_dir().join(format!("bald-f334-{}.ld", std::process::id()));
    std::fs::write(&path, "x = 2; explicit = x;").unwrap();
    let options = [
        "one.ld",
        "--defsym=x=1",
        "-T",
        path.to_str().unwrap(),
        "--defsym=x=3",
        "two.ld",
        "--defsym=x=5",
        "a.o",
    ];
    let mut args = parsed("ld.lld", &options);
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![
            script(0, b"x = 0; before = x;"),
            script(1, b"x = 4; after = x;"),
        ],
    )
    .unwrap();
    std::fs::remove_file(&path).unwrap();
    let values = assignments(&args);
    assert_eq!(
        values
            .iter()
            .map(|(name, _)| name.as_slice())
            .collect::<Vec<_>>(),
        [
            b"x".as_slice(),
            b"before",
            b"x",
            b"x",
            b"explicit",
            b"x",
            b"x",
            b"after",
            b"x",
        ]
    );
    assert_eq!(values.last().unwrap().1, Expr::Num(5));
}

#[test]
fn ordinary_numeric_links_keep_direct_definitions() {
    let options = ["--defsym=x=1", "a.o", "--defsym=x=2"];
    let mut args = parsed("ld.lld", &options);
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![script(0, b"ENTRY(_start)")],
    )
    .unwrap();
    assert_eq!(
        args.elf.dynamic.defsyms,
        [("x".to_string(), 1), ("x".to_string(), 2)]
    );
    assert!(args.elf.script.script_sections.is_none());
}

#[test]
fn gnu_final_default_bound_policy_stays_on_its_existing_path() {
    let options = ["script.ld", "--defsym=__bss_start=0x5678", "a.o"];
    let mut args = parsed("ld", &options);
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![script(0, b"__bss_start = 0x1234; alias = __bss_start;")],
    )
    .unwrap();
    let sections = args.elf.script.script_sections.as_ref().unwrap();
    assert!(sections.default_overrides(b"__bss_start"));
    assert_eq!(
        args.elf.dynamic.defsyms,
        [("__bss_start".to_string(), 0x5678)]
    );
}

#[test]
fn nested_input_boundaries_preserve_alias_history() {
    let options = ["parent.ld", "--defsym=x=0x5678", "a.o"];
    let mut args = parsed("ld.lld", &options);
    let mut scripts = vec![script(
        0,
        b"x = 1; a = x; INPUT(first.ld) b = x; INPUT(second.ld) c = x;",
    )];
    let order = bald_input_script::CommandOrder::new(&mut scripts);
    scripts.push(script(0, b"x = 0x1234;"));
    bald_input_script::CommandOrder::push_after(&order, 0, &mut scripts);
    scripts.push(script(0, b"x = 0x7777;"));
    bald_input_script::CommandOrder::push_after(&order, 1, &mut scripts);
    bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, scripts).unwrap();
    assert_eq!(
        assignments(&args)
            .iter()
            .map(|(name, _)| name.as_slice())
            .collect::<Vec<_>>(),
        [b"x".as_slice(), b"a", b"x", b"b", b"x", b"c", b"x",]
    );
}

#[test]
fn explicit_input_entries_split_the_command_line_script_history() {
    let path = std::env::temp_dir().join(format!("bald-f334-nested-{}.ld", std::process::id()));
    std::fs::write(
        &path,
        "x = 1; a = x; INPUT(first.o) b = x; INPUT(second.o) c = x;",
    )
    .unwrap();
    let options = ["-T", path.to_str().unwrap(), "--defsym=x=0x5678", "a.o"];
    let mut args = parsed("ld.lld", &options);
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![script(0, b"x = 0x1234;"), script(1, b"x = 0x7777;")],
    )
    .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        assignments(&args)
            .iter()
            .map(|(name, _)| name.as_slice())
            .collect::<Vec<_>>(),
        [b"x".as_slice(), b"a", b"x", b"b", b"x", b"c", b"x",]
    );
}

#[test]
fn explicit_output_replay_uses_original_command_slices() {
    let path = std::env::temp_dir().join(format!("bald-f334-output-{}.ld", std::process::id()));
    let text = b"x = 1; a = x; INPUT(first.o) b = x; INPUT(second.o) c = x; OUTPUT(ignored)";
    std::fs::write(&path, text).unwrap();
    let options = ["-T", path.to_str().unwrap(), "--defsym=x=0x5678", "a.o"];
    let mut args = parsed("ld.lld", &options);
    let parsed = bald_input_script::parse_for(text, None, true)
        .unwrap()
        .unwrap();
    let mut scripts = bald_input_script::applied_order(path.to_str().unwrap(), &parsed, 0);
    let order = bald_input_script::CommandOrder::new(&mut scripts);
    scripts.push(script(0, b"x = 0x1234;"));
    bald_input_script::CommandOrder::push_after(&order, 0, &mut scripts);
    scripts.push(script(0, b"x = 0x7777;"));
    bald_input_script::CommandOrder::push_after(&order, 1, &mut scripts);
    bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, scripts).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        assignments(&args)
            .iter()
            .map(|(name, _)| name.as_slice())
            .collect::<Vec<_>>(),
        [b"x".as_slice(), b"a", b"x", b"b", b"x", b"c", b"x",]
    );
}

#[test]
fn positional_providers_bind_final_ids_across_interleaved_layouts() {
    let options = [
        "first.ld",
        "last.ld",
        "layout.ld",
        "second-layout.ld",
        "a.o",
    ];
    let mut args = parsed("ld", &options);
    let mut first = script(0, b"PROVIDE(p = 1); q = 9; PROVIDE(p = 2);");
    first.load_position = 3;
    let mut last = script(1, b"PROVIDE(p = 5);");
    last.load_position = 7;
    let mut layout = script(2, b"SECTIONS { .foo : { PROVIDE(p = 3); *(.foo) } }");
    layout.load_position = 13;
    let mut second = script(3, b"SECTIONS { .bar : { PROVIDE(p = 4); *(.bar) } }");
    second.load_position = 17;
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![first, last, layout, second],
    )
    .unwrap();
    let sections = args.elf.script.script_sections.as_ref().unwrap();
    let mut ids = Vec::new();
    for command in sections.commands().iter() {
        match command {
            Command::Assign(a) if a.provide => ids.push(a.id),
            Command::Output(output) => {
                for command in &output.body {
                    if let bald_script_sections::SecCommand::Assign(a) = command
                        && a.provide
                    {
                        ids.push(a.id);
                    }
                }
            }
            Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => {}
        }
    }
    let recorded = &args
        .elf
        .script
        .cli_script_order
        .as_ref()
        .unwrap()
        .gnu_provides;
    assert_eq!(
        recorded.iter().map(|p| p.assignment).collect::<Vec<_>>(),
        ids
    );
    assert_eq!(
        recorded.iter().map(|p| p.position).collect::<Vec<_>>(),
        [13, 17, 3, 3, 7]
    );
    assert!(recorded.iter().all(|p| p.name == b"p"));
    assert_eq!(
        recorded.iter().map(|p| p.phase).collect::<Vec<_>>(),
        [
            bald_input_script::ProvidePhase::AfterDefault,
            bald_input_script::ProvidePhase::AfterDefault,
            bald_input_script::ProvidePhase::BeforeDefault,
            bald_input_script::ProvidePhase::BeforeDefault,
            bald_input_script::ProvidePhase::BeforeDefault,
        ]
    );
}

#[test]
fn lld_providers_do_not_create_gnu_opening_observations() {
    let options = ["script.ld", "a.o"];
    let mut args = parsed("ld.lld", &options);
    bald_args_script::apply_implicit_scripts(
        &mut args.common,
        &mut args.elf,
        vec![script(0, b"PROVIDE(p = 1);")],
    )
    .unwrap();
    assert!(args.elf.script.cli_script_order.is_none());
}

#[test]
fn cli_provide_wrappers_keep_unique_ids_and_conditional_flags() {
    let options = [
        "--defsym",
        "HIDDEN(b=2)",
        "--defsym",
        "PROVIDE(c=3)",
        "--defsym",
        "PROVIDE_HIDDEN(d=4)",
        "input.o",
    ];
    let mut args = parsed("ld", &options);
    bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, vec![]).unwrap();
    let sections = args.elf.script.script_sections.as_ref().unwrap();
    let groups: Vec<_> = sections.insert_groups().map(|(_, range)| range).collect();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0], 0..3);
    let actual: Vec<_> = sections
        .effective_assignments()
        .map(|a| (a.id.get(), a.name.as_bytes(), a.provide, a.hidden))
        .collect();
    assert_eq!(
        actual,
        [
            (0, b"b".as_slice(), false, true),
            (1, b"c".as_slice(), true, false),
            (2, b"d".as_slice(), true, true)
        ]
    );
}

#[test]
fn explicit_layout_replays_late_cli_aliases_without_an_implicit_script() {
    let path = std::env::temp_dir().join(format!("bald-f1239-{}.ld", std::process::id()));
    std::fs::write(
        &path,
        "SECTIONS { chosen = DEFINED(option) ? 3 : 1; .text : { *(.text) } }",
    )
    .unwrap();
    for program in ["ld", "ld.lld"] {
        for before in [false, true] {
            let options = if before {
                vec![
                    "--defsym=option=target",
                    "-T",
                    path.to_str().unwrap(),
                    "entry.o",
                ]
            } else {
                vec![
                    "-T",
                    path.to_str().unwrap(),
                    "--defsym=option=target",
                    "entry.o",
                ]
            };
            let mut args = parsed(program, &options);
            let (_, replayed) = bald_args_script::implicit_script_args_mut(
                &args.common,
                &mut args.elf,
                &mut vec![],
            )
            .unwrap()
            .expect("explicit CLI aliases require ordered replay");
            args.elf = replayed;
            assert!(args.elf.dynamic.defsym_aliases.is_empty());
            let assignments = assignments(&args);
            assert_eq!(assignments.len(), 2);
            assert_eq!(assignments[usize::from(!before)].0, b"option");
            assert_eq!(
                assignments[usize::from(!before)].1,
                Expr::Sym("target".into())
            );
            let sections = args.elf.script.script_sections.as_ref().unwrap();
            assert_eq!(
                sections
                    .cli_defined
                    .contains(program == "ld.lld", b"option"),
                program == "ld.lld"
            );
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn gnu_positional_layout_keeps_default_with_interleaved_assignments() {
    for options in [
        ["pm.ld", "a.ld", "--defsym=zz=."],
        ["pm.ld", "--defsym=zz=.", "a.ld"],
        ["a.ld", "pm.ld", "--defsym=zz=."],
        ["a.ld", "--defsym=zz=.", "pm.ld"],
        ["--defsym=zz=.", "pm.ld", "a.ld"],
        ["--defsym=zz=.", "a.ld", "pm.ld"],
    ] {
        let mut args = parsed("ld", &options);
        let mut scripts: Vec<_> = options
            .iter()
            .filter(|arg| !arg.starts_with('-'))
            .enumerate()
            .map(|(position, name)| {
                script(
                    position,
                    if *name == "pm.ld" {
                        b"SECTIONS { .mine : { *(.tag) } }"
                    } else {
                        b"yy = 4;"
                    },
                )
            })
            .collect();
        scripts.reverse(); // Input expansion can discover assignment scripts first.
        bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, scripts).unwrap();
        let layout = args.elf.script.script_sections.as_ref().unwrap();
        assert!(layout.default_precedes, "{options:?}");
        assert!(layout.insert().is_some(), "{options:?}");
        let index = layout
            .commands()
            .iter()
            .position(|c| matches!(c, Command::Assign(a) if a.name.as_bytes() == b"zz"))
            .unwrap();
        assert!(layout.cli_defined.is_command(index));
    }
}
