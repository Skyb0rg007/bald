use bald_args::parse_with_diagnostics_and_program;

fn parse<'a>(args: impl Iterator<Item = &'a str>) -> bald_error_core::Result<bald_args::ParseOutcome<'a>> {
    parse_with_diagnostics_and_program(
        &bald_args_diagnostics::Diagnostics::default(),
        args,
        Some(std::ffi::OsStr::new("ld.bfd")),
    )
}
use std::ops::ControlFlow;

#[test]
fn explicit_provides_keep_positions_without_an_implicit_script_input() {
    for insert in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("positions.ld");
        std::fs::write(
            &script,
            format!(
                "SECTIONS {{ .text : {{ *(.text) }} PROVIDE(hook = target); }}{}",
                if insert { " INSERT AFTER .text;" } else { "" }
            ),
        )
        .unwrap();
        let ControlFlow::Continue(mut args) =
            parse(["before.o", "-T", script.to_str().unwrap(), "after.o"].into_iter()).unwrap()
        else {
            panic!()
        };
        let view = bald_args_elf::LinkArgs { common: &args.common, elf: &args.elf };
        let replay = bald_args_script::implicit_script_args(&view, &mut Vec::new()).unwrap();
        assert_eq!(replay.is_some(), insert, "one full script already has its final program");
        let elf = replay.as_ref().map_or(&args.elf, |(_, elf)| elf);
        let sections = elf.script.script_sections.as_ref().unwrap();
        let positions = sections.cli_defined.positions().unwrap();
        assert_eq!(positions.len(), sections.commands().len());
        assert!(positions.iter().all(|&position| position == 1));
        if !insert {
            let mut parsed = bald_input_script::parse_for(b"late = 3;", None, false).unwrap().unwrap();
            let mut implicit = bald_input_script::directives("later.ld", &mut parsed).unwrap();
            implicit.position = 2;
            bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, vec![implicit]).unwrap();
            let sections = args.elf.script.script_sections.as_ref().unwrap();
            assert_eq!(sections.cli_defined.positions().unwrap(), [1, 1, 2]);
            assert!(
                matches!(sections.commands().last(), Some(bald_script_sections::Command::Assign(a)) if a.name.as_bytes() == b"late")
            );
        }
    }
}

#[test]
fn nonuniform_scripts_and_region_programs_retain_the_original_history() {
    for case in ["multiple", "defsym", "insert", "memory"] {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("first.ld");
        let second = directory.path().join("second.ld");
        std::fs::write(&second, "PROVIDE(other = target);").unwrap();
        let text = match case {
            "insert" => "SECTIONS { .text.extra : { *(.text.extra) } PROVIDE(hook = target); } INSERT AFTER .text;",
            "memory" => {
                "MEMORY { RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } > RAM PROVIDE(hook = target); }"
            }
            _ => "SECTIONS { .text : { *(.text) } PROVIDE(hook = target); }",
        };
        std::fs::write(&script, text).unwrap();
        let mut options = vec!["before.o", "-T", script.to_str().unwrap(), "after.o"];
        if case == "multiple" {
            options.extend(["-T", second.to_str().unwrap()]);
        }
        if case == "defsym" {
            options.push("--defsym=mark=1");
        }
        let ControlFlow::Continue(args) = parse(options.into_iter()).unwrap() else { panic!() };
        let order = args.elf.script.cli_script_order.as_ref().unwrap();
        assert!(order.original_sections.is_some(), "{case} keeps replay history");
        if case == "memory" {
            assert_eq!(args.elf.script.script_sections.as_ref().unwrap().regions().len(), 1);
        }
    }
}

#[test]
fn memory_events_and_incomplete_command_ranges_disable_uniform_positions() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("full.ld");
    std::fs::write(&script, "SECTIONS { PROVIDE(hook = target); }").unwrap();
    let ControlFlow::Continue(args) = parse(["before.o", "-T", script.to_str().unwrap()].into_iter()).unwrap() else {
        panic!()
    };
    for case in ["memory", "incomplete", "deferred"] {
        let mut sections = Some((**args.elf.script.script_sections.as_ref().unwrap()).clone());
        let end = sections.as_ref().unwrap().commands().len();
        let event = if case == "deferred" {
            bald_input_script::CliScriptEvent::DeferredScript(end)
        } else {
            bald_input_script::CliScriptEvent::Script(end - usize::from(case == "incomplete"))
        };
        let mut state = bald_args_state::ElfDynamicState::default();
        let mut order = bald_input_script::CliScriptOrder { events: vec![(1, event)], ..Default::default() };
        if case == "memory" {
            order.memory.push((0, Default::default()));
        }
        state.cli_script_order = Some(Box::new(order));
        bald_args_defsym_order::implicit::snapshot(&mut sections, &mut state);
        assert!(
            state.cli_script_order.as_ref().unwrap().original_sections.is_some(),
            "{case} retains the original program"
        );
    }
}

#[test]
fn an_explicit_layout_without_provides_keeps_the_empty_replay_fast_path() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("layout.ld");
    std::fs::write(&script, "SECTIONS { .text : { *(.text) } }").unwrap();
    let ControlFlow::Continue(args) =
        parse(["before.o", "-T", script.to_str().unwrap(), "after.o"].into_iter()).unwrap()
    else {
        panic!()
    };
    let view = bald_args_elf::LinkArgs { common: &args.common, elf: &args.elf };
    assert!(bald_args_script::implicit_script_args(&view, &mut Vec::new()).unwrap().is_none());
}

#[test]
fn implicit_assignments_stay_between_explicit_script_and_defsym_events() {
    use bald_script_expr::Expr;
    use bald_script_sections::Command;
    for insert in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("layout.ld");
        std::fs::write(
            &script,
            if insert {
                "SECTIONS { .extra : { *(.extra) } } INSERT AFTER .text;"
            } else {
                "SECTIONS { .text : { *(.text) } handler = board_handler; }"
            },
        )
        .unwrap();
        let mut inputs = vec!["before.o"];
        if insert {
            inputs.extend(["-T", script.to_str().unwrap(), "defaults.ld", "--defsym=handler=board_handler"]);
        } else {
            inputs.extend(["defaults.ld", "-T", script.to_str().unwrap()]);
        }
        let ControlFlow::Continue(mut args) = parse(inputs.into_iter()).unwrap() else { panic!() };
        let mut parsed = bald_input_script::parse_for(b"handler = default_handler;", None, false).unwrap().unwrap();
        let mut implicit = bald_input_script::directives("defaults.ld", &mut parsed).unwrap();
        implicit.position = 1;
        bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, vec![implicit]).unwrap();
        let sections = args.elf.script.script_sections.as_ref().unwrap();
        let handlers: Vec<_> = sections
            .commands()
            .iter()
            .filter_map(|command| match command {
                Command::Assign(assign) if assign.name.as_bytes() == b"handler" => Some(&assign.expr),
                Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
            })
            .collect();
        assert_eq!(handlers, [&Expr::Sym("default_handler".into()), &Expr::Sym("board_handler".into())]);
    }
}

#[test]
fn insert_provide_pruning_preserves_source_event_ranges() {
    let directory = tempfile::tempdir().unwrap();
    let a = directory.path().join("a.ld");
    let b = directory.path().join("b.ld");
    let main = directory.path().join("main.ld");
    std::fs::write(&a, "SECTIONS { PROVIDE(v = 1); } INSERT BEFORE .data;").unwrap();
    std::fs::write(&b, "SECTIONS { PROVIDE(v = 2); } INSERT AFTER .data;").unwrap();
    std::fs::write(&main, "SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }").unwrap();
    let ControlFlow::Continue(args) = parse(
        ["before.o", "-T", a.to_str().unwrap(), "-T", b.to_str().unwrap(), "-T", main.to_str().unwrap()].into_iter(),
    )
    .unwrap() else {
        panic!()
    };
    let view = bald_args_elf::LinkArgs { common: &args.common, elf: &args.elf };
    let (_, replay) = bald_args_script::implicit_script_args(&view, &mut Vec::new()).unwrap().unwrap();
    let sections = replay.script.script_sections.as_ref().unwrap();
    let provides: Vec<_> = sections.effective_assignments().filter(|a| a.name.as_bytes() == b"v").collect();
    assert_eq!(provides.len(), 1);
    assert_eq!(provides[0].expr, bald_script_expr::Expr::Num(1));
}
