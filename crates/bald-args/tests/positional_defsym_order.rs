use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_input_script::ImplicitScript;
use bald_script_expr::Expr;
use bald_script_sections::Command;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, options: &'a [&'a str]) -> Args<'a> {
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied(),
        Some(OsStr::new(program)),
    )
    .unwrap() else {
        panic!("unexpected informational option")
    };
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
        .commands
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
