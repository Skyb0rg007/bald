use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::LinkArgs;
use bald_args_types::Args;
use bald_input_script::ImplicitScript;
use bald_script_sections::SecCommand;
use std::{ffi::OsStr, ops::ControlFlow, sync::Arc};

fn args(lld: bool) -> Args<'static> {
    let ControlFlow::Continue(mut args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        ["input.o"].into_iter(),
        Some(OsStr::new(if lld { "ld.lld" } else { "ld" })),
    )
    .unwrap() else {
        panic!("unexpected informational option")
    };
    args.elf.linking.ld_lld = lld;
    args
}

fn format(text: &str, explicit: bool) -> ImplicitScript {
    let parsed = bald_script::parse_linking_for(text, None, false, true).unwrap();
    ImplicitScript {
        output_format: Some((
            explicit,
            parsed.output_formats.into_iter().next().unwrap().format,
        )),
        ..Default::default()
    }
}

fn apply<'view>(
    args: &'view Args<'static>,
    scripts: Vec<ImplicitScript>,
) -> anyhow::Result<
    Option<(
        std::borrow::Cow<'view, bald_args_common::CommonArgs<'static>>,
        bald_args_elf::ElfArgs,
    )>,
> {
    let mut scripts = scripts;
    let result = bald_args_script::implicit_script_args(
        &LinkArgs {
            common: &args.common,
            elf: &args.elf,
        },
        &mut scripts,
    );
    if result.is_ok() {
        assert!(scripts.is_empty());
    }
    result
}

#[test]
fn identical_native_and_raw_replays_leave_existing_arguments_borrowed() {
    for lld in [false, true] {
        let mut args = args(lld);
        args.elf.script.script_targets = vec!["elf64-x86-64".into()];
        assert!(
            apply(&args, vec![format("OUTPUT_FORMAT(elf64-x86-64)", true)])
                .unwrap()
                .is_none()
        );
        if !lld {
            assert!(
                apply(&args, vec![format("OUTPUT_FORMAT(elf32-i386)", false)])
                    .unwrap()
                    .is_none()
            );
        }
        args.elf.script.script_targets.clear();
        assert!(
            apply(&args, vec![format("OUTPUT_FORMAT(binary)", true)])
                .unwrap()
                .is_none()
        );
    }
    let mut args = args(true);
    args.elf.script.script_targets = vec!["elf64-x86-64".into()];
    assert!(
        apply(
            &args,
            vec![
                format("OUTPUT_FORMAT(binary)", true),
                format("OUTPUT_FORMAT(elf64-x86-64)", false),
            ]
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn first_format_endian_and_constraint_normalization_still_take_effect() {
    let mut args = args(true);
    args.elf.script.script_targets = vec!["elf64-x86-64".into()];
    let (_, elf) = apply(
        &args,
        vec![
            format("OUTPUT_FORMAT(elf32-i386)", false),
            format("OUTPUT_FORMAT(elf64-x86-64)", true),
        ],
    )
    .unwrap()
    .unwrap();
    assert_eq!(elf.script.script_targets, ["elf32-i386"]);
    args.elf.optimization.big_endian = Some(true);
    let (_, elf) = apply(
        &args,
        vec![format(
            "OUTPUT_FORMAT(elf64-x86-64, elf32-i386, elf64-x86-64)",
            true,
        )],
    )
    .unwrap()
    .unwrap();
    assert_eq!(elf.script.script_targets, ["elf32-i386"]);
    args.elf.script.script_targets.push("elf32-i386".into());
    let (_, elf) = apply(&args, vec![format("OUTPUT_FORMAT(elf64-x86-64)", true)])
        .unwrap()
        .unwrap();
    assert_eq!(elf.script.script_targets, ["elf64-x86-64"]);
    args.elf.script.script_targets = vec!["elf64-x86-64".into()];
    let (_, elf) = apply(&args, vec![format("OUTPUT_FORMAT(binary)", false)])
        .unwrap()
        .unwrap();
    assert!(elf.script.script_targets.is_empty());
    assert!(elf.optimization.oformat.is_some());
}

#[test]
fn selected_invalid_bytes_are_checked_but_later_ignored_formats_stay_ignored() {
    let mut args = args(true);
    args.elf.script.script_targets = vec!["elf64-x86-64".into()];
    let invalid = || {
        let mut script = format("OUTPUT_FORMAT(elf64-x86-64)", false);
        script.output_format.as_mut().unwrap().1.names[0] = vec![0xff].into();
        script
    };
    assert!(
        apply(&args, vec![invalid()])
            .err()
            .unwrap()
            .to_string()
            .contains("unknown output format")
    );
    assert!(
        apply(
            &args,
            vec![format("OUTPUT_FORMAT(binary)", true), invalid()]
        )
        .is_err()
    );
    assert!(
        apply(
            &args,
            vec![format("OUTPUT_FORMAT(elf64-x86-64)", true), invalid()]
        )
        .unwrap()
        .is_none()
    );
    let mut real = format("OUTPUT_FORMAT(elf64-x86-64)", true);
    real.force_common = true;
    let (common, elf) = apply(&args, vec![real]).unwrap().unwrap();
    assert!(matches!(common, std::borrow::Cow::Owned(_)));
    assert!(elf.linking.force_common);
}

#[test]
fn binding_effects_depend_on_literal_keys_and_empty_producer_sets_are_meaningful() {
    let mut args = args(false);
    let binding = |name: &[u8]| ImplicitScript {
        bindings: Some(
            [(name.to_vec(), Arc::<[(usize, usize)]>::from([]))]
                .into_iter()
                .collect(),
        ),
        ..Default::default()
    };
    for text in [
        "SECTIONS { .text : { *(.text) } }",
        "SECTIONS { .text : { other.o(.text) } }",
    ] {
        args.elf.script.script_sections = bald_script::parse(text).unwrap().sections.map(Arc::new);
        let original = args.elf.script.script_sections.as_ref().unwrap().clone();
        assert!(apply(&args, vec![binding(b"input.o")]).unwrap().is_none());
        assert!(Arc::ptr_eq(
            &original,
            args.elf.script.script_sections.as_ref().unwrap()
        ));
    }
    args.elf.script.script_sections = bald_script::parse("SECTIONS { .text : { input.o(.text) } }")
        .unwrap()
        .sections
        .map(Arc::new);
    let original = args.elf.script.script_sections.as_ref().unwrap();
    let spec = original
        .output(b".text")
        .unwrap()
        .body
        .iter()
        .find_map(|command| {
            if let SecCommand::Input(spec) = command {
                Some(spec)
            } else {
                None
            }
        })
        .unwrap();
    assert!(spec.matches_file("input.o"));
    let (common, elf) = apply(&args, vec![binding(b"input.o")]).unwrap().unwrap();
    assert!(std::ptr::eq(common.as_ref(), &args.common));
    let spec = elf
        .script
        .script_sections
        .as_ref()
        .unwrap()
        .output(b".text")
        .unwrap()
        .body
        .iter()
        .find_map(|command| {
            if let SecCommand::Input(spec) = command {
                Some(spec)
            } else {
                None
            }
        })
        .unwrap();
    assert!(!spec.matches_file("input.o"));
}

#[test]
fn binding_only_replay_keeps_last_producer_identity_and_original_layout() {
    for lld in [false, true] {
        let mut args = args(lld);
        let mut layout = bald_script::parse("SECTIONS { .text : { input.o(.text) } }")
            .unwrap()
            .sections
            .unwrap();
        layout.lld = lld;
        args.elf.script.script_sections = Some(Arc::new(layout));
        let producer = "other-display.o".to_owned();
        let impostor = producer.clone();
        let binding = |ids: Vec<(usize, usize)>| ImplicitScript {
            bindings: Some(
                [(b"input.o".to_vec(), Arc::from(ids))]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };
        let (common, elf) = apply(
            &args,
            vec![
                binding(vec![]),
                binding(vec![(producer.as_ptr() as usize, producer.len())]),
            ],
        )
        .unwrap()
        .unwrap();
        assert!(std::ptr::eq(common.as_ref(), &args.common));
        let sections = elf.script.script_sections.as_ref().unwrap();
        assert!(sections.place(producer.as_str(), b".text", 6).is_some());
        assert!(sections.place(impostor.as_str(), b".text", 6).is_none());
        assert!(sections.place("input.o", b".text", 6).is_none());
        assert!(
            args.elf
                .script
                .script_sections
                .as_ref()
                .unwrap()
                .place("input.o", b".text", 6)
                .is_some()
        );
        let mut records = vec![binding(vec![])];
        records.push(format("OUTPUT_FORMAT(elf64-x86-64)", true));
        let (common, _) = apply(&args, records).unwrap().unwrap();
        assert!(matches!(common, std::borrow::Cow::Owned(_)));
    }
}

#[test]
fn bindings_preserve_pending_policy_history_and_directive_validation() {
    let binding = || ImplicitScript {
        bindings: Some([(b"input.o".to_vec(), Arc::from([]))].into_iter().collect()),
        ..Default::default()
    };
    for pending_history in [false, true] {
        let mut args = args(false);
        let mut layout = bald_script::parse("SECTIONS { .text : { input.o(.text) } }")
            .unwrap()
            .sections
            .unwrap();
        layout.lld = !pending_history;
        args.elf.script.script_sections = Some(Arc::new(layout));
        if pending_history {
            args.elf.script.cli_script_order = Some(Default::default());
        }
        let (common, elf) = apply(&args, vec![binding()]).unwrap().unwrap();
        assert!(matches!(common, std::borrow::Cow::Owned(_)));
        assert!(!elf.script.script_sections.as_ref().unwrap().lld);
    }
    let mut args = args(false);
    args.elf.linking.no_define_common = true;
    assert!(
        apply(&args, vec![binding()])
            .err()
            .unwrap()
            .to_string()
            .contains("requires -shared")
    );
}

#[test]
fn invocation_owned_bindings_reuse_unique_layouts_and_replace_only_live_identities() {
    for lld in [false, true] {
        let mut args = args(lld);
        let mut layout = bald_script::parse("SECTIONS { .text : { input.o(.text) } }")
            .unwrap()
            .sections
            .unwrap();
        layout.lld = lld;
        args.elf.script.script_sections = Some(Arc::new(layout));
        let layout_address = Arc::as_ptr(args.elf.script.script_sections.as_ref().unwrap());
        let first = "same-display.o".to_owned();
        let second = first.clone();
        for (live, dead) in [(&first, &second), (&second, &first)] {
            let mut scripts = vec![ImplicitScript {
                bindings: Some(
                    [(
                        b"input.o".to_vec(),
                        Arc::from([(live.as_ptr() as usize, live.len())]),
                    )]
                    .into_iter()
                    .collect(),
                ),
                ..Default::default()
            }];
            assert!(
                bald_args_script::implicit_script_args_mut(
                    &args.common,
                    &mut args.elf,
                    &mut scripts
                )
                .unwrap()
                .is_none()
            );
            assert!(scripts.is_empty());
            let layout = args.elf.script.script_sections.as_ref().unwrap();
            assert_eq!(Arc::as_ptr(layout), layout_address);
            assert!(layout.place(live.as_str(), b".text", 6).is_some());
            assert!(layout.place(dead.as_str(), b".text", 6).is_none());
        }
        // An externally shared layout remains an immutable snapshot.
        let snapshot = args.elf.script.script_sections.as_ref().unwrap().clone();
        let mut scripts = vec![ImplicitScript {
            bindings: Some([(b"input.o".to_vec(), Arc::from([]))].into_iter().collect()),
            ..Default::default()
        }];
        assert!(
            bald_args_script::implicit_script_args_mut(&args.common, &mut args.elf, &mut scripts)
                .unwrap()
                .is_none()
        );
        assert!(snapshot.place(second.as_str(), b".text", 6).is_some());
        let current = args.elf.script.script_sections.as_ref().unwrap();
        assert!(!Arc::ptr_eq(current, &snapshot));
        assert!(current.place(second.as_str(), b".text", 6).is_none());
    }
}

#[test]
fn positional_raw_format_blocks_later_native_constraints() {
    let mut args = args(true);
    args.elf.script.script_targets = vec!["elf64-x86-64".into()];
    let (_, elf) = apply(
        &args,
        vec![
            format("OUTPUT_FORMAT(binary)", false),
            format("OUTPUT_FORMAT(elf32-i386)", false),
        ],
    )
    .unwrap()
    .unwrap();
    assert!(elf.script.script_targets.is_empty());
    assert!(elf.optimization.oformat.is_some());
}

#[test]
fn numeric_cli_definition_survives_positional_provide_reconstruction() {
    use bald_script_expr::Expr;
    use bald_script_sections::Command;
    for lld in [false, true] {
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["main.o", "provide.ld", "libversion.so", "--defsym=V1=99"].into_iter(),
            Some(OsStr::new(if lld { "ld.lld" } else { "ld" })),
        )
        .unwrap() else {
            panic!("unexpected informational option")
        };
        let script =
            bald_script::parse_linking_for("PROVIDE(provided = 0x1234);", None, false, lld)
                .unwrap();
        let (_, elf) = apply(
            &args,
            vec![ImplicitScript {
                path: "provide.ld".into(),
                position: 1,
                assignments: script
                    .sections
                    .unwrap()
                    .into_commands()
                    .into_iter()
                    .map(|command| match command {
                        Command::Assign(assign) => assign,
                        Command::Output(_) | Command::Discard(_) | Command::Assert(..) => {
                            panic!("unexpected command")
                        }
                    })
                    .collect(),
                ..Default::default()
            }],
        )
        .unwrap()
        .unwrap();
        let sections = elf.script.script_sections.as_ref().unwrap();
        let index = sections.commands().iter().position(|command| matches!(command,
            Command::Assign(assign) if assign.name.as_bytes() == b"V1" && matches!(assign.expr, Expr::Num(99))
        )).expect("the numeric CLI assignment is still evaluated");
        assert!(
            sections
                .insert_groups()
                .any(|(_, range)| range.contains(&index))
                || sections.insert_trailing().contains(&index),
            "lld={lld} index={index} inserts={:?} commands={:?}",
            sections.inserts,
            sections.commands()
        );
    }
}
