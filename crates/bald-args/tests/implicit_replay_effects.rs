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

fn apply(
    args: &Args<'static>,
    scripts: Vec<ImplicitScript>,
) -> anyhow::Result<
    Option<(
        bald_args_common::CommonArgs<'static>,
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
    assert_eq!(elf.script.script_targets, ["binary"]);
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
    let (_, elf) = apply(&args, vec![real]).unwrap().unwrap();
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
    let (_, elf) = apply(&args, vec![binding(b"input.o")]).unwrap().unwrap();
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
