use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::LinkArgs;
use bald_input::{expand_inputs_with_format_events, expand_inputs_with_stats};
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn targets(program: &str, options: &[String]) -> anyhow::Result<Vec<String>> {
    let holder = tempfile::tempdir()?;
    let empty = holder.path().join("empty.ld");
    std::fs::write(&empty, "")?;
    let mut options = options.to_vec();
    options.push(empty.to_str().unwrap().to_owned());
    let mut args = match parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().map(String::as_str),
        Some(OsStr::new(program)),
    )? {
        ControlFlow::Continue(args) => args,
        ControlFlow::Break(_) => panic!("unexpected informational option"),
    };
    let lld = program == "ld.lld";
    args.elf.linking.ld_lld = lld;
    let storage = LinkStorage::new();
    let context = InputContext::new(&storage, Default::default(), false, false, None).with_lld(lld);
    let mut expanded = if lld {
        expand_inputs_with_format_events(
            &context,
            &args.common.inputs,
            &args.common.lib_dirs,
            false,
            false,
            &args.elf.script.format_events,
        )?
    } else {
        expand_inputs_with_stats(&context, &args.common.inputs, &args.common.lib_dirs, false)?
    };
    let link = LinkArgs {
        common: &args.common,
        elf: &args.elf,
    };
    let applied = bald_args_script::implicit_script_args(&link, &mut expanded.scripts)?;
    Ok(applied.map_or_else(
        || args.elf.script.script_targets.clone(),
        |(_, elf)| elf.script.script_targets,
    ))
}

#[test]
fn explicit_and_positional_formats_keep_actual_encounter_order() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.ld");
    let bad = dir.path().join("bad.ld");
    std::fs::write(&good, "OUTPUT_FORMAT(elf64-x86-64)").unwrap();
    std::fs::write(&bad, "OUTPUT_FORMAT(unknown-format)").unwrap();
    let good = good.to_str().unwrap().to_owned();
    let bad = bad.to_str().unwrap().to_owned();
    for program in ["ld", "ld.lld"] {
        for (options, first_lld, first_gnu) in [
            (
                vec![bad.clone(), "-T".into(), good.clone()],
                "unknown-format",
                "elf64-x86-64",
            ),
            (
                vec!["-T".into(), good.clone(), bad.clone()],
                "elf64-x86-64",
                "elf64-x86-64",
            ),
            (
                vec!["-T".into(), bad.clone(), "-T".into(), good.clone()],
                "unknown-format",
                "unknown-format",
            ),
            (
                vec!["-T".into(), good.clone(), "-T".into(), bad.clone()],
                "elf64-x86-64",
                "elf64-x86-64",
            ),
        ] {
            assert_eq!(
                targets(program, &options)
                    .unwrap()
                    .first()
                    .map(String::as_str),
                Some(if program == "ld.lld" {
                    first_lld
                } else {
                    first_gnu
                }),
                "{program} {options:?}"
            );
        }
    }
}

#[test]
fn formats_after_nested_inputs_wait_for_their_position_without_reopening_explicit_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("inner.ld");
    let outer = dir.path().join("outer.ld");
    std::fs::write(&inner, "OUTPUT_FORMAT(inner-format)").unwrap();
    for has_sections in [false, true] {
        for before in [false, true] {
            let input = format!("INPUT(\"{}\")", inner.display());
            let format = "OUTPUT_FORMAT(outer-format)";
            let mut script = if before {
                format!("{format} {input}")
            } else {
                format!("{input} {format}")
            };
            if has_sections {
                script.push_str(" SECTIONS { .text : { BYTE(1) } }");
            }
            std::fs::write(&outer, script).unwrap();
            for explicit in [false, true] {
                let mut options = Vec::new();
                if explicit {
                    options.push("-T".to_owned());
                }
                options.push(outer.to_str().unwrap().to_owned());
                assert_eq!(
                    targets("ld.lld", &options).unwrap(),
                    [if before {
                        "outer-format"
                    } else {
                        "inner-format"
                    }],
                    "sections={has_sections} before={before} explicit={explicit}"
                );
            }
        }
    }
}

#[test]
fn ignored_later_formats_preserve_byte_names_and_selected_endian_alternatives() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("formats.ld");
    let path = file.to_str().unwrap().to_owned();
    std::fs::write(
        &file,
        b"OUTPUT_FORMAT(elf64-x86-64) OUTPUT_FORMAT(\"raw-\xff\")",
    )
    .unwrap();
    for program in ["ld", "ld.lld"] {
        assert_eq!(
            targets(program, &["-T".into(), path.clone()]).unwrap(),
            ["elf64-x86-64"]
        );
    }
    std::fs::write(
        &file,
        b"OUTPUT_FORMAT(elf64-x86-64 , \"raw-\xff\" , elf64-little)",
    )
    .unwrap();
    for program in ["ld", "ld.lld"] {
        assert_eq!(
            targets(program, &["-T".into(), path.clone()]).unwrap(),
            ["elf64-x86-64"]
        );
        assert_eq!(
            targets(program, &["-EL".into(), "-T".into(), path.clone()]).unwrap(),
            ["elf64-little"]
        );
    }
}
