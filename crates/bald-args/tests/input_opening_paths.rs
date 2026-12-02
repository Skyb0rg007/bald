#![cfg(unix)]
use bald_args::parse_with_diagnostics_and_program;
#[cfg(target_os = "linux")]
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[test]
#[cfg(target_os = "linux")]
fn explicit_input_uses_dialect_lookup_and_the_resolved_include_source() {
    let root = std::env::temp_dir().join(format!("bald-input-opening-{}", std::process::id()));
    let sub = root.join("sub");
    let lib = root.join("lib");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&lib).unwrap();
    for name in [b"unique-f330.o".as_slice(), b"unique-f330-\xff.o"] {
        let name = OsStr::from_bytes(name);
        for directory in [&sub, &lib] {
            std::fs::write(directory.join(name), b"not read during argv parsing").unwrap();
        }
        let body = [b"INPUT(\"".as_slice(), name.as_bytes(), b"\") SECTIONS { .text : { *(.text) } }"].concat();
        let top = sub.join("layout.ld");
        let child = lib.join("child-f330.ld");
        for included in [false, true] {
            std::fs::write(&top, if included { b"INCLUDE child-f330.ld".as_slice() } else { &body }).unwrap();
            std::fs::write(&child, &body).unwrap();
            for program in ["ld.bfd", "ld.lld"] {
                let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    ["-L", lib.to_str().unwrap(), "-T", top.to_str().unwrap()].into_iter(),
                    Some(OsStr::new(program)),
                )
                .unwrap() else {
                    panic!("unexpected informational option")
                };
                let directory = if program == "ld.bfd" || included { &lib } else { &sub };
                let expected = directory.join(name);
                let found: Vec<PathBuf> = args
                    .common
                    .inputs
                    .iter()
                    .filter_map(|input| match &input.kind {
                        InputKind::File(path) => Some(PathBuf::from(path.as_ref())),
                        InputKind::NativeFile(path) => Some(path.clone()),
                        InputKind::ScriptFile(file) => Some(file.path.clone()),
                        InputKind::Lib(_) | InputKind::Framework(_) => None,
                    })
                    .collect();
                if program == "ld.lld" {
                    // LLD replays the complete explicit script at its input
                    // position; the linker integration test verifies lookup
                    // for both these raw filename and INCLUDE cases.
                    assert_eq!(found.as_slice(), std::slice::from_ref(&top), "included={included}");
                    assert_eq!(args.common.inputs.len(), 1);
                    assert!(args.common.inputs[0].script_applied);
                } else {
                    assert_eq!(found, [expected], "{program}, included={included}");
                }
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn gnu_literal_producers_capture_final_input_switches_without_explicit_sections() {
    for program in ["ld.bfd", "ld.lld"] {
        for (last, whole) in [("--whole-archive", true), ("--no-whole-archive", false)] {
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                ["--whole-archive", "positional.ld", last].into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!("unexpected informational option")
            };
            let mode = args.elf.script.literal_input_mode;
            assert_eq!(mode.is_some(), program == "ld.bfd");
            if let Some(mode) = mode {
                assert_eq!(mode.whole_archive, whole);
            }
        }
    }
}
