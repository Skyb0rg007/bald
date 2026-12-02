#![cfg(target_os = "linux")]
use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[test]
fn script_input_kinds_keep_native_byte_identity() {
    let dir = std::env::temp_dir().join(format!("bald-script-native-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let top = dir.join("main.ld");
    let include = dir.join(OsStr::from_bytes(b"include\xff.ld"));
    for program in ["ld.bfd", "ld.lld"] {
        for name in [b"ascii.o".as_slice(), b"unicode\xc3\xa9.o", b"native\xff.o", b"native\xc3.o"] {
            let body = [b"INPUT(\"".as_slice(), name, b"\") SECTIONS { .text : { *(.text) } }"].concat();
            std::fs::write(&include, body).unwrap();
            std::fs::write(&top, b"INCLUDE \"include\xff.ld\"").unwrap();
            let options = ["-L", dir.to_str().unwrap(), "-T", top.to_str().unwrap(), "entry.o"];
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                options.into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!()
            };
            let native = std::str::from_utf8(name).is_err();
            if program == "ld.lld" {
                // Lexical replay preserves the complete source, including the
                // native INCLUDE path, until input expansion opens its files.
                // explicit_script_input_paths covers all four filename encodings
                // end-to-end against the pinned LLD reference.
                assert!(args.common.inputs.iter().any(|input| input.script_applied
                    && matches!(&input.kind, InputKind::File(path) if Path::new(path.as_ref()) == top)));
            } else {
                assert!(
                args.common.inputs.iter().any(|input| match &input.kind {
                    InputKind::NativeFile(path) => native && path == &PathBuf::from(OsStr::from_bytes(name)),
                    InputKind::File(path) => !native && path.as_bytes() == name,
                    InputKind::ScriptFile(file) =>
                        file.path.as_os_str().as_bytes() == name && file.registration.as_os_str().as_bytes() == name,
                    InputKind::Lib(_) | InputKind::Framework(_) => false,
                }),
                "{program}: {name:?}"
            );
            }
            assert!(args.common.aux_files.contains(&include));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn exact_native_section_selector_loads_and_retargets_the_native_file() {
    let dir = std::env::temp_dir().join(format!("bald-selector-native-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let raw = dir.join(OsStr::from_bytes(b"native\xff.o"));
    let decoy = dir.join("native\u{fffd}.o");
    std::fs::write(&raw, []).unwrap();
    std::fs::write(&decoy, []).unwrap();
    let script = dir.join("selector.ld");
    std::fs::write(&script, b"SECTIONS { .data : { \"native\xff.o\"(.data) } }").unwrap();
    for program in ["ld.bfd", "ld.lld"] {
        let options = ["-L", dir.to_str().unwrap(), "-T", script.to_str().unwrap(), "entry.o"];
        let ControlFlow::Continue(args) =
            parse_with_diagnostics_and_program(&Diagnostics::default(), options.into_iter(), Some(OsStr::new(program)))
                .unwrap()
        else {
            panic!()
        };
        let natives: Vec<_> = args
            .common
            .inputs
            .iter()
            .filter_map(|input| match &input.kind {
                InputKind::NativeFile(path) => Some(path),
                InputKind::ScriptFile(file) => {
                    assert!(file.producer && file.literal);
                    assert_eq!(file.registration.as_os_str().as_bytes(), b"native\xff.o");
                    Some(&file.path)
                }
                InputKind::File(_) | InputKind::Lib(_) | InputKind::Framework(_) => None,
            })
            .collect();
        // GNU loads exact selector names; LLD only selects already-loaded files.
        if program == "ld.bfd" {
            assert_eq!(natives, [&raw]);
        } else {
            assert!(natives.is_empty());
        }
        assert!(
            !args
                .common
                .inputs
                .iter()
                .any(|input| matches!(&input.kind, InputKind::File(path) if path.as_ref() == decoy.to_str().unwrap()))
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}
