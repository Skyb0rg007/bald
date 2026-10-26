#![cfg(unix)]
use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

#[test]
fn script_input_kinds_keep_native_byte_identity() {
    let dir = std::env::temp_dir().join(format!("bald-script-native-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let top = dir.join("main.ld");
    let include = dir.join(OsStr::from_bytes(b"include\xff.ld"));
    for program in ["ld", "ld.lld"] {
        for name in [
            b"ascii.o".as_slice(),
            b"unicode\xc3\xa9.o",
            b"native\xff.o",
            b"native\xc3.o",
        ] {
            let body = [
                b"INPUT(\"".as_slice(),
                name,
                b"\") SECTIONS { .text : { *(.text) } }",
            ]
            .concat();
            std::fs::write(&include, body).unwrap();
            std::fs::write(&top, b"INCLUDE \"include\xff.ld\"").unwrap();
            let options = [
                "-L",
                dir.to_str().unwrap(),
                "-T",
                top.to_str().unwrap(),
                "entry.o",
            ];
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                options.into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!()
            };
            let native = std::str::from_utf8(name).is_err();
            assert!(
                args.common.inputs.iter().any(|input| match &input.kind {
                    InputKind::NativeFile(path) =>
                        native && path == &PathBuf::from(OsStr::from_bytes(name)),
                    InputKind::File(path) => !native && path.as_bytes() == name,
                    InputKind::ScriptFile(file) =>
                        file.path.as_os_str().as_bytes() == name
                            && file.registration.as_os_str().as_bytes() == name,
                    _ => false,
                }),
                "{program}: {name:?}"
            );
            assert!(args.common.aux_files.contains(&include));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
