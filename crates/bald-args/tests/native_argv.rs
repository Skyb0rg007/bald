#![cfg(unix)]
use bald_args_common::InputKind;
use bald_native_argv::transport;
use std::ffi::OsString;
use std::ops::ControlFlow;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

#[test]
fn native_positional_files_preserve_modes_order_and_valid_decoys() {
    let decoy = "--bald-internal-native-file=ff";
    let argv = transport(vec![
        "--whole-archive".into(),
        OsString::from_vec(b"raw\xff.o".to_vec()),
        "--no-whole-archive".into(),
        "raw�.o".into(),
        "--".into(),
        decoy.into(),
        OsString::from_vec(b"-raw\xc3.o".to_vec()),
    ])
    .unwrap();
    let ControlFlow::Continue(args) = bald_args::parse(argv.iter().map(String::as_str)).unwrap() else { panic!() };
    assert_eq!(args.common.inputs.len(), 4);
    assert!(args.common.inputs[0].whole_archive);
    assert!(!args.common.inputs[1].whole_archive);
    let names: Vec<_> = args
        .common
        .inputs
        .iter()
        .map(|input| match &input.kind {
            InputKind::NativeFile(path) => path.as_os_str().as_bytes(),
            InputKind::File(path) => path.as_bytes(),
            InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => panic!(),
        })
        .collect();
    assert_eq!(names, [b"raw\xff.o".as_slice(), "raw�.o".as_bytes(), decoy.as_bytes(), b"-raw\xc3.o"]);
}

#[test]
fn native_option_operands_reject_before_linking() {
    for option in ["-L", "-e", "--library"] {
        let argv = transport(vec![option.into(), OsString::from_vec(b"raw\xff".to_vec()), "entry.o".into()]).unwrap();
        assert!(bald_args::parse(argv.iter().map(String::as_str)).is_err(), "{option}");
    }
}

#[test]
fn primary_output_preserves_native_filename_bytes() {
    for mut argv in [
        vec!["-o".into(), OsString::from_vec(b"raw\xff".to_vec())],
        vec![OsString::from_vec(b"--output=raw\xff".to_vec())],
    ] {
        argv.push("entry.o".into());
        let argv = transport(argv).unwrap();
        let ControlFlow::Continue(args) = bald_args::parse(argv.iter().map(String::as_str)).unwrap() else { panic!() };
        assert_eq!(args.common.output.as_os_str().as_bytes(), b"raw\xff");
    }
}

#[test]
fn normal_utf8_literal_transport_lookalike_is_an_ordinary_file_after_separator() {
    let decoy = "--bald-internal-native-file=ff";
    let ControlFlow::Continue(args) = bald_args::parse(["--", decoy].into_iter()).unwrap() else { panic!() };
    assert!(matches!(&args.common.inputs[0].kind, InputKind::File(path) if path == decoy));
}
