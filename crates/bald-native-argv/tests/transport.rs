#![cfg(unix)]
use bald_native_argv::{HEADER, Parse, escape_response, transport};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
fn raw(bytes: &[u8]) -> OsString {
    OsString::from_vec(bytes.to_vec())
}

#[test]
fn native_inputs_and_literal_decoys_survive_utf8_handoffs() {
    let decoy = "--bald-internal-native-file=ff";
    let args =
        transport(vec!["-o".into(), "out".into(), raw(b"raw\xff.o"), "--".into(), decoy.into(), raw(b"-raw\xc3.o")])
            .unwrap();
    // A loader's existing NUL-delimited UTF-8 snapshot preserves the canonical
    // typed stream; no raw path is mistaken for a string-only filename.
    let snapshot = args.join("\0");
    let mut argv: Vec<_> = snapshot.split('\0').collect();
    let mut parse = Parse::prepare(&mut argv);
    assert_eq!(parse.file(argv[2]).unwrap().unwrap().as_os_str().as_bytes(), b"raw\xff.o");
    assert_eq!(argv[4], decoy);
    assert!(parse.file(argv[4]).unwrap().is_none());
    assert_eq!(parse.file(argv[5]).unwrap().unwrap().as_os_str().as_bytes(), b"-raw\xc3.o");
    parse.finish().unwrap();
    assert!(std::str::from_utf8(OsStr::from_bytes(b"raw\xff.o").as_bytes()).is_err());
}

#[test]
fn flavor_prefixes_stay_ahead_of_the_native_transport_header() {
    for flavor in ["--flavor", "-flavor"] {
        let args = transport(vec![flavor.into(), "ld.bfd".into(), raw(b"raw\xff.o")]).unwrap();
        assert_eq!(args, [flavor, "ld.bfd", HEADER, "--bald-internal-native-file=726177ff2e6f"]);
    }
}

#[test]
fn option_operands_cannot_silently_become_surrogate_paths() {
    let args = transport(vec!["-e".into(), raw(b"raw\xff"), "entry.o".into()]).unwrap();
    let mut argv: Vec<_> = args.iter().map(String::as_str).collect();
    let parse = Parse::prepare(&mut argv);
    assert!(parse.finish().is_err());
    assert!(transport(vec![raw(b"--bad\xff")]).is_err());
    assert!(transport(vec![raw(b"@raw\xff.rsp")]).is_err());
    assert!(transport(vec!["--".into(), raw(b"--bad\xff")]).is_ok());
}

#[test]
fn primary_output_operands_keep_native_bytes() {
    let path = b"out\xff";
    let decoy = "--output=--bald-internal-native-file=ff";
    let args = transport(vec![
        "-o".into(),
        raw(path),
        raw(b"--output=out\xff"),
        raw(b"/OUT:out\xff"),
        raw(b"-Out:out\xff"),
        decoy.into(),
    ])
    .unwrap();
    let snapshot = args.join("\0");
    let escaped = escape_response(decoy).unwrap();
    let mut argv: Vec<_> = snapshot.split('\0').chain([escaped.as_str()]).collect();
    let mut parse = Parse::prepare(&mut argv);
    for (arg, prefix) in argv[1..5].iter().zip(["", "--output=", "/OUT:", "-Out:"]) {
        let value = arg.strip_prefix(prefix).unwrap();
        assert_eq!(parse.output(value).unwrap().as_os_str().as_bytes(), path);
    }
    for arg in &argv[5..] {
        assert_eq!(*arg, decoy);
        let value = arg.strip_prefix("--output=").unwrap();
        assert_eq!(parse.output(value).unwrap().as_os_str(), value);
    }
    parse.finish().unwrap();
}

#[test]
fn response_lookalikes_restore_original_text_without_native_capability() {
    let decoy = "--bald-internal-native-file=ff";
    let escaped = escape_response(decoy).unwrap();
    let mut argv = vec![HEADER, "-o", &escaped, "--", &escaped];
    let mut parse = Parse::prepare(&mut argv);
    assert_eq!(argv, ["-o", decoy, "--", decoy]);
    assert!(parse.file(argv[1]).unwrap().is_none());
    assert!(parse.file(argv[3]).unwrap().is_none());
    parse.finish().unwrap();
    let mut plain = vec!["--", decoy];
    let mut parse = Parse::prepare(&mut plain);
    assert!(parse.file(decoy).unwrap().is_none());
}

#[test]
fn malformed_transport_rejects_nul_and_invalid_hex() {
    for text in ["--bald-internal-native-file=f", "--bald-internal-native-file=gg", "--bald-internal-native-file=00"] {
        let mut argv = vec![HEADER, text];
        let mut parse = Parse::prepare(&mut argv);
        assert!(parse.file(text).is_err());
    }
}

#[test]
fn native_path_options_keep_handoff_bytes_free_of_nuls() {
    use bald_native_argv::PathOption;
    let args = transport(vec![
        "-rpath".into(),
        raw(b"lib\xff"),
        raw(b"--rpath-link=other\xc3"),
        raw(b"/DEFAULTLIB:x\xff.lib"),
    ])
    .unwrap();
    assert!(args.iter().all(|arg| !arg.contains('\0')));
    let snapshot = args.join("\0");
    let mut argv: Vec<_> = snapshot.split('\0').collect();
    let mut parse = Parse::prepare(&mut argv);
    for (at, expected) in [b"lib\xff".as_slice(), b"other\xc3", b"x\xff.lib"].into_iter().enumerate() {
        let (kind, value) = parse.path_option(argv[at]).unwrap().unwrap();
        assert!(matches!(
            (at, kind),
            (0, PathOption::Rpath) | (1, PathOption::RpathLink) | (2, PathOption::DefaultLibrary)
        ));
        assert_eq!(bald_input_file_name::decode(&value).as_ref(), expected);
    }
    parse.finish().unwrap();
}

#[test]
fn path_options_after_double_dash_are_inputs() {
    let args = transport(vec!["--".into(), "-rpath".into(), raw(b"lib\xff")]).unwrap();
    let mut argv: Vec<_> = args.iter().map(String::as_str).collect();
    let mut parse = Parse::prepare(&mut argv);
    assert_eq!(argv[..2], ["--", "-rpath"]);
    assert_eq!(parse.file(argv[2]).unwrap().unwrap().as_os_str().as_bytes(), b"lib\xff");
    parse.finish().unwrap();
}
