use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn ignored_script_bytes_are_accepted_and_hashed_before_decoding() {
    let dir = std::env::temp_dir().join(format!("bald-script-comments-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("input.ld");
    let child = dir.join("child.ld");
    let version = dir.join("version.map");
    let dynamic = dir.join("dynamic.list");
    for program in ["ld", "ld.lld"] {
        for included in [false, true] {
            let mut hashes = Vec::new();
            for byte in [0xff, 0xfe] {
                let body = [b"/*".as_slice(), &[byte], b"*/ INPUT(a.o)"].concat();
                if included {
                    std::fs::write(&source, b"INCLUDE child.ld").unwrap();
                    std::fs::write(&child, body).unwrap();
                } else {
                    std::fs::write(&source, body).unwrap();
                }
                std::fs::write(&version, b"/*\xff*/ { global: foo; local: *; };").unwrap();
                std::fs::write(&dynamic, b"#\xc3\n{ foo; };").unwrap();
                let options = [
                    "-L",
                    dir.to_str().unwrap(),
                    "-T",
                    source.to_str().unwrap(),
                    "--version-script",
                    version.to_str().unwrap(),
                    "--dynamic-list",
                    dynamic.to_str().unwrap(),
                ];
                let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    options.into_iter(),
                    Some(OsStr::new(program)),
                )
                .unwrap() else {
                    panic!("informational option")
                };
                assert!(
                    args.elf
                        .dynamic
                        .dynamic_list
                        .as_ref()
                        .unwrap()
                        .matches(b"foo", false)
                );
                hashes.push(args.elf.dynamic.aux_hash);
            }
            assert_ne!(hashes[0], hashes[1], "{program}: included={included}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
