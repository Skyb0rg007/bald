use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_version_script::ExportVersion;
use std::{ffi::OsStr, ops::ControlFlow};

#[test]
fn byte_auxiliary_files_change_exact_selection_and_original_content_hashes() {
    let dir = std::env::temp_dir().join(format!("bald-version-bytes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let version = dir.join("version.map");
    let dynamic = dir.join("dynamic.list");
    for program in ["ld", "ld.lld"] {
        let mut hashes = Vec::new();
        for name in [b"chosen\xff".as_slice(), b"chosen\xc3"] {
            std::fs::write(
                &version,
                [b"VER { global: \"".as_slice(), name, b"\"; local: *; };"].concat(),
            )
            .unwrap();
            std::fs::write(&dynamic, [b"{ \"".as_slice(), name, b"\"; };"].concat()).unwrap();
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                [
                    "--version-script",
                    version.to_str().unwrap(),
                    "--export-dynamic-symbol-list",
                    dynamic.to_str().unwrap(),
                    "a.o",
                ]
                .into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!("informational option");
            };
            let script = args.elf.dynamic.version_script.as_ref().unwrap();
            assert_eq!(script.classify(name), Some(ExportVersion::Node(0)));
            assert_eq!(script.classify(b"chosen"), None);
            assert!(
                args.elf
                    .dynamic
                    .dynamic_list
                    .as_ref()
                    .unwrap()
                    .matches(name, false)
            );
            assert!(
                !args
                    .elf
                    .dynamic
                    .dynamic_list
                    .as_ref()
                    .unwrap()
                    .matches(b"chosen", false)
            );
            hashes.push(args.elf.dynamic.aux_hash);
        }
        assert_ne!(hashes[0], hashes[1]);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
