use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn retained_program_name_selects_mingw_defaults() {
    let diagnostics = Diagnostics::default();
    let argv = ["-base-file", "a.base", "a.o"];
    let parsed = parse_with_diagnostics_and_program(
        &diagnostics,
        argv.into_iter(),
        Some(OsStr::new("/tools/x86_64-w64-mingw32-ld")),
    )
    .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request");
    };
    assert_eq!(
        args.pe.base_file.as_deref(),
        Some(std::path::Path::new("a.base"))
    );
    for program in [
        None,
        Some(OsStr::new("bald")),
        Some(OsStr::new("/mingw32/bald")),
    ] {
        assert!(
            parse_with_diagnostics_and_program(&diagnostics, argv.into_iter(), program).is_err()
        );
    }
}

#[test]
fn explicit_emulation_works_without_a_mingw_program_name() {
    let argv = ["-m", "i386pep", "-heap", "0x200000", "a.o"];
    let parsed = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.into_iter(),
        Some(OsStr::new("bald")),
    )
    .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request");
    };
    assert_eq!(args.pe.heap_reserve, 0x20_0000);
}

#[test]
fn supplied_lld_names_preserve_dash_options_and_defaults() {
    let argv = ["-debug", "-out:a.exe", "a.obj"];
    for program in ["/tools/lld-link", "LiNk.ExE"] {
        let parsed = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            argv.into_iter(),
            Some(OsStr::new(program)),
        )
        .unwrap();
        let ControlFlow::Continue(args) = parsed else {
            panic!("unexpected print request");
        };
        assert!(args.pe.lld_link && args.pe.debug);
        assert!(!args.elf.layout.gc_sections);
    }
    let parsed = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.into_iter(),
        Some(OsStr::new("bald")),
    )
    .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request");
    };
    assert!(!args.pe.lld_link);
}
