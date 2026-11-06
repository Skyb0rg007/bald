use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parse<'a>(flags: &[&'a str]) -> Args<'a> {
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        ["-m", "i386pep"].into_iter().chain(flags.iter().copied()).chain(["input.o"]),
        Some(OsStr::new("ld.lld")),
    )
    .unwrap() else {
        panic!("unexpected print request")
    };
    args
}

#[test]
fn mingw_undefined_globs_are_pe_archive_roots() {
    for flags in [["--undefined-glob=plugin_*", "--undefined-glob=literal"], ["--undefined-glob", "plugin_*"]] {
        let args = parse(&flags);
        assert_eq!(args.pe.include_glob.first().map(String::as_str), Some("plugin_*"));
        assert!(args.elf.dynamic.undefined_glob.is_empty());
    }
}

#[test]
fn forwarded_options_follow_mingw_defaults_and_translated_options() {
    for flags in [&["--Xlink=-debug:none"][..], &["--Xlink=-debug:none", "-S"], &["-S", "--Xlink=-debug:none"]] {
        let args = parse(flags);
        assert!(args.common.strip_all && !args.common.strip_debug);
    }
    for flags in [
        &["-S", "--Xlink=-debug:dwarf"][..],
        &["--Xlink=-debug:dwarf", "-s"],
        &["--Xlink=-debug:none", "--Xlink=-debug:dwarf", "-s"],
    ] {
        let args = parse(flags);
        assert!(!args.common.strip_all && !args.common.strip_debug);
        assert!(args.pe.debug_dwarf && args.pe.debug_symtab);
    }
    let args = parse(&["--Xlink=-highentropyva:no", "--high-entropy-va"]);
    assert!(!args.pe.high_entropy_va);
    let args = parse(&["--Xlink=-guard:no", "--guard-cf"]);
    assert!(!args.pe.guard_cf && !args.pe.guard_longjmp);
    let args = parse(&["--Xlink=-debug:symtab"]);
    assert!(!args.common.strip_all && !args.common.strip_debug);
    assert!(args.pe.debug_dwarf && args.pe.debug_symtab);
}

#[test]
fn forwarded_inputs_and_backend_options_reach_their_parsers() {
    let args = parse(&["--Xlink=extra.o", "--Xlink=-mllvm:-time-passes"]);
    assert_eq!(args.common.llvm_options, ["-time-passes"]);
    let inputs: Vec<_> = args
        .common
        .inputs
        .iter()
        .filter_map(|input| match &input.kind {
            bald_args_common::InputKind::File(path) => Some(path.as_ref()),
            bald_args_common::InputKind::NativeFile(_)
            | bald_args_common::InputKind::ScriptFile(_)
            | bald_args_common::InputKind::Lib(_)
            | bald_args_common::InputKind::Framework(_) => None,
        })
        .collect();
    assert_eq!(inputs, ["input.o", "extra.o"]);
}
