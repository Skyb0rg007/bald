use bald_args::ParseOutcome;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;

fn parse<'a>(program: &str, flags: &[&'a str]) -> Args<'a> {
    let mut flags = flags.to_vec();
    flags.push("dir/input.obj");
    let parsed: ParseOutcome<'a> = bald_args::parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        flags.iter().copied(),
        Some(OsStr::new(program)),
    )
    .unwrap();
    let ControlFlow::Continue(args) = parsed else { panic!("unexpected help") };
    args
}

#[test]
fn explicit_a_out_survives_and_derived_pe_names_follow_the_driver() {
    let args = parse("lld-link", &["/dll", "/out:a.out"]);
    assert_eq!(args.common.output, Path::new("a.out"));
    assert_eq!(args.pe.out_implib.as_deref(), Some(Path::new("a.lib")));
    assert!(args.common.output_explicit);
    assert_eq!(parse("lld-link", &[]).common.output, Path::new("input.exe"));
    for program in ["x86_64-w64-mingw32-ld", "ld.lld"] {
        assert_eq!(parse(program, &["-m", "i386pep"]).common.output, Path::new("a.exe"));
        assert_eq!(parse(program, &["-m", "i386pep", "-o", "a.out"]).common.output, Path::new("a.out"));
    }
}

#[test]
fn explicit_ref_disables_incremental_without_changing_the_default_extension() {
    for flags in [["/incremental", "/opt:ref"], ["/opt:ref", "/incremental"]] {
        let args = parse("lld-link", &flags);
        assert!(!args.elf.linking.incremental);
        assert!(args.elf.layout.gc_sections);
    }
    assert!(parse("lld-link", &["/incremental"]).elf.linking.incremental);
}

#[test]
fn lld_link_defaults_to_incremental_as_link_exe_does() {
    let incremental = |flags: &[&str]| parse("lld-link", flags).elf.linking.incremental;
    // On with /DEBUG, unless /OPT:REF or /OPT:ICF is asked for.
    assert!(incremental(&["/debug"]));
    assert!(incremental(&["/debug", "/opt:noref"]));
    assert!(!incremental(&["/debug", "/opt:ref"]));
    assert!(!incremental(&["/debug", "/opt:icf"]));
    assert!(!incremental(&[]));
    assert!(!incremental(&["/debug", "/incremental:no"]));
    assert!(incremental(&["/incremental"]));
}

#[test]
fn mingw_strip_and_empty_entry_policies_are_independent_of_order() {
    for flags in [["-S", "-s"], ["-s", "-S"]] {
        let args = parse("ld.lld", &["-m", "i386pep", flags[0], flags[1]]);
        assert!(!args.common.strip_all);
        assert!(args.common.strip_debug);
    }
    assert!(parse("x86_64-w64-mingw32-ld", &["-S", "-s"]).common.strip_all);
    let args = parse("ld.lld", &["-m", "i386pep", "-shared", "--entry="]);
    assert!(args.pe.no_entry);
    assert!(args.common.entry.is_empty());
    let args = parse("ld.lld", &["-m", "i386pep", "--entry=", "-e", "mainCRTStartup"]);
    assert!(!args.pe.no_entry);
    assert_eq!(args.common.entry, "mainCRTStartup");
}

#[test]
fn mingw_numeric_version_presence_preserves_its_positional_history() {
    for (flags, want) in [
        (vec!["--subsystem=console:6.1", "--subsystem=windows"], (6, 0)),
        (vec!["--subsystem=console:6.1", "--subsystem=windows", "--major-subsystem-version=7"], (7, 1)),
        (vec!["--subsystem=console:6.1", "--major-subsystem-version=7", "--subsystem=windows"], (7, 1)),
        (vec!["--minor-subsystem-version=3", "--subsystem=console:6.1", "--subsystem=windows"], (6, 1)),
    ] {
        let mut options = vec!["-m", "i386pep"];
        options.extend(flags);
        assert_eq!(parse("ld.lld", &options).pe.subsystem_version, want);
    }
}

#[test]
fn empty_joined_elf_entry_is_unset_in_lld() {
    let args = parse("ld.lld", &["--entry="]);
    assert_eq!(args.common.entry, "_start");
    assert!(!args.common.entry_explicit);
}
