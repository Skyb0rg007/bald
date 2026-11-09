//! Audit 34 (GNUOPTS): GNU ld option effects that bald's GNU personality
//! decides differently at parse time.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, argv: &[&'a str]) -> Args<'a> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(ControlFlow::Continue(args)) => args,
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => panic!("{argv:?}: {error}"),
    }
}

/// Severity: wrong-output (a link GNU ld completes is refused; the rpath is lost).
/// Reference: GNU ld's lexsup.c maps `--just-symbols` to the same option code
/// as `-R` ("Just link symbols (if directory, same as --rpath)"): when the
/// operand is a directory (or does not exist) it is an rpath, whichever
/// spelling is used. GNU ld 2.42 `ld m.o libl.so --just-symbols=d1 -o x`
/// writes `DT_RUNPATH [d1]`.
/// Repro: `mkdir d1; ld m.o libl.so --just-symbols=d1` → bald "cannot read
/// d1: Is a directory" (also `--just-symbols d1`).
/// Offender: bald-args-parse-a/src/elf.rs `handle`, whose `--just-symbols`
/// arms push the operand to `just_symbols` without the `-R` arm's
/// `r_is_just_symbols` decision.
#[test]
fn a34_gnuopts_01_just_symbols_directory_is_an_rpath() {
    let dir = std::env::temp_dir();
    let dir = dir.to_str().unwrap();
    let joined = format!("--just-symbols={dir}");
    for options in [vec!["--just-symbols", dir, "a.o"], vec![joined.as_str(), "a.o"]] {
        let args = parsed("ld", &options);
        assert!(args.elf.linking.just_symbols.is_empty(), "{options:?}: directory read as --just-symbols");
        assert_eq!(args.common.rpath, [dir], "{options:?}");
    }
}

/// Severity: wrong-output (a different library directory or input file is used).
/// Reference: GNU ld (ldfile.c `ldfile_add_library_path`, ldlang.c
/// `ldlang_sysrooted_script`/`=` inputs) replaces a leading `=` or
/// `$SYSROOT` with the sysroot by plain string concatenation, and treats a
/// sysroot of `/` as empty (ldmain.c `get_sysroot`). GNU ld 2.42:
/// `--sysroot=/r/d -L=x` searches `/r/dx`; `--sysroot=/r/d =a3.o` opens
/// `/r/da3.o` (not `/r/d/a3.o`); `--sysroot=/ -L=d` searches `d`. (LLD
/// joins as paths; bald's ld.lld personality is right.)
/// Repro: `mkdir dx; cp liba3.a dx/; ld m.o --sysroot=$PWD/d -L=x -la3` →
/// GNU links, bald "cannot find -la3"; `ld m.o --sysroot=/ -L=d -la3` → GNU
/// links (strace: `d/liba3.so`), bald "cannot find -la3".
/// Offender: bald-args-values `expand_sysroot_path`, which joins
/// `root.join(tail.trim_start_matches('/'))` in both personalities.
#[test]
fn a34_gnuopts_13_sysroot_prefix_is_string_concatenation() {
    let args = parsed("ld", &["--sysroot=/r/d", "-L=x", "-L$SYSROOTy", "a.o"]);
    assert_eq!(args.common.lib_dirs[..2], [std::path::PathBuf::from("/r/dx"), std::path::PathBuf::from("/r/dy")]);
    let args = parsed("ld", &["--sysroot=/", "-L=d", "a.o"]);
    assert_eq!(args.common.lib_dirs[0], std::path::PathBuf::from("d"));
}
