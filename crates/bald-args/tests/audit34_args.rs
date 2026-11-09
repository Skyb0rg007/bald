//! Audit 34 (ARGS): GNU ld 2.42 option spellings and abbreviations that
//! bald's GNU personality decides differently.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::SortCommon;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, argv: &[&'a str]) -> Result<Args<'a>, String> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(ControlFlow::Continue(args)) => Ok(args),
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => Err(error.to_string()),
    }
}

fn files(args: &Args<'_>) -> Vec<String> {
    args.common
        .inputs
        .iter()
        .filter_map(|input| match &input.kind {
            InputKind::File(path) => Some(path.to_string()),
            InputKind::NativeFile(_) | InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => None,
        })
        .collect()
}

/// Severity: wrong-output (a valid GNU ld command line is rejected).
/// Reference: GNU ld's lexsup.c lists `sort_common` (no argument) as an alias
/// of `--sort-common`; `ld --sort_common a.o` and `ld -sort_common a.o` link
/// (checked with GNU ld 2.42, x86_64 and aarch64 builds).
/// Repro: `bald --sort_common a.o` -> "unknown flag: --sort_common".
/// Offender: bald-args-parse-a/src/elf.rs handle(), whose `--sort-common` arm
/// lacks the underscore spelling that bald-args-spelling's table resolves to.
#[test]
fn a34_args_01_sort_common_underscore_alias() {
    for spelling in ["--sort_common", "-sort_common", "--sort_comm"] {
        let args = parsed("ld", &[spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert_eq!(args.elf.linking.sort_common, SortCommon::Descending, "{spelling}");
    }
}

/// Severity: wrong-output (a valid GNU ld command line is rejected).
/// Reference: GNU ld's lexsup.c lists `noinhibit_exec` as an alias of
/// `--noinhibit-exec`; `ld --noinhibit_exec a.o` links (GNU ld 2.42).
/// Repro: `bald --noinhibit_exec a.o` -> "unknown flag: --noinhibit_exec".
/// Offender: bald-args-parse-a/src/elf.rs handle(), `--noinhibit-exec` arm.
#[test]
fn a34_args_02_noinhibit_exec_underscore_alias() {
    for spelling in ["--noinhibit_exec", "-noinhibit_exec", "--noinhibit_e"] {
        let args = parsed("ld", &[spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert!(args.elf.linking.noinhibit_exec, "{spelling}");
    }
}

/// Severity: wrong-output (a valid GNU ld command line is rejected).
/// Reference: GNU ld's lexsup.c lists `dll-verbose` as an alias of
/// `--verbose` (OPTION_VERBOSE) in every emulation; `ld --dll-verbose a.o`
/// links and prints the verbose report (GNU ld 2.42, x86_64 and aarch64).
/// Repro: `bald --dll-verbose a.o` -> "unknown flag: --dll-verbose".
/// Offender: bald-args-parse-b/src/core.rs, whose `--verbose` arm lacks it.
#[test]
fn a34_args_03_dll_verbose_alias() {
    for spelling in ["--dll-verbose", "-dll-verbose", "--dll-v"] {
        let args = parsed("ld", &[spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert!(args.elf.linking.verbose, "{spelling}");
    }
}

/// Severity: wrong-output (an input is misread / a valid command rejected).
/// Reference: GNU ld's lexsup.c declares `flto-partition` and `fuse-ld` as
/// OPTION_IGNORE with a *required* argument, so getopt consumes a separate
/// value: `ld -flto-partition one a.o` and `ld --fuse-ld bfd a.o` link
/// (GNU ld 2.42).
/// Repro: `bald -flto-partition one a.o` reads `one` as an input file;
/// `bald --fuse-ld bfd a.o` and `bald --flto-partition one a.o` report
/// "unknown flag".
/// Offender: bald-args-parse-b/src/compat.rs handle() ignores every
/// `-flto*` spelling without consuming a value, and nothing handles the
/// double-dash separated forms (bald-args-spelling folds them to one dash
/// only when the value is attached with `=`).
#[test]
fn a34_args_04_ignored_options_consume_their_separate_value() {
    for argv in [
        ["-flto-partition", "one", "a.o"],
        ["--flto-partition", "one", "a.o"],
        ["--fuse-ld", "bfd", "a.o"],
        ["-fuse-ld", "bfd", "a.o"],
    ] {
        let args = parsed("ld", &argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
        assert_eq!(files(&args), ["a.o"], "{argv:?}");
    }
}

/// Severity: wrong-output (an ambiguous abbreviation is accepted).
/// Reference: GNU ld parses its one-or-two-dash table with
/// getopt_long_only, and glibc treats *any* second partial match as
/// ambiguous in long_only mode, even when both entries name the same option.
/// `noinhibit-exec` and `noinhibit_exec` are both in that table, so
/// `ld --noinhibit a.o` and `ld -noinh a.o` fail with "unrecognized option"
/// (GNU ld 2.42).
/// Repro: `bald --noinhibit a.o` links with --noinhibit-exec.
/// Offender: bald-args-spelling/src/lib.rs gnu_abbreviation_iter(), which
/// collapses matches of one identity in the first (long_only) pass too.
#[test]
fn a34_args_05_long_only_abbreviations_of_aliases_are_ambiguous() {
    for spelling in ["--noinhibit", "-noinhibit", "--noinh", "-noi"] {
        let error = parsed("ld", &[spelling, "a.o"]).err().unwrap_or_else(|| panic!("{spelling} accepted"));
        assert!(error.contains("ambiguous") || error.contains("unknown"), "{spelling}: {error}");
    }
}

/// Severity: wrong-output (a valid abbreviation is rejected).
/// Reference: only GNU ld's riscv emulation adds `--no-relax-gp`; on
/// x86_64 and aarch64 `--no-rel`/`--no-rela` uniquely abbreviate
/// `--no-relax` (`ld -m elf_x86_64 --no-rela a.o` and
/// `aarch64-linux-gnu-ld --no-rela a.o` link, GNU ld 2.42).
/// Repro: `bald -m elf_x86_64 --no-rela a.o` -> "option `--no-rela` is
/// ambiguous".
/// Offender: bald-args-spelling's GNU table (gnu-options.txt) unions the
/// riscv emulation's long options into abbreviation matching for every
/// emulation, even an explicit non-riscv `-m`.
#[test]
fn a34_args_06_riscv_only_option_does_not_make_x86_abbreviation_ambiguous() {
    for spelling in ["--no-rela", "--no-rel"] {
        let args =
            parsed("ld", &["-m", "elf_x86_64", spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert!(!args.elf.optimization.relax, "{spelling}");
    }
}

/// Severity: wrong-output (a valid GNU ld ELF command line is rejected).
/// Reference: `--force-exe-suffix` is a generic lexsup.c option, accepted
/// (and without effect) by GNU ld's ELF emulations: `aarch64-linux-gnu-ld
/// --force-exe-suffix s.o` links (GNU ld 2.42, an ELF-only build).
/// Repro: `bald --force-exe-suffix a.o` -> "unknown flag: --force-exe-suffix
/// (a PE/COFF option)".
/// Offender: bald-args-parse-b/src/pe.rs handle() records it as
/// `gnu_pe_option`, which bald-driver-reports turns into that error for an
/// ELF link.
#[test]
fn a34_args_07_force_exe_suffix_is_not_pe_only() {
    let args = parsed("ld", &["--force-exe-suffix", "a.o"]).unwrap();
    assert_eq!(args.pe.gnu_pe_option, None);
}

/// Severity: wrong-output (a valid lld-link command line is rejected).
/// Reference: lld-link enters librarian mode only for a *first* `/lib`;
/// anywhere else it warns "ignoring /lib since it's not the first argument"
/// and links (LLD 23: `lld-link w.obj /lib /out:x.exe` exits 0).
/// Repro: `lld-link` (bald) `w.obj /lib /out:x.exe` -> "lld-link /lib
/// librarian mode is not supported".
/// Offender: bald-args-pe-options/src/pe.rs handle(), the `"lib"` arm.
#[test]
fn a34_args_09_lld_link_ignores_a_later_lib_flag() {
    for flag in ["/lib", "-lib", "/LIB"] {
        let args = parsed("lld-link", &["w.obj", flag, "/out:x.exe"]).unwrap_or_else(|error| panic!("{flag}: {error}"));
        assert_eq!(files(&args), ["w.obj"], "{flag}");
    }
}

/// Severity: wrong-output (an invalid option is accepted with a warning).
/// Reference: GNU ld's x86 emulations (ld/emulparams/cet.sh, binutils 2.44)
/// fail with "invalid option for -z cet-report=: VALUE" for anything but
/// none/warning/error, and ld.lld 23 fails "unknown -z cet-report= value"
/// (`ld -m elf_x86_64 -z cet-report=warn a.o`, GNU ld 2.42 and LLD 23).
/// Repro: `bald -z cet-report=warn a.o` warns "-z cet-report=warn ignored"
/// and links without the requested report.
/// Offender: bald-args-values/src/lib.rs handle_z(), whose unknown-keyword
/// fallback catches the bad cet-report value.
#[test]
fn a34_args_13_invalid_cet_report_value_is_an_error() {
    for program in ["ld", "ld.lld"] {
        for value in ["cet-report=warn", "cet-report=bogus", "cet-report="] {
            assert!(parsed(program, &["-m", "elf_x86_64", "-z", value, "a.o"]).is_err(), "{program} -z {value}");
        }
    }
}

/// Severity: wrong-output (wrong ISA-level property, or a bad level accepted).
/// Reference: GNU ld's ld/emulparams/x86-64-level.sh (binutils 2.44) reads
/// the level after `x86-64-v` with strtoul(…, 10) and fails "invalid x86-64
/// ISA level" unless it is 2, 3 or 4 with nothing after it: `-z
/// x86-64-v02` and `-z x86-64-v+3` mark levels 2 and 3, and `-z x86-64-v5`
/// is fatal (`ld -m elf_x86_64 -z x86-64-v5 a.o`, GNU ld 2.42).
/// Repro: bald warns "-z x86-64-v5 ignored" (and ignores v02/v+3).
/// Offender: bald-args-values/src/lib.rs handle_z(), exact `x86-64-v2/3/4`
/// arms.
#[test]
fn a34_args_14_x86_64_isa_level_follows_strtoul() {
    for (value, level) in [("x86-64-v02", 2), ("x86-64-v+3", 3), ("x86-64-v004", 4)] {
        let args = parsed("ld", &["-m", "elf_x86_64", "-z", value, "a.o"])
            .unwrap_or_else(|error| panic!("-z {value}: {error}"));
        assert_eq!(args.elf.linking.z_flags.cet.isa_level, 1 << (level - 1), "-z {value}");
    }
    for value in ["x86-64-v5", "x86-64-v1", "x86-64-v", "x86-64-v3x"] {
        assert!(parsed("ld", &["-m", "elf_x86_64", "-z", value, "a.o"]).is_err(), "-z {value}");
    }
}

/// Severity: wrong-output (a command line GNU ld accepts is rejected).
/// Reference: GNU ld's elf.em (binutils 2.44) reads `-z max-page-size=`,
/// `-z common-page-size=` and `-z stack-size=` with strtoul(…, &end, 0) and
/// fails only if `*end` is not NUL; an empty value converts to 0 (the
/// default), so `ld -z max-page-size= a.o` links (GNU ld 2.42).
/// Repro: `bald -z max-page-size= a.o` -> "-z max-page-size=: bad value".
/// Offender: bald-args-spelling/src/numbers.rs gnu_unsigned(), which
/// rejects the empty string strtoul accepts with an empty remainder.
#[test]
fn a34_args_15_empty_gnu_z_numbers_are_strtoul_zero() {
    for value in ["max-page-size=", "common-page-size=", "stack-size="] {
        assert!(parsed("ld", &["-z", value, "a.o"]).is_ok(), "-z {value}");
    }
    assert!(parsed("ld.lld", &["-z", "max-page-size=", "a.o"]).is_err());
}

/// Severity: wrong-output (an invalid command line is accepted).
/// Reference: GNU ld's lexsup.c (binutils 2.44) reads `-G`/`--gpsize`,
/// `--verbose=N` and `--max-cache-size` with strtoul(…, &end, 0) and fails
/// ("invalid number", "invalid cache memory size") when anything is left
/// over: `ld -G8x a.o`, `ld --gpsize=x a.o`, `ld --verbose=x a.o` and
/// `ld --max-cache-size=10k a.o` all fail (GNU ld 2.42).
/// Repro: bald links each of them, ignoring the value.
/// Offender: bald-args-parse-b/src/compat.rs (`-G`), core.rs
/// (`--verbose=`) and layout.rs (`--max-cache-size`) consume the value
/// without the strtoul check.
#[test]
fn a34_args_16_ignored_numeric_values_are_still_validated() {
    for argv in [
        &["-G8x", "a.o"][..],
        &["-G=8", "a.o"],
        &["--gpsize=x", "a.o"],
        &["--gpsize", "x", "a.o"],
        &["--verbose=x", "a.o"],
        &["--max-cache-size=10k", "a.o"],
        &["--max-cache-size", "x", "a.o"],
    ] {
        assert!(parsed("ld", argv).is_err(), "{argv:?}");
    }
    for argv in [&["-G8", "a.o"][..], &["--gpsize=0x10", "a.o"], &["--max-cache-size=100", "a.o"]] {
        assert!(parsed("ld", argv).is_ok(), "{argv:?}");
    }
}

/// Severity: wrong-output (a valid GNU ld command line is rejected).
/// Reference: GNU ld's lexsup.c compares `--orphan-handling` values with
/// strcasecmp: `ld --orphan-handling=WARN a.o` links and warns about each
/// orphan (GNU ld 2.42; binutils 2.44 unchanged). ld.lld matches exactly.
/// Repro: `bald --orphan-handling=WARN a.o` -> "unknown --orphan-handling
/// mode: WARN".
/// Offender: bald-args-values/src/lib.rs parse_orphan_handling().
#[test]
fn a34_args_17_gnu_orphan_handling_is_case_insensitive() {
    for value in ["--orphan-handling=WARN", "--orphan-handling=Place", "--orphan-handling=DISCARD"] {
        assert!(parsed("ld", &[value, "a.o"]).is_ok(), "{value}");
    }
    assert!(parsed("ld.lld", &["--orphan-handling=WARN", "a.o"]).is_err());
}

/// Severity: wrong-output (an invalid command line is accepted).
/// Reference: GNU ld's lexsup.c accepts only `-assert definitions`,
/// `nodefinitions`, `nosymbolic` and `pure-text`, failing "unrecognized
/// -assert option" for anything else (`ld -assert bogus a.o`, GNU ld 2.42).
/// Repro: `bald -assert bogus a.o` links.
/// Offender: bald-args-parse-b/src/compat.rs, which consumes the value
/// unchecked.
#[test]
fn a34_args_18_assert_keywords_are_checked() {
    for keyword in ["definitions", "nodefinitions", "nosymbolic", "pure-text"] {
        assert!(parsed("ld", &["-assert", keyword, "a.o"]).is_ok(), "{keyword}");
    }
    assert!(parsed("ld", &["-assert", "bogus", "a.o"]).is_err());
}

/// Severity: wrong-output (an invalid command line links, ignoring
/// `-z nosectionheader`).
/// Reference: GNU ld's lexsup.c fails "-r and -z nosectionheader may not be
/// used together" (`ld -r -z nosectionheader a.o`, GNU ld 2.42), as ld.lld
/// 23 does.
/// Repro: `bald -r -z nosectionheader a.o -o x.o` writes a relocatable
/// object with its 13 section headers.
/// Offender: bald-args/src/lib.rs finish checks, which reject the pair only
/// for ld.lld.
#[test]
fn a34_args_19_gnu_rejects_relocatable_without_section_headers() {
    for program in ["ld", "ld.lld"] {
        for argv in [&["-r", "-z", "nosectionheader", "a.o"][..], &["-z", "nosectionheader", "-r", "a.o"]] {
            assert!(parsed(program, argv).is_err(), "{program} {argv:?}");
        }
    }
}

/// Severity: wrong-output (an invalid option is accepted with a warning).
/// Reference: binutils 2.44 aarch64elf.em aarch64_parse_gcs_option()
/// claims every `-z gcs…` keyword and fails "unrecognized value" unless it
/// is `gcs=always|never|implicit`; ld.lld 23 fails "unknown -z gcs= value"
/// for `-z gcs=bogus` and a bare `-z gcs`.
/// Repro: `bald -m aarch64linux -z gcs=bogus s.o` warns "-z gcs=bogus
/// ignored" and links.
/// Offender: bald-args-values/src/lib.rs handle_z(), whose exact gcs= arms
/// leave the rest to the unknown-keyword warning.
#[test]
fn a34_args_20_bad_gcs_values_are_errors() {
    for program in ["ld", "ld.lld"] {
        for value in ["gcs=bogus", "gcs", "gcs="] {
            assert!(parsed(program, &["-m", "aarch64linux", "-z", value, "s.o"]).is_err(), "{program} -z {value}");
        }
    }
}

/// Severity: wrong-output (an invalid option is accepted).
/// Reference: binutils 2.44 aarch64elf.em accepts a bare `-z bti-report`
/// and `-z gcs-report` (as `=warning`) but not a bare `-z
/// gcs-report-dynamic` (allow_empty_value is false: "unrecognized value");
/// ld.lld 23 accepts none of the three bare ("unknown -z bti-report=
/// value").
/// Repro: `bald -m aarch64linux -z gcs-report-dynamic s.o` and
/// `ld.lld`(bald) `-z bti-report s.o` link.
/// Offender: bald-args-values/src/lib.rs feature_report(), which takes an
/// empty value as `=warning` for every report and both personalities.
#[test]
fn a34_args_21_bare_feature_reports_follow_each_reference() {
    assert!(parsed("ld", &["-m", "aarch64linux", "-z", "gcs-report-dynamic", "s.o"]).is_err());
    for value in ["bti-report", "gcs-report"] {
        assert!(parsed("ld", &["-m", "aarch64linux", "-z", value, "s.o"]).is_ok(), "ld -z {value}");
    }
    for value in ["bti-report", "gcs-report", "gcs-report-dynamic"] {
        assert!(parsed("ld.lld", &["-m", "aarch64linux", "-z", value, "s.o"]).is_err(), "ld.lld -z {value}");
    }
}

/// Severity: wrong-output (valid command lines rejected).
/// Reference: binutils 2.44 ppc64elf.em compares `--power10-stubs=` values
/// with strcasecmp (`--power10-stubs=YES` is `yes`); ld.lld 23 reads every
/// value except `no` as yes (`ld.lld --power10-stubs=bogus a.o` links).
/// Repro: bald rejects both with "unknown --power10-stubs value".
/// Offender: bald-args-values/src/lib.rs power10_stubs(), exact lowercase
/// values for both personalities.
#[test]
fn a34_args_22_power10_stubs_values_follow_each_reference() {
    for (value, expected) in [("--power10-stubs=YES", Some(true)), ("--power10-stubs=No", Some(false))] {
        let args = parsed("ld", &[value, "a.o"]).unwrap_or_else(|error| panic!("{value}: {error}"));
        assert_eq!(args.elf.optimization.power10_stubs, expected, "{value}");
    }
    assert!(parsed("ld", &["--power10-stubs=bogus", "a.o"]).is_err());
    let args = parsed("ld.lld", &["--power10-stubs=bogus", "a.o"]).unwrap();
    assert_eq!(args.elf.optimization.power10_stubs, Some(true));
}

/// Severity: wrong-output (a valid ld.lld command line is rejected).
/// Reference: ld.lld 23 getSortSection() takes an empty `--sort-section=`
/// as the default policy (`ld.lld --sort-section= a.o` links), and the last
/// `--sort-section` wins.
/// Repro: the bald ld.lld personality fails "--sort-section: expected name
/// or alignment, got `'".
/// Offender: bald-args-parse-c/src/joined.rs, the `--sort-section` arm.
#[test]
fn a34_args_23_lld_empty_sort_section_is_the_default() {
    let args = parsed("ld.lld", &["--sort-section=name", "--sort-section=", "a.o"]).unwrap();
    assert_eq!(args.elf.layout.section_order, bald_args_elf::SectionOrder::Input);
    assert!(parsed("ld", &["--sort-section=", "a.o"]).is_err());
}
