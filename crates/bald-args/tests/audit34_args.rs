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

/// GNU ld's lexsup.c lists `sort_common` (no argument) as an alias
/// of `--sort-common`; `ld --sort_common a.o` and `ld -sort_common a.o` link
/// (checked with GNU ld 2.42, x86_64 and aarch64 builds).
#[test]
fn a34_args_01_sort_common_underscore_alias() {
    for spelling in ["--sort_common", "-sort_common", "--sort_comm"] {
        let args = parsed("ld", &[spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert_eq!(args.elf.linking.sort_common, SortCommon::Descending, "{spelling}");
    }
}

/// GNU ld's lexsup.c lists `noinhibit_exec` as an alias of
/// `--noinhibit-exec`; `ld --noinhibit_exec a.o` links (GNU ld 2.42).
#[test]
fn a34_args_02_noinhibit_exec_underscore_alias() {
    for spelling in ["--noinhibit_exec", "-noinhibit_exec", "--noinhibit_e"] {
        let args = parsed("ld", &[spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert!(args.elf.linking.noinhibit_exec, "{spelling}");
    }
}

/// GNU ld's lexsup.c lists `dll-verbose` as an alias of
/// `--verbose` (OPTION_VERBOSE) in every emulation; `ld --dll-verbose a.o`
/// links and prints the verbose report (GNU ld 2.42, x86_64 and aarch64).
#[test]
fn a34_args_03_dll_verbose_alias() {
    for spelling in ["--dll-verbose", "-dll-verbose", "--dll-v"] {
        let args = parsed("ld", &[spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert!(args.elf.linking.verbose, "{spelling}");
    }
}

/// GNU ld's lexsup.c declares `flto-partition` and `fuse-ld` as
/// OPTION_IGNORE with a *required* argument, so getopt consumes a separate
/// value: `ld -flto-partition one a.o` and `ld --fuse-ld bfd a.o` link
/// (GNU ld 2.42).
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

/// GNU ld parses its one-or-two-dash table with
/// getopt_long_only, and glibc treats *any* second partial match as
/// ambiguous in long_only mode, even when both entries name the same option.
/// `noinhibit-exec` and `noinhibit_exec` are both in that table, so
/// `ld --noinhibit a.o` and `ld -noinh a.o` fail with "unrecognized option"
/// (GNU ld 2.42).
#[test]
fn a34_args_05_long_only_abbreviations_of_aliases_are_ambiguous() {
    for spelling in ["--noinhibit", "-noinhibit", "--noinh", "-noi"] {
        let error = parsed("ld", &[spelling, "a.o"]).err().unwrap_or_else(|| panic!("{spelling} accepted"));
        assert!(error.contains("ambiguous") || error.contains("unknown"), "{spelling}: {error}");
    }
}

/// only GNU ld's riscv emulation adds `--no-relax-gp`; on
/// x86_64 and aarch64 `--no-rel`/`--no-rela` uniquely abbreviate
/// `--no-relax` (`ld -m elf_x86_64 --no-rela a.o` and
/// `aarch64-linux-gnu-ld --no-rela a.o` link, GNU ld 2.42).
#[test]
fn a34_args_06_riscv_only_option_does_not_make_x86_abbreviation_ambiguous() {
    for spelling in ["--no-rela", "--no-rel"] {
        let args =
            parsed("ld", &["-m", "elf_x86_64", spelling, "a.o"]).unwrap_or_else(|error| panic!("{spelling}: {error}"));
        assert!(!args.elf.optimization.relax, "{spelling}");
    }
}

/// `--force-exe-suffix` is a generic lexsup.c option, accepted
/// (and without effect) by GNU ld's ELF emulations: `aarch64-linux-gnu-ld
/// --force-exe-suffix s.o` links (GNU ld 2.42, an ELF-only build).
#[test]
fn a34_args_07_force_exe_suffix_is_not_pe_only() {
    let args = parsed("ld", &["--force-exe-suffix", "a.o"]).unwrap();
    assert_eq!(args.pe.gnu_pe_option, None);
}

/// lld-link enters librarian mode only for a *first* `/lib`;
/// anywhere else it warns "ignoring /lib since it's not the first argument"
/// and links (LLD 23: `lld-link w.obj /lib /out:x.exe` exits 0).
#[test]
fn a34_args_09_lld_link_ignores_a_later_lib_flag() {
    for flag in ["/lib", "-lib", "/LIB"] {
        let args = parsed("lld-link", &["w.obj", flag, "/out:x.exe"]).unwrap_or_else(|error| panic!("{flag}: {error}"));
        assert_eq!(files(&args), ["w.obj"], "{flag}");
    }
}

/// GNU ld's x86 emulations (ld/emulparams/cet.sh, binutils 2.44)
/// fail with "invalid option for -z cet-report=: VALUE" for anything but
/// none/warning/error, and ld.lld 23 fails "unknown -z cet-report= value"
/// (`ld -m elf_x86_64 -z cet-report=warn a.o`, GNU ld 2.42 and LLD 23).
#[test]
fn a34_args_13_invalid_cet_report_value_is_an_error() {
    for program in ["ld", "ld.lld"] {
        for value in ["cet-report=warn", "cet-report=bogus", "cet-report="] {
            assert!(parsed(program, &["-m", "elf_x86_64", "-z", value, "a.o"]).is_err(), "{program} -z {value}");
        }
    }
}

/// GNU ld's ld/emulparams/x86-64-level.sh (binutils 2.44) reads
/// the level after `x86-64-v` with strtoul(…, 10) and fails "invalid x86-64
/// ISA level" unless it is 2, 3 or 4 with nothing after it: `-z
/// x86-64-v02` and `-z x86-64-v+3` mark levels 2 and 3, and `-z x86-64-v5`
/// is fatal (`ld -m elf_x86_64 -z x86-64-v5 a.o`, GNU ld 2.42).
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

/// GNU ld's elf.em (binutils 2.44) reads `-z max-page-size=`,
/// `-z common-page-size=` and `-z stack-size=` with strtoul(…, &end, 0) and
/// fails only if `*end` is not NUL; an empty value converts to 0 (the
/// default), so `ld -z max-page-size= a.o` links (GNU ld 2.42).
#[test]
fn a34_args_15_empty_gnu_z_numbers_are_strtoul_zero() {
    for value in ["max-page-size=", "common-page-size=", "stack-size="] {
        assert!(parsed("ld", &["-z", value, "a.o"]).is_ok(), "-z {value}");
    }
    assert!(parsed("ld.lld", &["-z", "max-page-size=", "a.o"]).is_err());
}

/// GNU ld's lexsup.c (binutils 2.44) reads `-G`/`--gpsize`,
/// `--verbose=N` and `--max-cache-size` with strtoul(…, &end, 0) and fails
/// ("invalid number", "invalid cache memory size") when anything is left
/// over: `ld -G8x a.o`, `ld --gpsize=x a.o`, `ld --verbose=x a.o` and
/// `ld --max-cache-size=10k a.o` all fail (GNU ld 2.42).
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

/// GNU ld's lexsup.c compares `--orphan-handling` values with
/// strcasecmp: `ld --orphan-handling=WARN a.o` links and warns about each
/// orphan (GNU ld 2.42; binutils 2.44 unchanged). ld.lld matches exactly.
#[test]
fn a34_args_17_gnu_orphan_handling_is_case_insensitive() {
    for value in ["--orphan-handling=WARN", "--orphan-handling=Place", "--orphan-handling=DISCARD"] {
        assert!(parsed("ld", &[value, "a.o"]).is_ok(), "{value}");
    }
    assert!(parsed("ld.lld", &["--orphan-handling=WARN", "a.o"]).is_err());
}

/// GNU ld's lexsup.c accepts only `-assert definitions`,
/// `nodefinitions`, `nosymbolic` and `pure-text`, failing "unrecognized
/// -assert option" for anything else (`ld -assert bogus a.o`, GNU ld 2.42).
#[test]
fn a34_args_18_assert_keywords_are_checked() {
    for keyword in ["definitions", "nodefinitions", "nosymbolic", "pure-text"] {
        assert!(parsed("ld", &["-assert", keyword, "a.o"]).is_ok(), "{keyword}");
    }
    assert!(parsed("ld", &["-assert", "bogus", "a.o"]).is_err());
}

/// GNU ld's lexsup.c fails "-r and -z nosectionheader may not be
/// used together" (`ld -r -z nosectionheader a.o`, GNU ld 2.42), as ld.lld
/// 23 does.
#[test]
fn a34_args_19_gnu_rejects_relocatable_without_section_headers() {
    for program in ["ld", "ld.lld"] {
        for argv in [&["-r", "-z", "nosectionheader", "a.o"][..], &["-z", "nosectionheader", "-r", "a.o"]] {
            assert!(parsed(program, argv).is_err(), "{program} {argv:?}");
        }
    }
}

/// binutils 2.44 aarch64elf.em aarch64_parse_gcs_option()
/// claims every `-z gcs…` keyword and fails "unrecognized value" unless it
/// is `gcs=always|never|implicit`; ld.lld 23 fails "unknown -z gcs= value"
/// for `-z gcs=bogus` and a bare `-z gcs`.
#[test]
fn a34_args_20_bad_gcs_values_are_errors() {
    for program in ["ld", "ld.lld"] {
        for value in ["gcs=bogus", "gcs", "gcs="] {
            assert!(parsed(program, &["-m", "aarch64linux", "-z", value, "s.o"]).is_err(), "{program} -z {value}");
        }
    }
}

/// binutils 2.44 aarch64elf.em accepts a bare `-z bti-report`
/// and `-z gcs-report` (as `=warning`) but not a bare `-z
/// gcs-report-dynamic` (allow_empty_value is false: "unrecognized value");
/// ld.lld 23 accepts none of the three bare ("unknown -z bti-report=
/// value").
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

/// binutils 2.44 ppc64elf.em compares `--power10-stubs=` values
/// with strcasecmp (`--power10-stubs=YES` is `yes`); ld.lld 23 reads every
/// value except `no` as yes (`ld.lld --power10-stubs=bogus a.o` links).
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

/// ld.lld 23 getSortSection() takes an empty `--sort-section=`
/// as the default policy (`ld.lld --sort-section= a.o` links), and the last
/// `--sort-section` wins.
#[test]
fn a34_args_23_lld_empty_sort_section_is_the_default() {
    let args = parsed("ld.lld", &["--sort-section=name", "--sort-section=", "a.o"]).unwrap();
    assert_eq!(args.elf.layout.section_order, bald_args_elf::SectionOrder::Input);
    assert!(parsed("ld", &["--sort-section=", "a.o"]).is_err());
}
