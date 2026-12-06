use anyhow::{Result, bail};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use bald_args_common::{IcfArg, InputKind};
use bald_args_elf::{DebugCompress, HashStyle, OrphanHandling, OutputKind, SortCommon, UndefAction, Unresolved};
use bald_args_types::Args;

use bald_elf_types::{DF_1_GROUP, DF_1_ORIGIN, DF_ORIGIN};

use bald_args::{parse, parse_with_diagnostics_and_program};

fn parse_bfd<'a>(args: impl Iterator<Item = &'a str>) -> bald_error_core::Result<bald_args::ParseOutcome<'a>> {
    parse_with_diagnostics_and_program(
        &bald_args_diagnostics::Diagnostics::default(),
        args,
        Some(std::ffi::OsStr::new("ld.bfd")),
    )
}

// Parse from string slices, as if the program name were already skipped.
fn p<'arg>(args: &'arg [&'arg str]) -> Result<Args<'arg>> {
    match parse(args.iter().copied())? {
        ControlFlow::Continue(args) => Ok(args),
        ControlFlow::Break(_) => bail!("unexpected print-only option"),
    }
}

fn p_bfd<'arg>(args: &'arg [&'arg str]) -> Result<Args<'arg>> {
    match parse_bfd(args.iter().copied())? {
        ControlFlow::Continue(args) => Ok(args),
        ControlFlow::Break(_) => bail!("unexpected print-only option"),
    }
}

#[track_caller]
fn ok_bfd<'arg>(args: &'arg [&'arg str]) -> Args<'arg> {
    p_bfd(args).unwrap()
}

#[test]
fn package_metadata_validates_its_optional_joined_json() {
    for text in ["[1,]", "01", "1e+", r#""\q""#, "\u{c}null"] {
        let joined = format!("--package-metadata={text}");
        assert!(p_bfd(&[joined.as_str(), "a.o"]).unwrap().elf.layout.package_metadata.is_none());
    }
    let text = " {\"name\":\"café\",\"values\":[0,-1.5e+2,true,null]} ";
    let joined = format!("--package-metadata={text}");
    assert_eq!(p_bfd(&[joined.as_str(), "a.o"]).unwrap().elf.layout.package_metadata.as_deref(), Some(text));
}

#[track_caller]
fn ok<'arg>(args: &'arg [&'arg str]) -> Args<'arg> {
    p(args).unwrap()
}

fn paths(a: &Args<'_>) -> Vec<String> {
    a.common
        .inputs
        .iter()
        .map(|i| match &i.kind {
            InputKind::File(p) => format!("F:{p}"),
            InputKind::NativeFile(p) => format!("F:{}", p.display()),
            InputKind::ScriptFile(p) => format!("F:{}", p.path.display()),
            InputKind::Lib(l) => format!("L:{l}"),
            InputKind::Framework(f) => format!("W:{f}"),
        })
        .collect()
}

fn printed(args: &[&str]) -> String {
    match parse(args.iter().copied()).unwrap() {
        ControlFlow::Break(text) => text,
        ControlFlow::Continue(_) => panic!("expected print-only outcome"),
    }
}

/// Build systems and the kernel's ld-version.sh detect LLD by the `LLD`
/// token of `--version`; every LLD-named program must print it.
#[test]
fn lld_named_programs_report_lld() {
    for (program, gnu_compatible) in [
        ("bald", true),
        ("bald-elf", true),
        ("ld.lld", true),
        ("lld-link", false),
        ("ld64.lld", false),
        ("/usr/bin/lld-link.exe", false),
    ] {
        let outcome = bald_args::parse_with_diagnostics_and_program(
            &Default::default(),
            ["--version"].into_iter(),
            Some(std::ffi::OsStr::new(program)),
        )
        .unwrap();
        let ControlFlow::Break(text) = outcome else {
            panic!("{program} --version linked");
        };
        assert_eq!(text, bald_args_gnu_defaults::lld_version(gnu_compatible), "{program}");
    }
}

#[test]
fn dash_v_with_inputs_still_links() {
    for flag in ["-v", "-V"] {
        let ControlFlow::Continue(args) = parse([flag, "main.o", "-o", "out"].into_iter()).unwrap() else {
            panic!("{flag} with an input stopped before linking");
        };
        assert_eq!(paths(&args), ["F:main.o"]);
    }
}

#[test]
fn informational_options_return_output_without_terminating_the_process() {
    assert_eq!(printed(&["--version"]), bald_args_gnu_defaults::version(false));
    assert!(parse(["--version", "--definitely-not-an-option"].into_iter()).is_err());
    // GNU ld's -v without inputs only prints the version.
    assert_eq!(printed(&["-v"]), printed(&["--version"]));
    assert_eq!(printed(&["-V", "-o", "out"]), printed(&["--version"]));
    let help = printed(&["--help"]);
    assert!(help.starts_with("bald — a fast ELF linker\n"));
    assert!(!help.contains(": supported targets:"));
    assert!(!help.lines().any(|line| line.trim() == "--Bdynamic"));
    assert_eq!(printed(&["--target-help"]), "See --help-all for target-specific options.\n");
    assert_eq!(printed(&["--print-sysroot"]), "\n");
    assert_eq!(printed(&["--sysroot", "/toolchain", "--print-sysroot"]), "/toolchain\n");
    let output_format = if cfg!(target_arch = "aarch64") {
        "elf64-littleaarch64\n"
    } else if cfg!(target_arch = "riscv64") {
        "elf64-littleriscv\n"
    } else {
        "elf64-x86-64\n"
    };
    assert_eq!(printed(&["--print-output-format"]), output_format);
}

#[test]
fn no_inputs_is_an_error() {
    assert!(p(&["-o", "out"]).is_err());
}

#[test]
fn missing_option_values_preserve_flag_diagnostics_across_targets() {
    for flag in [
        "-o",
        "-e",
        "-arch",
        "--why-live",
        "--stack",
        "-a",
        "--hash-style",
        "--thread-count",
        "--call-graph-ordering-file",
        "--subsystem",
        "-T",
        "-z",
    ] {
        let error = match parse(["a.o", flag].into_iter()) {
            Ok(_) => panic!("{flag} accepted a missing value"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), format!("{flag} requires an argument"));
        assert_eq!(bald_error::kind(&error), bald_error_core::ErrorKind::InvalidInvocation);
    }
    for args in [
        vec!["a.o", "-platform_version"],
        vec!["a.o", "-platform_version", "macos"],
        vec!["a.o", "-platform_version", "macos", "13.0"],
    ] {
        let error = match p(&args) {
            Ok(_) => panic!("-platform_version accepted missing values"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "-platform_version requires an argument");
    }
}

#[test]
fn parse_errors_have_a_stable_category() {
    let error = match parse(["--definitely-not-a-bald-option"].into_iter()) {
        Ok(_) => panic!("unknown option was accepted"),
        Err(error) => error,
    };
    assert_eq!(bald_error::kind(&error), bald_error_core::ErrorKind::InvalidInvocation);
    assert_eq!(bald_error::kind(&error).code(), "invalid-invocation");
}

#[test]
fn output_forms() {
    for args in [&["-o", "x", "a.o"][..], &["--output", "x", "a.o"], &["-ox", "a.o"]] {
        assert_eq!(ok(args).common.output.display().to_string(), "x", "{args:?}");
    }
}

#[test]
fn entry_forms() {
    assert_eq!(ok(&["-e", "start", "a.o"]).common.entry, "start");
    assert_eq!(ok(&["-estart", "a.o"]).common.entry, "start"); // glued
    assert_eq!(ok(&["--entry=start", "a.o"]).common.entry, "start");
    assert_eq!(ok(&["a.o"]).common.entry, "_start"); // default
}

#[test]
fn lib_and_libpath_forms() {
    let a = ok(&["-nostdlib", "-L", "/x", "-L/y", "-l", "foo", "-lbar", "a.o"]);
    assert_eq!(a.common.lib_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(), vec!["/x", "/y"]);
    assert_eq!(paths(&a), vec!["L:foo", "L:bar", "F:a.o"]); // order preserved
}

#[test]
fn output_kind_flags() {
    assert_eq!(ok_bfd(&["-shared", "a.o"]).elf.output_kind, OutputKind::Shared);
    assert!(ok(&["--dll", "a.o"]).common.shared);
    assert_eq!(ok_bfd(&["-pie", "a.o"]).elf.output_kind, OutputKind::Pie);
    assert_eq!(ok_bfd(&["-pie", "-no-pie", "a.o"]).elf.output_kind, OutputKind::Executable); // last wins
    // -shared and -pie: the last wins, as in GNU ld.
    assert_eq!(ok_bfd(&["-shared", "-pie", "a.o"]).elf.output_kind, OutputKind::Pie);
    assert_eq!(ok_bfd(&["-pie", "-shared", "a.o"]).elf.output_kind, OutputKind::Shared);
    assert!(p_bfd(&["-r", "-shared", "a.o"]).is_err());
    assert!(p_bfd(&["-r", "-pie", "a.o"]).is_err());
    assert!(ok_bfd(&["-static", "a.o"]).elf.linking.static_mode);
    assert!(ok_bfd(&["-s", "a.o"]).common.strip_all);
    assert!(ok_bfd(&["--strip-all", "a.o"]).common.strip_all);
    assert!(ok_bfd(&["-S", "a.o"]).common.strip_debug);
    assert!(!ok_bfd(&["-S", "a.o"]).common.strip_all); // -S keeps the symtab
    assert!(ok_bfd(&["-x", "a.o"]).common.discard_locals);
    assert!(ok_bfd(&["a.o"]).common.fork); // fork on by default
    assert!(!ok_bfd(&["--no-fork", "a.o"]).common.fork);
    assert!(ok_bfd(&["--gc-sections", "a.o"]).elf.layout.gc_sections);
    assert!(ok(&["-ignore_optimization_hints", "a.o"]).macho.ignore_optimization_hints);
}

#[test]
fn thread_count_flags() {
    // Default: no request, the pool policy decides.
    assert_eq!(ok_bfd(&["a.o"]).common.threads, None);
    assert_eq!(ok_bfd(&["--threads=8", "a.o"]).common.threads, Some(8));
    assert_eq!(ok_bfd(&["--no-threads", "a.o"]).common.threads, Some(1));
    // Bare --threads is mold's "decide for me", not an error.
    assert_eq!(ok_bfd(&["--threads", "a.o"]).common.threads, None);
    assert_eq!(ok_bfd(&["--threads=8", "--threads", "a.o"]).common.threads, None);
    assert_eq!(ok_bfd(&["--threads", "0x2", "a.o"]).common.threads, Some(2));
    // A build system passing these must never fail the link outright,
    // but a nonsense count is worth rejecting loudly.
    assert!(p_bfd(&["--threads=0", "a.o"]).is_err());
    assert!(p_bfd(&["--threads=x", "a.o"]).is_err());
    assert!(p_bfd(&["--threads", "4097", "a.o"]).is_err());
}

#[test]
fn mold_symbol_policy_options() {
    let execstack = |args: &[&str]| ok_bfd(args).elf.layout.execstack;
    assert_eq!(execstack(&["-z", "execstack-if-needed", "a.o"]), None);
    assert_eq!(execstack(&["-z", "execstack-if-needed", "-z", "noexecstack", "a.o"]), None);
    assert_eq!(execstack(&["-z", "execstack", "-z", "execstack-if-needed", "a.o"]), Some(true));
    let policy = |args: &[&str]| ok_bfd(args).elf.linking.z_flags.symbols;
    assert_eq!(policy(&["a.o"]).dynamic_undefined_weak, None);
    assert_eq!(policy(&["-z", "dynamic-undefined-weak", "a.o"]).dynamic_undefined_weak, Some(true));
    assert_eq!(policy(&["-znodynamic-undefined-weak", "a.o"]).dynamic_undefined_weak, Some(false));
    assert_eq!(policy(&["-z", "start-stop-visibility=hidden", "a.o"]).start_stop_visibility, Some(2));
    assert_eq!(
        policy(&["-z", "start-stop-visibility=hidden", "-z", "start-stop-visibility=default", "a.o"])
            .start_stop_visibility,
        Some(0)
    );
    assert!(p_bfd(&["-z", "start-stop-visibility=bogus", "a.o"]).is_err());
    assert!(policy(&["--start-stop", "a.o"]).start_stop_all);
    assert!(ok_bfd(&["--print-dependencies", "a.o"]).elf.diagnostics.print_dependencies);
}

#[test]
fn z_keywords_spaced_and_glued() {
    assert!(ok(&["-z", "now", "a.o"]).elf.layout.now);
    assert!(ok(&["-znow", "a.o"]).elf.layout.now); // glued form
    assert_eq!(ok(&["-z", "noexecstack", "a.o"]).elf.layout.execstack, Some(false));
    assert_eq!(ok(&["-zexecstack", "a.o"]).elf.layout.execstack, Some(true));
    assert!(!ok(&["-z", "norelro", "a.o"]).elf.layout.relro);
    assert!(ok(&["a.o"]).elf.layout.relro); // relro on by default
    let a = ok(&[
        "-Bgroup",
        "-z",
        "defs",
        "-zmuldefs",
        "-zpack-relative-relocs",
        "-z",
        "nosectionheader",
        "-z",
        "max-page-size=8192",
        "-z",
        "stack-size=16384",
        "-zorigin",
        "a.o",
    ]);
    assert!(a.elf.linking.no_undefined);
    assert!(a.common.allow_multiple_def);
    assert!(a.elf.layout.pack_relative_relocs);
    assert!(a.elf.layout.no_section_headers);
    assert!(a.common.strip_all);
    assert_eq!(a.elf.layout.max_page_size, Some(8192));
    assert_eq!(a.elf.linking.z_flags.stack_size, Some(16384));
    assert_ne!(a.elf.linking.z_flags.dt_flags_1 & DF_1_GROUP, 0);
    assert_ne!(a.elf.linking.z_flags.dt_flags_1 & DF_1_ORIGIN, 0);
    assert_ne!(a.elf.linking.z_flags.dt_flags & DF_ORIGIN, 0);
    // Unknown -z keywords warn (see metadata_diagnostics) and link on.
    assert!(p(&["-z", "somethingelse", "a.o"]).is_ok());
}

#[test]
fn as_needed_is_positional() {
    // Only inputs *after* --as-needed carry the flag; --no-as-needed resets.
    let a = ok(&["a.o", "--as-needed", "-lb", "--no-as-needed", "-lc"]);
    assert_eq!(a.common.inputs.len(), 3);
    assert!(!a.common.inputs[0].as_needed); // a.o (before)
    assert!(a.common.inputs[1].as_needed); //  -lb (in region)
    assert!(!a.common.inputs[2].as_needed); // -lc (after reset)
}

#[test]
fn whole_archive_is_positional() {
    let a = ok(&["--whole-archive", "x.a", "--no-whole-archive", "y.a"]);
    assert!(a.common.inputs[0].whole_archive); // x.a bracketed
    assert!(!a.common.inputs[1].whole_archive); // y.a after --no-whole-archive
}

#[test]
fn bstatic_bdynamic_is_positional() {
    // How rustc brackets its static rlibs while leaving system libs dynamic.
    let a = ok_bfd(&["-Bstatic", "-lfoo", "-Bdynamic", "-lc", "-ldl"]);
    assert!(a.common.inputs[0].link_static); // -lfoo inside -Bstatic
    assert!(!a.common.inputs[1].link_static); // -lc after -Bdynamic
    assert!(!a.common.inputs[2].link_static); // -ldl still dynamic
    // Before the first input GNU also chooses static output, like -static.
    assert!(a.elf.linking.static_mode);
    // -dn/-dy are the classic aliases.
    let b = ok_bfd(&["-dn", "-lx", "-dy", "-ly"]);
    assert!(b.common.inputs[0].link_static);
    assert!(!b.common.inputs[1].link_static);
    // -static remains the global mode and marks every -l static.
    let c = ok_bfd(&["-static", "-lz"]);
    assert!(c.elf.linking.static_mode);
    assert!(c.common.inputs[0].link_static);
    // ... when it comes first, as in GNU ld; after an input it is a
    // positional -Bstatic, which -Bdynamic ends.
    let e = ok_bfd(&["a.o", "-static", "-lx", "-Bdynamic", "-ly"]);
    assert!(!e.common.inputs[0].link_static);
    assert!(e.common.inputs[1].link_static);
    assert!(!e.common.inputs[2].link_static);
    assert!(!e.elf.linking.static_mode);
    // HP-UX's -a, joined as getopt allows.
    let d = ok_bfd(&["-aarchive", "-lx", "-ashared", "-ly"]);
    assert!(d.common.inputs[0].link_static);
    assert!(!d.common.inputs[1].link_static);
}

#[test]
fn groups_must_be_balanced_brackets() {
    assert!(p_bfd(&["--start-group", "a.a", "--end-group", "-(", "b.a", "-)"]).is_ok());
    let stray = p_bfd(&["a.o", "--end-group"]).err().unwrap().to_string();
    assert!(stray.contains("group ended before it began"), "{stray}");
    let nested = ok_bfd(&["-(", "-(", "a.a", "-)", "b.a", "-)"]);
    assert!(nested.common.inputs.iter().all(|input| input.group == 1));
}

#[test]
fn joined_short_options_take_their_values() {
    let a = ok_bfd(&["-usym", "-R/no/such/dir", "a.o"]);
    assert_eq!(a.elf.dynamic.undefined, ["sym", "_start"]);
    assert_eq!(a.common.rpath, ["/no/such/dir"]);
    // An existing file is --just-symbols, joined or not.
    let file = std::env::current_exe().unwrap();
    let joined = format!("-R{}", file.display());
    let argv = [joined.as_str(), "a.o"];
    let b = ok_bfd(&argv);
    assert_eq!(b.elf.linking.just_symbols, [file.display().to_string()]);
    assert!(p_bfd(&["-aelsewhere", "a.o"]).is_err());
}

#[test]
fn defsym_parsing() {
    assert_eq!(ok(&["--defsym=a=0x10", "o.o"]).elf.dynamic.defsyms, vec![("a".into(), 0x10)]);
    assert_eq!(ok(&["--defsym", "b=42", "o.o"]).elf.dynamic.defsyms, vec![("b".into(), 42)]);
    assert!(p(&["--defsym=bad", "o.o"]).is_err()); // no '='
    // A bare identifier RHS is a symbol alias, not an error.
    assert_eq!(ok(&["--defsym=x=other_sym", "o.o"]).elf.dynamic.defsym_aliases, vec![("x".into(), "other_sym".into())]);
    // Any other expression is the script assignment `x = other + 4;`, which
    // joins a script of its own that leaves the built-in layout alone.
    let expr = ok(&["--defsym=x=other+4", "o.o"]);
    let script = expr.elf.script.script_sections.as_deref().unwrap();
    assert!(expr.elf.script.defsyms_only && script.insert().is_some());
    assert_eq!(script.symbols(), vec![(b"x".as_slice(), false, false)]);
    assert_eq!(script.symbol_refs(), vec![b"other".as_slice()]);
    // ... unless it is a constant, an absolute value like any other.
    let constant = ok(&["--defsym", "n=-1", "--defsym=s=(1<<12)", "o.o"]);
    assert_eq!(constant.elf.dynamic.defsyms, vec![("n".into(), u64::MAX), ("s".into(), 0x1000)]);
    assert!(constant.elf.script.script_sections.is_none());
    // An alias of a name only an expression defines is an assignment too.
    let chained = ok(&["--defsym=y=x", "--defsym=x=other+4", "o.o"]);
    assert!(chained.elf.dynamic.defsym_aliases.is_empty());
    let chained = chained.elf.script.script_sections.as_deref().unwrap();
    assert_eq!(chained.symbols().len(), 2);
    for bad in ["x=other+", "x=1;y=2"] {
        assert!(p(&["--defsym", bad, "o.o"]).is_err(), "{bad}");
    }
    let environment = bald_script_expr::ConstEnv { lld: false, max_page_size: 4096, common_page_size: 4096 };
    let dot = ok(&["--defsym=x=.+4", "o.o"]);
    assert!(dot.elf.script.defsyms_only);
    let dot = dot.elf.script.script_sections.as_deref().unwrap();
    assert!(dot.insert().is_some());
    assert_eq!(dot.symbols(), vec![(b"x".as_slice(), false, false)]);
    assert!(dot.symbol_refs().is_empty());
    let assignment = dot.effective_assignments().find(|assign| assign.name.as_bytes() == b"x").unwrap();
    assert_eq!(bald_script_expr::eval(&assignment.expr, &environment).unwrap(), 4);
    let partial = ok(&["-r", "--defsym=x=other+4", "o.o"]);
    let partial = partial.elf.script.script_sections.as_deref().unwrap();
    assert_eq!(partial.symbol_refs(), [b"other".as_slice()]);
    let assignment = partial.effective_assignments().find(|assign| assign.name.as_bytes() == b"x").unwrap();
    // Valid forward-reference syntax still requires a definition during evaluation.
    assert!(bald_script_expr::eval(&assignment.expr, &environment).is_err());
}

#[test]
fn rpath_accumulates() {
    assert_eq!(ok(&["-rpath", "/a", "-rpath=/b", "-R", "/c", "o.o"]).common.rpath, vec!["/a", "/b", "/c"]);
}

#[test]
fn wrap_and_export_and_muldefs() {
    assert_eq!(ok(&["--wrap=malloc", "--wrap", "free", "o.o"]).elf.dynamic.wrap, vec!["malloc", "free"]);
    assert!(ok(&["-E", "o.o"]).elf.linking.export_dynamic);
    assert!(ok(&["--export-dynamic", "o.o"]).elf.linking.export_dynamic);
    assert!(ok(&["--allow-multiple-definition", "o.o"]).common.allow_multiple_def);
}

#[test]
fn soname_forms() {
    for args in [
        &["-soname", "libx.so", "o.o"][..],
        &["-h", "libx.so", "o.o"],
        &["-hlibx.so", "o.o"],
        &["-soname=libx.so", "o.o"],
    ] {
        assert_eq!(ok(args).common.soname.as_deref(), Some("libx.so"), "{args:?}");
    }
    // The glued `-h<soname>` rule must not swallow the GCC driver's -hash-style=.
    let gnu = ok(&["-hash-style=gnu", "o.o"]);
    assert_eq!(gnu.common.soname, None);
    assert_eq!(gnu.elf.layout.hash_style, HashStyle::Gnu);
    assert_eq!(ok(&["--hash-style=sysv", "o.o"]).elf.layout.hash_style, HashStyle::Sysv);
    assert_eq!(ok(&["--hash-style=both", "o.o"]).elf.layout.hash_style, HashStyle::Both);
    assert!(p(&["--hash-style=unknown", "o.o"]).is_err());
}

#[test]
fn emulation_and_unknown_flags() {
    assert!(p(&["-m", "elf_x86_64", "o.o"]).is_ok());
    assert!(p(&["-m", "i386pep", "o.o"]).is_ok());
    // i386 dynamic linking is refused later, not at parse time.
    assert!(p(&["-m", "elf_i386", "o.o"]).is_ok());
    assert!(p(&["-m", "elf32_x86_64", "o.o"]).is_err()); // x32, which bald has not
    assert!(p(&["--totally-unknown-flag", "o.o"]).is_err());
    // Cross-target emulations in the GCC driver's joined `-m<emu>` spelling.
    assert!(p(&["-maarch64linux", "o.o"]).is_ok());
    assert!(p(&["-melf64lriscv", "o.o"]).is_ok());
    assert!(p(&["-melf32lriscv", "o.o"]).is_ok());
    assert!(p(&["-m", "elf32lriscv_ilp32f", "o.o"]).is_ok());
    // The big-endian forms are targets too; the inputs must agree later.
    assert!(p(&["-m", "elf32briscv", "o.o"]).is_ok());
    assert!(p(&["-maarch64linuxb", "o.o"]).is_ok());
    assert!(p(&["-m", "armelfb_linux_eabi", "--be8", "o.o"]).is_ok());
    assert!(p(&["-mshlelf_linux", "o.o"]).is_ok());
    assert!(p(&["-m", "shlelf", "o.o"]).is_ok());
    assert!(p(&["-m", "shelf_linux", "o.o"]).is_ok());
    assert!(p(&["-m", "m68kelf", "o.o"]).is_ok());
    assert!(p(&["-mm68kelf", "o.o"]).is_ok());
    assert!(p(&["-melf64lppc", "o.o"]).is_ok());
    assert!(p(&["-m", "elf64ppc", "o.o"]).is_ok()); // big-endian ELFv1
    assert!(p(&["-mfoobar", "o.o"]).is_err()); // still rejects unknown targets
    assert!(p_bfd(&["-b", "elf32-i386", "o.o"]).is_ok());
    let bundle = ok(&["-bundle", "o.o"]);
    assert!(bundle.common.shared && bundle.macho.bundle);
    assert!(ok(&["-demangle", "o.o"]).macho.demangle);
    // Genuine invariants/tuning hints remain accepted no-ops.
    assert!(p(&["-O2", "--nxcompat", "--no-warn-common", "--android-memtag-note", "-znoexecstack", "o.o"]).is_ok());
    // The common-symbol options are implemented, not refused.
    assert!(ok(&["--warn-common", "o.o"]).elf.diagnostics.warn_common);
    assert_eq!(ok(&["--sort-common", "o.o"]).elf.linking.sort_common, SortCommon::Descending);
    // So are lld's backward-reference warnings, the last switch winning.
    let backrefs = |args: &[&str]| {
        let diagnostics = bald_args_diagnostics::Diagnostics::default();
        let parsed = bald_args::parse_with_diagnostics(&diagnostics, args.iter().copied());
        assert!(parsed.is_ok());
        diagnostics.backrefs_exclude()
    };
    assert_eq!(
        backrefs(&["--warn-backrefs-exclude=*libx.a(*)", "--warn-backrefs", "--warn-backrefs-exclude", "y.o", "o.o",]),
        Some(vec!["*libx.a(*)".to_string(), "y.o".to_string()])
    );
    assert_eq!(backrefs(&["--warn-backrefs-exclude=x", "o.o"]), None);
    assert_eq!(backrefs(&["--warn-backrefs", "--no-warn-backrefs", "o.o"]), None);
    // This legacy PE flag is a no-op on supported non-ARM/Thumb targets.
    assert!(p(&["--support-old-code", "o.o"]).unwrap().pe.support_old_code);
    // Requests that change nothing bald writes are accepted, as GNU ld and
    // gold take them; -Ur is -r on ELF.
    for flag in [
        "--warn-alternate-em",
        "--warn-multiple-gp",
        "--warn-section-align",
        "--traditional-format",
        "--accept-unknown-input-arch",
        "--disable-multiple-abs-defs",
        "--no-mmap-output-file",
    ] {
        assert!(p(&[flag, "o.o"]).is_ok(), "{flag}");
    }
    assert!(ok(&["-Ur", "o.o"]).common.relocatable);
    assert!(p(&["-X", "-x", "--discard-locals", "--discard-all", "o.o"]).is_ok());
}

#[test]
fn formerly_silent_output_options_are_explicit() {
    assert_eq!(ok_bfd(&["-dynamic-linker=/custom/ld.so", "o.o"]).elf.layout.dynamic_linker, "/custom/ld.so");
    assert!(ok_bfd(&["--no-dynamic-linker", "o.o"]).elf.layout.dynamic_linker.is_empty());
    assert!(p_bfd(&["--enable-new-dtags", "o.o"]).is_ok());
    assert!(ok_bfd(&["--disable-new-dtags", "o.o"]).elf.dynamic.legacy_rpath);
    assert_eq!(
        ok_bfd(&["--sort-section=name", "o.o"]).elf.layout.section_order,
        bald_args_elf::SectionOrder::SortByName
    );
    assert!(p_bfd(&["--sort-section=size", "o.o"]).is_err());
    assert_eq!(ok_bfd(&["--rpath-link=/tmp", "o.o"]).elf.dynamic.rpath_link, ["/tmp"]);
    assert_eq!(ok_bfd(&["--compress-debug-sections=zlib-gnu", "o.o"]).elf.layout.compress_debug, DebugCompress::Zlib);
    assert!(p_bfd(&["--compress-debug-sections=unknown-codec", "o.o"]).is_err());
    let restored = ok_bfd(&[
        "--as-needed",
        "--push-state",
        "--no-as-needed",
        "--whole-archive",
        "inner.a",
        "--pop-state",
        "outer.so",
    ]);
    assert!(!restored.common.inputs[0].as_needed);
    assert!(restored.common.inputs[0].whole_archive);
    assert!(restored.common.inputs[1].as_needed);
    assert!(!restored.common.inputs[1].whole_archive);
    assert!(p_bfd(&["--push-state", "o.o"]).is_ok());
    assert!(p_bfd(&["--pop-state", "o.o"]).is_err());
    let fixed = ok_bfd(&["--fix-cortex-a53-843419", "--fix-cortex-a53-835769", "o.o"]);
    assert!(fixed.elf.optimization.fix_cortex_a53_843419);
    assert!(fixed.elf.optimization.fix_cortex_a53_835769);
    let unfixed =
        ok_bfd(&["--fix-cortex-a53-843419", "--no-fix-cortex-a53-843419", "--no-fix-cortex-a53-835769", "o.o"]);
    assert!(!unfixed.elf.optimization.fix_cortex_a53_843419);
    assert!(!unfixed.elf.optimization.fix_cortex_a53_835769);
}

#[test]
fn version_script_missing_file_errors() {
    assert!(p(&["--version-script=/no/such/file", "o.o"]).is_err());
}

#[test]
fn subsystem_forms() {
    assert_eq!(ok(&["--subsystem", "windows", "o.o"]).pe.subsystem, bald_args_pe::Subsystem::named("windows"));
    assert_eq!(ok(&["--subsystem=console", "o.o"]).pe.subsystem, bald_args_pe::Subsystem::named("console"));
    assert_eq!(ok(&["o.o"]).pe.subsystem, None);
}

/// GNU ld takes its PE options with one dash too (`-Wl,-kill-at`); none of
/// them is a short option with an attached value (`-e nable-stdcall-fixup`).
#[test]
fn pe_gnu_options_take_one_dash() {
    let a = ok(&[
        "-kill-at",
        "-enable-stdcall-fixup",
        "-out-implib",
        "app.lib",
        "-major-os-version=6",
        "-export-all-symbols",
        "o.o",
    ]);
    assert!(a.pe.stdcall.kill_at);
    assert!(a.pe.stdcall.fixup && !a.pe.stdcall.fixup_warnings);
    assert!(!a.common.entry.starts_with("nable"));
    assert_eq!(a.pe.out_implib.as_deref(), Some(Path::new("app.lib")));
    assert_eq!(a.pe.os_version.0, 6);
    assert!(a.pe.export_all_symbols);
}

#[test]
fn pe_optional_header_controls() {
    let a = ok(&[
        "-m",
        "i386pep",
        "--stack=0x300000,0x8000",
        "--heap",
        "0x400000,0x9000",
        "--file-alignment=1024",
        "--section-alignment",
        "8192",
        "--major-os-version=10",
        "--minor-os-version",
        "2",
        "--major-image-version",
        "3",
        "--minor-image-version=4",
        "--subsystem=windows:7.5",
        "o.o",
    ]);
    assert_eq!((a.pe.stack_reserve, a.pe.stack_commit), (0x300000, 0x8000));
    assert_eq!((a.pe.heap_reserve, a.pe.heap_commit), (0x400000, 0x9000));
    assert_eq!((a.pe.file_alignment, a.pe.section_alignment), (1024, 8192));
    assert_eq!(a.pe.os_version, (10, 2));
    assert_eq!(a.pe.image_version, (3, 4));
    assert_eq!(a.pe.subsystem_version, (7, 5));
    assert_eq!(a.pe.subsystem, bald_args_pe::Subsystem::named("windows"));
    // GNU ld writes a commit above its reserve as given.
    let big = ok(&["--stack=4096,8192", "o.o"]);
    assert_eq!((big.pe.stack_reserve, big.pe.stack_commit), (4096, 8192));
    assert!(p(&["--file-alignment=768", "o.o"]).is_err());
    assert_eq!(ok(&["--pdb=app.pdb", "o.o"]).pe.pdb.as_deref(), Some(Path::new("app.pdb")));
    let pe = ok(&[
        "--out-implib=app.lib",
        "--output-def",
        "app.def",
        "--export-all-symbols",
        "--disable-large-address-aware",
        "o.o",
    ]);
    assert_eq!(pe.pe.out_implib.as_deref(), Some(Path::new("app.lib")));
    assert_eq!(pe.pe.output_def.as_deref(), Some(Path::new("app.def")));
    assert!(pe.pe.export_all_symbols);
    assert_eq!(pe.pe.large_address_aware, Some(false));
}

#[test]
fn pe_explicit_exports_preserve_absolute_input_paths() {
    let args = ok(&[
        "/ExPoRt:public=internal,@7,DATA",
        "--export",
        "forwarded=KERNEL32.GetCurrentProcessId",
        "--export=plain",
        "/DeF:/tmp/exports.txt",
        "/tmp/input.obj",
    ]);
    assert_eq!(args.pe.exports, ["public=internal,@7,DATA", "forwarded=KERNEL32.GetCurrentProcessId", "plain",]);
    assert_eq!(paths(&args), ["F:/tmp/exports.txt", "F:/tmp/input.obj"]);
    assert_eq!(args.pe.definitions, [PathBuf::from("/tmp/exports.txt")]);
    assert!(p(&["/EXPORT:", "o.obj"]).is_err());
    assert!(p(&["/DEF:", "o.obj"]).is_err());
    assert!(p(&["--export=", "o.obj"]).is_err());
}

#[test]
fn platform_version_is_parsed_and_validated() {
    assert_eq!(
        ok(&["-arch", "x86_64", "-platform_version", "ios-simulator", "17.2", "18.1.3", "o.o"]).macho.platform_version,
        (7, (17 << 16) | (2 << 8), (18 << 16) | (1 << 8) | 3)
    );
    assert!(p(&["-arch", "x86_64", "-platform_version", "plan9", "1", "1", "o.o"]).is_err());
    assert!(p(&["-arch", "x86_64", "-platform_version", "macos", "14.256", "15", "o.o"]).is_err());
}

#[test]
fn sysroot_expands_marked_library_paths_independent_of_option_order() {
    let args = ok_bfd(&[
        "-nostdlib",
        "-L=/usr/lib",
        "-L$SYSROOT/lib64",
        "-L${SYSROOT}/opt/lib",
        "-L/not/sysrooted",
        "--sysroot=/sdk",
        "o.o",
    ]);
    assert_eq!(
        args.common.lib_dirs,
        vec![
            PathBuf::from("/sdk/usr/lib"),
            PathBuf::from("/sdk/lib64"),
            PathBuf::from("/sdk/opt/lib"),
            PathBuf::from("/not/sysrooted"),
        ]
    );
    assert_eq!(args.elf.linking.sysroot, Some(PathBuf::from("/sdk")));
    assert_eq!(ok_bfd(&["-nostdlib", "-L=/host/lib", "o.o"]).common.lib_dirs, vec![PathBuf::from("/host/lib")]);
}

#[test]
fn pe_opt_ref_icf_are_case_insensitive_and_last_option_wins() {
    assert!(ok(&["/oPt:ReF,NoIcF", "a.obj"]).elf.layout.gc_sections);
    assert!(!ok(&["--gc-sections", "-opt:noref", "a.obj"]).elf.layout.gc_sections);
    assert_eq!(ok(&["/OPT:REF,ICF", "a.obj"]).common.icf, IcfArg::All);
    assert_eq!(ok(&["/OPT:ICF,NOICF", "a.obj"]).common.icf, IcfArg::None);
    assert_eq!(ok(&["/PROFILE", "/oPt:IcF,SaFeIcF", "a.obj"]).common.icf, IcfArg::Safe);
    assert_eq!(ok(&["/OPT:SAFEICF", "--icf=none", "a.obj"]).common.icf, IcfArg::None);
    for flag in ["/opt:icf=5", "/OPT:NOREF,ICF=2"] {
        let argv = [flag, "/debug", "a.obj"];
        assert_eq!(ok(&argv).common.icf, IcfArg::All, "{flag}");
    }
    let args = ok(&["/opt:lldtailmerge,nolldtailmerge,lbr,nolbr", "a.obj"]);
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, IcfArg::All);
    assert!(p(&["/OPT:", "a.obj"]).is_err());
    assert!(p(&["/OPT:unknown", "a.obj"]).is_err());
}

/// lld-link's (and link.exe's) defaults: /OPT:REF unless /DEBUG, and
/// /OPT:ICF whenever REF is on and ICF is not chosen. GNU links keep
/// neither; bald's /INCREMENTAL keeps everything for later edits.
#[test]
fn pe_lld_link_defaults_to_ref_and_icf_without_debug() {
    let args = ok(&["/out:a.exe", "a.obj"]);
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, IcfArg::All);
    for flags in [["/debug", "a.obj"], ["/debug:dwarf", "a.obj"]] {
        let args = ok(&flags);
        assert!(!args.elf.layout.gc_sections);
        assert_eq!(args.common.icf, IcfArg::None);
    }
    let args = ok(&["/debug", "/opt:ref", "a.obj"]);
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, IcfArg::All);
    let args = ok(&["/opt:noicf", "a.obj"]);
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, IcfArg::None);
    let args = ok(&["/incremental", "a.obj"]);
    assert!(!args.elf.layout.gc_sections);
    assert!(!ok(&["-o", "a.exe", "a.obj"]).elf.layout.gc_sections);
}

/// GNU ld reads options with getopt_long_only: in a PE emulation a one-dash
/// word naming one of its long options is that option, not a cluster of
/// short ones (`-heap` is not `-h eap`).
#[test]
fn pe_emulation_long_options_take_one_dash() {
    let args = ok(&[
        "-m",
        "i386pep",
        "-heap",
        "0x200000",
        "-high-entropy-va",
        "-disable-nxcompat",
        "-pdb=",
        "-base-file",
        "a.base",
        "-o",
        "a.exe",
        "a.o",
    ]);
    assert_eq!(args.pe.heap_reserve, 0x20_0000);
    assert!(args.pe.high_entropy_va && !args.pe.nx_compat);
    assert_eq!(args.pe.dynamic_base, Some(true));
    assert_eq!(args.pe.pdb.as_deref(), Some(Path::new("a.pdb")));
    assert_eq!(args.pe.base_file.as_deref(), Some(Path::new("a.base")));
    assert_eq!(args.common.soname, None);
    let args = ok(&["-mi386pe", "--disable-reloc-section", "--insert-timestamp", "a.o"]);
    assert!(args.pe.fixed && args.pe.dynamic_base == Some(false));
    assert_ne!(args.pe.timestamp, 0);
    let args = ok(&["-m", "i386pep", "--insert-timestamp", "-no-insert-timestamp", "a.o"]);
    assert_eq!(args.pe.timestamp, 0);
}

/// lld-link applies each /DEBUG value in turn and NONE resets them all;
/// FASTLINK and NOGHASH are FULL, and /PDB names nothing without a PDB.
#[test]
fn pe_debug_values_apply_in_order() {
    let args = ok(&["/debug:dwarf", "/debug:none", "/out:a.exe", "a.obj"]);
    assert!(!args.pe.debug && !args.pe.debug_dwarf && !args.pe.debug_symtab);
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, IcfArg::All);
    let args = ok(&["/debug:dwarf", "/pdb:x.pdb", "a.obj"]);
    assert!(!args.pe.debug && args.pe.debug_dwarf && args.pe.debug_symtab);
    assert_eq!(args.pe.pdb, None);
    for value in ["fastlink", "noghash", "GHASH", "full"] {
        let flag = format!("/debug:{value}");
        let argv = ["/debug:symtab,nosymtab", &flag, "/out:a.exe", "a.obj"];
        let args = ok(&argv);
        assert!(args.pe.debug && args.pe.debug_dwarf && !args.pe.debug_symtab);
        assert_eq!(args.pe.pdb.as_deref(), Some(Path::new("a.pdb")), "{value}");
    }
    let args = ok(&["/debug:symtab", "a.obj"]);
    assert!(!args.pe.debug && !args.pe.debug_dwarf && args.pe.debug_symtab);
    assert!(!args.elf.layout.gc_sections);
    assert!(p(&["/debug:bogus", "a.obj"]).is_err());
}

/// lld-link's /MANIFESTUAC settings, copied quotes and all, and the
/// options it accepts and ignores (/DELAY:UNLOAD, /DELAY:NOBIND, /VERBOSE).
#[test]
fn pe_manifest_uac_settings_and_ignored_options() {
    let args = ok(&["/manifestuac:level='requireAdministrator' uiAccess='true'", "a.obj"]);
    assert!(args.pe.manifest_uac);
    assert_eq!(args.pe.manifest_level, "'requireAdministrator'");
    assert_eq!(args.pe.manifest_ui_access, "'true'");
    assert!(!ok(&["/MANIFESTUAC:NO", "a.obj"]).pe.manifest_uac);
    assert!(p(&["/manifestuac:bogus", "a.obj"]).is_err());
    for option in ["/delay:unload", "/DELAY:NOBIND", "/verbose", "/verbose:lib"] {
        assert!(p(&[option, "a.obj"]).is_ok(), "{option}");
    }
}

#[test]
fn llvm_backend_options_preserve_arguments_and_validate_optimization_levels() {
    let args = ok(&["-mllvm", "-inline-threshold=0", "--lto-O0", "--lto-O3", "/mllvm:-lto-freestanding", "a.obj"]);
    assert_eq!(args.common.llvm_options, ["-inline-threshold=0", "-O3", "-lto-freestanding"]);
    for option in ["--lto-O4", "--lto-O-1", "--lto-O=", "/mllvm:"] {
        assert!(p(&[option, "a.obj"]).is_err(), "{option}");
    }
    assert!(p(&["-mllvm"]).is_err());
}

#[test]
fn native_pe_options_preserve_explicit_optimization_and_version_choices() {
    for flags in [
        ["/PROFILE", "/OPT:NOREF,ICF", "/SUBSYSTEM:CONSOLE,10.0", "/OSVERSION:6.1"],
        ["/OSVERSION:6.1", "/SUBSYSTEM:CONSOLE,10.0", "/OPT:NOREF,ICF", "/PROFILE"],
    ] {
        let flags = [flags[0], flags[1], flags[2], flags[3], "input.obj"];
        let args = ok(&flags);
        assert!(!args.elf.layout.gc_sections);
        assert_eq!(args.common.icf, IcfArg::All);
        assert_eq!(args.pe.os_version, (6, 1));
        assert_eq!(args.pe.subsystem_version, (10, 0));
    }
    let args = ok(&["/pRoFiLe", "/sUbSyStEm:CoNsOlE,10.0", "/DEBUG:GHASH", "-out:app.exe", "input.obj"]);
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, IcfArg::None);
    assert_eq!(args.pe.os_version, (10, 0));
    assert_eq!(args.pe.pdb, Some("app.pdb".into()));
    assert_eq!(paths(&ok(&["/tmp/input.obj"])), ["F:/tmp/input.obj"]);
}

#[test]
fn native_pe_cmake_image_options() {
    let flags = ["/SAFESEH:NO", "/IGNORE:4049,4099,4217,4221", "a.obj"];
    assert_eq!(paths(&ok(&flags)), ["F:a.obj"]);
    assert_eq!(ok(&["/SAFESEH", "a.obj"]).pe.safe_seh, Some(true));
    assert_eq!(ok(&["/MACHINE:X86", "a.obj"]).pe.machine, Some(0x14c));
    // lld-link 23 takes any other warning number and ignores it.
    assert!(!ok(&["/IGNORE:9999,4075", "a.obj"]).pe.ignore_local_imports());
    assert!(ok(&["/IGNORE:9999,4217", "a.obj"]).pe.ignore_local_imports());
    assert_eq!(ok(&["/VERSION:7.42", "a.obj"]).pe.image_version, (7, 42));
    assert!(p(&["/VERSION:4294967296.0", "a.obj"]).is_err());
    for (flag, id) in [("/MANIFEST:EMBED,ID=1", 1), ("/manifest:embed,id=65535", 65535)] {
        let flags = [flag, "a.obj"];
        let args = ok(&flags);
        assert!(args.pe.manifest_embed);
        assert_eq!(args.pe.manifest_id, Some(id));
    }
    let args = ok(&["/MANIFEST:EMBED,ID=42", "/MANIFEST:EMBED", "a.obj"]);
    assert_eq!(args.pe.manifest_id, None);
    for flag in
        ["/MANIFEST:EMBED,ID=65536", "/MANIFEST:EMBED,ID=-1", "/MANIFEST:EMBED,ID=", "/MANIFEST:EMBED,ID=1,ID=2"]
    {
        assert!(p(&[flag, "a.obj"]).is_err());
    }
}

#[test]
fn native_pe_incremental_accepts_standard_controls_and_last_option_wins() {
    // No slash option: a GNU-style command line, incremental by default.
    assert!(ok(&["input.obj"]).elf.linking.incremental);
    for flag in ["/INCREMENTAL", "/INCREMENTAL:YES", "/incremental:yes"] {
        assert!(ok(&[flag, "input.obj"]).elf.linking.incremental);
        assert!(!ok(&[flag, "/INCREMENTAL:NO", "input.obj"]).elf.linking.incremental);
        assert!(ok(&["/INCREMENTAL:NO", flag, "input.obj"]).elf.linking.incremental);
    }
}

#[test]
fn native_pe_rejects_invalid_values_and_unimplemented_modes() {
    for flag in [
        "/PDBPAGESIZE:0",
        "/PDBPAGESIZE:3000",
        "/TIMESTAMP:4294967296",
        "/MACHINE:ARM",
        "/SUBSYSTEM:CONSOLE,4294967296.0",
        "/INCREMENTAL:",
        "/INCREMENTAL:unexpected",
        "/FIXED:invalid",
        "/GUARD:unknown",
        "/MANIFESTUAC:unexpected",
    ] {
        assert!(p(&[flag, "input.obj"]).is_err(), "accepted {flag}");
    }
}

#[test]
fn lto_cache_paths_are_retained_and_last_option_wins() {
    let args = ok(&["-cache_path_lto", "old", "-cache_path_lto", "new", "input.o"]);
    assert_eq!(args.macho.lto_cache.as_deref(), Some(Path::new("new")));
    let args = ok(&["/lldltocache:old", "/lldltocache:new", "input.obj"]);
    assert_eq!(args.pe.lto_cache.as_deref(), Some(Path::new("new")));
    for flag in ["-cache_path_lto", "/lldltocache:", "--lto-cache-dir=old"] {
        assert!(p(&[flag]).is_err());
    }
}

#[test]
fn guard_modes_accumulate_within_the_last_option_and_can_be_disabled() {
    let args = ok(&["/GUARD:CF,EHCONT", "input.obj"]);
    assert!(args.pe.guard_cf && args.pe.guard_longjmp && args.pe.guard_ehcont);
    let args = ok(&["/GUARD:EHCONT", "input.obj"]);
    assert!(args.pe.guard_cf && args.pe.guard_ehcont && !args.pe.guard_longjmp);
    let args = ok(&["/GUARD:CF,EHCONT,NOEHCONT,NOLONGJMP", "input.obj"]);
    assert!(args.pe.guard_cf && !args.pe.guard_longjmp && !args.pe.guard_ehcont);
    // lld-link reads only the last /guard: option.
    let args = ok(&["/GUARD:CF,EHCONT", "/GUARD:NOEHCONT,NOLONGJMP", "input.obj"]);
    assert!(!args.pe.guard_cf && !args.pe.guard_longjmp && !args.pe.guard_ehcont);
    let args = ok(&["/GUARD:CF,EHCONT", "/GUARD:NO", "input.obj"]);
    assert!(!args.pe.guard_cf && !args.pe.guard_longjmp && !args.pe.guard_ehcont);
}

#[test]
fn elf_mllvm_aliases_preserve_plugin_option_order() {
    let args = ok_bfd(&[
        "--plugin-opt=-inline-threshold=10",
        "-mllvm",
        "-enable-machine-outliner=never",
        "--mllvm=-inline-threshold=20",
        "-mllvm=-inline-threshold=30",
        "--mllvm",
        "-inline-threshold=40",
        "--lto-O0",
        "--plugin-opt=O1",
        "--lto-O=3",
        "input.o",
    ]);
    assert_eq!(
        args.elf.linking.plugin_opts,
        [
            "-inline-threshold=10",
            "-enable-machine-outliner=never",
            "-inline-threshold=20",
            "-inline-threshold=30",
            "-inline-threshold=40",
            "O0",
            "O1",
            "O3",
        ]
    );
    for options in [vec!["-mllvm"], vec!["--mllvm"], vec!["-mllvm="], vec!["--mllvm="], vec!["-mllvm", "bad\0option"]] {
        assert!(p_bfd(&options).is_err(), "{options:?}");
    }
}

#[test]
fn gcc_plugin_options_accept_both_dash_spellings_in_order() {
    let args = ok_bfd(&[
        "-plugin-opt=/usr/libexec/gcc/lto-wrapper",
        "--plugin-opt=-inline-threshold=10",
        "-plugin-opt=-inline-threshold=20",
        "--plugin-opt=O1",
        "input.o",
    ]);
    assert_eq!(
        args.elf.linking.plugin_opts,
        ["/usr/libexec/gcc/lto-wrapper", "-inline-threshold=10", "-inline-threshold=20", "O1",]
    );
}

#[test]
fn layout_control_options_parse_in_every_spelling() {
    use bald_layout_control::{OrderToken, SectionGroup, SeparateCode};
    let control = |args: &[&str]| ok_bfd(args).elf.layout.control;
    // GNU ld's segment addresses are not `-T<script>`.
    for args in [
        &["-Trodata-segment=0x800000", "a.o"][..],
        &["-Trodata-segment", "0x800000", "a.o"],
        &["--Trodata-segment=0x800000", "a.o"],
    ] {
        assert_eq!(control(args).rodata_segment, Some(0x800000), "{args:?}");
        assert!(ok_bfd(args).elf.script.script_sections.is_none());
    }
    assert_eq!(control(&["-Tldata-segment=0x10000000", "a.o"]).ldata_segment, Some(0x1000_0000));
    // A joined `-T` script name keeps its `=`, as getopt reads it.
    let error = p_bfd(&["-Tno-such=script.ld", "a.o"]).err().unwrap();
    assert!(format!("{error:#}").contains("no-such=script.ld"), "{error:#}");
    for (flag, separate) in [
        ("separate-loadable-segments", SeparateCode::Loadable),
        ("separate-code", SeparateCode::Code),
        ("noseparate-code", SeparateCode::Off),
    ] {
        assert_eq!(control(&["-z", flag, "a.o"]).separate_code, Some(separate));
    }
    assert_eq!(control(&["a.o"]).separate_code(), SeparateCode::Loadable);
    assert!(control(&["-z", "keep-text-section-prefix", "a.o"]).keep_text_section_prefix);
    assert!(
        !control(&["-z", "keep-text-section-prefix", "-znokeep-text-section-prefix", "a.o"]).keep_text_section_prefix
    );
    for args in [
        &["--section-order=TEXT =0x1000 BSS", "a.o"][..],
        &["--section-order", "TEXT =0x1000 BSS", "a.o"],
        &["-section-order=TEXT =0x1000 BSS", "a.o"],
    ] {
        assert_eq!(
            control(args).section_order,
            vec![OrderToken::Group(SectionGroup::Text), OrderToken::Addr(0x1000), OrderToken::Group(SectionGroup::Bss),],
            "{args:?}"
        );
    }
    let aligned = control(&["--section-align=.data=64", "--section-align", ".data=0x100", "a.o"]);
    assert_eq!(aligned.section_align(b".data"), Some(0x100));
    assert_eq!(control(&["--physical-image-base=0x8000000", "a.o"]).physical_image_base, Some(0x800_0000));
    assert_eq!(control(&["--filler", "cc", "a.o"]).filler, Some(0xcc));
    assert!(p_bfd(&["--section-align=.data=3", "a.o"]).is_err());
    assert!(p_bfd(&["--filler=0x100", "a.o"]).is_err());
    // --section-order turns RELRO off, unless -z relro/norelro was said.
    assert!(!ok_bfd(&["--section-order=TEXT", "a.o"]).elf.layout.relro);
    assert!(ok_bfd(&["-z", "relro", "--section-order=TEXT", "a.o"]).elf.layout.relro);
}

/// ld never threads branches (only an explicit `--branch-to-branch` does);
/// ld.lld's `-O` level is covered in cataloged_options.
#[test]
fn branch_to_branch_is_off_in_gnu_mode_whatever_the_o_level() {
    let b2b = |args: &[&str]| ok_bfd(args).elf.optimization.branch_to_branch;
    assert!(!b2b(&["a.o"]));
    assert!(!b2b(&["-O2", "a.o"]));
    assert!(!b2b(&["-O", "3", "a.o"]));
    assert!(b2b(&["--branch-to-branch", "a.o"]));
    assert!(b2b(&["--branch-to-branch", "-O0", "a.o"]));
    assert!(!b2b(&["-O2", "--no-branch-to-branch", "a.o"]));
    assert!(!b2b(&["-O", "x", "a.o"]));
}

/// A command line of lld-link options is an lld-link invocation; one that
/// also uses a GNU option keeps the GNU (MinGW) defaults.
#[test]
fn slash_only_command_lines_are_lld_link_invocations() {
    assert!(ok(&["/dll", "/out:a.dll", "a.obj"]).pe.lld_link);
    assert!(ok(&["/dll", "/out:a.dll", "a.obj", "--no-fork"]).pe.lld_link);
    // Bald's own LTO controls do not make it a GNU-style link.
    let args = ok(&[
        "/dll",
        "/out:a.dll",
        "a.obj",
        "--lto-library=libLTO.so",
        "/lldltocache:cache",
        "--lto-adapter=libbald-lto.so",
    ]);
    assert!(args.pe.lld_link);
    assert_eq!(args.pe.lto_library, Some(PathBuf::from("libLTO.so")));
    assert_eq!(args.pe.lto_cache, Some(PathBuf::from("cache")));
    assert!(!ok(&["-shared", "-o", "a.dll", "a.obj"]).pe.lld_link);
    assert!(!ok(&["-e", "entry", "/dll", "a.obj"]).pe.lld_link);
}

/// ld64's `-map FILE` and `-demangle`, and GNU's `-entry SYM`, are not
/// lld-link's options with a dash: only `-map:FILE` and the like are.
#[test]
fn dash_spellings_shared_with_gnu_and_ld64_stay_theirs() {
    let args = ok(&["-map", "out.map", "-demangle", "a.o"]);
    assert_eq!(args.common.map_file, Some(PathBuf::from("out.map")));
    assert!(args.macho.demangle);
    assert_eq!(args.pe.map, None);
    assert_eq!(paths(&args), ["F:a.o"]);
    let args = ok(&["-map:pe.map", "-demangle:no", "a.obj"]);
    assert_eq!(args.pe.map, Some(PathBuf::from("pe.map")));
    assert!(!args.pe.demangle);
}

/// lld-link options take effect; unknown and unsupported ones fail by name;
/// existing absolute paths stay inputs.
#[test]
fn lld_link_options_parse() {
    let args = ok(&[
        "/tsaware:no",
        "/highentropyva:no",
        "/allowbind:no",
        "/swaprun:cd,net",
        "/driver:uponly,wdm",
        "/release",
        "/Brepro",
        "/functionpadmin:16",
        "/dependentloadflag:0x800",
        "/cetcompatstrict",
        "/force:unresolved",
        "/wholearchive",
        "/threads:3",
        "/errorlimit:5",
        "/time",
        "/start-lib",
        "lazy.obj",
        "/end-lib",
        "/wholearchive:whole.lib",
        "a.obj",
    ]);
    let pe = &args.pe;
    assert_eq!(pe.terminal_server_aware, Some(false));
    assert!(!pe.high_entropy_va && !pe.allow_bind && pe.swaprun_cd && pe.swaprun_net);
    assert!(pe.driver && pe.driver_wdm && pe.driver_uponly && pe.release && pe.repro);
    assert_eq!(pe.function_pad_min, Some(16));
    assert_eq!(pe.dependent_load_flags, Some(0x800));
    assert_eq!(pe.ex_dll_characteristics, 2);
    assert!(pe.force_unresolved && !pe.force_multiple && pe.whole_archive_all);
    assert_eq!(args.common.threads, Some(3));
    assert!(args.common.stats);
    let inputs: Vec<_> = args.common.inputs.iter().map(|input| (input.lazy, input.whole_archive)).collect();
    assert_eq!(inputs, [(true, false), (false, true), (false, false)]);
    for (option, error) in [
        ("/nosuchoption", "unknown option /nosuchoption"),
        ("/nosuch:value", "unknown option /nosuch"),
        ("/thinlto-distributor:worker", "option /thinlto-distributor is not supported by bald"),
        ("/threads:0", "/threads: expected a positive integer"),
        ("/swaprun:tape", "/swaprun: invalid argument: tape"),
        ("/end-lib", "stray /end-lib"),
    ] {
        let Err(message) = p(&[option, "a.obj"]) else {
            panic!("{option} parsed");
        };
        let message = format!("{message:#}");
        assert!(message.contains(error), "{option}: {message}");
    }
    // Only off Windows does lld-link read an unknown `/name` as a path.
    #[cfg(unix)]
    assert_eq!(paths(&ok(&["/tmp", "a.obj"])), ["F:/tmp", "F:a.obj"]);
}

#[test]
fn arm_load_erratum_options_take_gnu_ld_values() {
    use bald_aarch64_errata_types::{Stm32l4xxFix, Vfp11Fix};
    let arm = |flag| ok(&[flag, "a.o"]).elf.optimization.arm;
    assert_eq!(arm("--vfp11-denorm-fix=vector").vfp11, Vfp11Fix::Vector);
    assert_eq!(arm("--vfp11-denorm-fix=none").vfp11, Vfp11Fix::None);
    assert_eq!(arm("--fix-stm32l4xx-629360").stm32l4xx, Stm32l4xxFix::Default);
    assert_eq!(arm("--fix-stm32l4xx-629360=all").stm32l4xx, Stm32l4xxFix::All);
    assert!(ok(&["--long-plt", "a.o"]).elf.optimization.arm.long_plt);
    assert!(ok(&["--pic-veneer", "a.o"]).elf.optimization.arm.pic_veneer);
    assert!(!ok(&["a.o"]).elf.optimization.arm.pic_veneer);
    let undone = ok(&["--long-plt", "--no-long-plt", "a.o"]);
    assert!(!undone.elf.optimization.arm.long_plt);
    assert!(p(&["--vfp11-denorm-fix=both", "a.o"]).is_err());
    assert!(p(&["--fix-stm32l4xx-629360=some", "a.o"]).is_err());
    let cmse = ok(&["--cmse-implib", "--in-implib", "old.o", "--out-implib=new.o", "a.o"]);
    assert_eq!(cmse.elf.linking.in_implib, Some("old.o".into()));
    assert_eq!(cmse.elf.linking.out_implib, Some("new.o".into()));
    assert_eq!(ok(&["--out-implib=new.o", "a.o"]).elf.linking.out_implib, Some("new.o".into()));
}

/// GNU ld reads a multi-letter option with one dash as the long option
/// (getopt's long-only mode): `-eh-frame-hdr` is `--eh-frame-hdr`, not the
/// entry symbol `h-frame-hdr`. Short-option clusters that name no long
/// option keep their meaning, and names starting with `o` need two dashes.
#[test]
fn single_dash_long_options_are_long_options() {
    let a = ok(&[
        "-eh-frame-hdr",
        "-emit-relocs",
        "-disable-new-dtags",
        "-entry=start",
        "-allow-shlib-undefined",
        "-fatal-warnings",
        "-no-undefined-version",
        "-warn-unresolved-symbols",
        "-compress-debug-sections=zlib",
        "-cref",
        "-no-demangle",
        "-unresolved-symbols",
        "ignore-all",
        "a.o",
    ]);
    assert_eq!(a.common.entry, "start");
    assert!(a.elf.layout.eh_frame_hdr);
    assert!(a.elf.optimization.emit_relocs);
    assert!(a.elf.dynamic.legacy_rpath);
    assert!(a.elf.linking.allow_shlib_undefined);
    assert!(a.common.fatal_warnings);
    assert!(a.elf.dynamic.no_undefined_version);
    assert_eq!(a.elf.linking.undef_action, UndefAction::Warn);
    assert_eq!(a.elf.layout.compress_debug, DebugCompress::Zlib);
    assert!(a.elf.diagnostics.cref);
    assert_eq!(a.elf.linking.unresolved, Unresolved::IgnoreAll);
    assert_eq!(paths(&a), ["F:a.o"]);
    let a = ok(&["-enable-new-dtags", "-entry", "go", "-noinhibit-exec", "a.o"]);
    assert_eq!(a.common.entry, "go");
    assert!(!a.elf.dynamic.legacy_rpath);
    assert_eq!(a.elf.linking.undef_action, UndefAction::ReportOnly);
    assert_eq!(ok(&["-error-unresolved-symbols", "a.o"]).elf.linking.undef_action, UndefAction::Fail);
    // Clusters gcc and others pass stay short options.
    let a = ok(&["-estart", "-m", "elf_x86_64", "-znow", "-lc", "-omagic", "a.o"]);
    assert_eq!(a.common.entry, "start");
    assert_eq!(a.common.output, PathBuf::from("magic"));
    assert_eq!(paths(&a), ["L:c", "F:a.o"]);
}

/// GNU ld's -shared makes unresolved symbols ignored, and a later -pie
/// keeps that default for each source unless an explicit option overrides it.
#[test]
fn shared_then_pie_keeps_ignoring_unresolved_symbols() {
    let a = ok_bfd(&["-shared", "-pie", "a.o"]);
    assert_eq!(a.elf.output_kind, OutputKind::Pie);
    assert_eq!(a.elf.linking.unresolved, Unresolved::IgnoreAll);
    let a = ok_bfd(&["-pie", "a.o"]);
    assert_eq!(a.elf.linking.unresolved, Unresolved::Default);
    let a = ok_bfd(&["-shared", "-pie", "-z", "defs", "a.o"]);
    assert_eq!(a.elf.linking.unresolved, Unresolved::Default);
    assert!(a.elf.linking.no_undefined);
    assert!(!a.elf.checks_shlib_undefined());
    let a = ok_bfd(&["-shared", "-pie", "--unresolved-symbols=report-all", "a.o"]);
    assert_eq!(a.elf.linking.unresolved, Unresolved::ReportAll);
    let a = ok_bfd(&["-pie", "-shared", "a.o"]);
    assert_eq!(a.elf.output_kind, OutputKind::Shared);
}

/// ld 2.42's long options take one dash, value attached or separate,
/// except its EXACTLY_TWO_DASHES set, whose one-dash spellings are
/// short-option clusters there (as are names starting with `l`): those
/// that ld.lld reads as the long option are refused.
#[test]
fn single_dash_spellings_follow_gnu_ld() {
    let a = ok_bfd(&["-orphan-handling=error", "-o", "out", "a.o"]);
    assert_eq!(a.elf.linking.orphan_handling, OrphanHandling::Error);
    assert_eq!(a.common.output, PathBuf::from("out"));
    let a = ok_bfd(&["-orphan-handling", "warn", "-hash-style", "sysv", "a.o"]);
    assert_eq!(a.elf.linking.orphan_handling, OrphanHandling::Warn);
    assert_eq!(a.elf.layout.hash_style, HashStyle::Sysv);
    assert_eq!(paths(&a), ["F:a.o"]);
    let a = ok_bfd(&["--Ttext-segment", "0x500000", "a.o"]);
    assert_eq!(a.common.image_base, Some(0x500000));
    assert_eq!(paths(&a), ["F:a.o"]);
    // ld reads `-export-dynamic-symbol=x` as `-e xport-dynamic-symbol=x`,
    // `-undefined-version` as `-u ndefined-version` and `-library=b` as the
    // library `ibrary=b`; ld.lld reads the long options. Neither is taken
    // for the other: these are refused.
    for refused in [
        &["-export-dynamic-symbol=main", "a.o"][..],
        &["-export-dynamic-symbol-list", "list", "a.o"],
        &["-undefined-version", "a.o"],
        &["-library=b"],
        &["-library", "b"],
        &["-library-path=d"],
        &["-mri-script", "x", "a.o"],
        &["-architecture", "x", "a.o"],
        &["-no-omagic", "a.o"],
    ] {
        assert!(p_bfd(refused).is_err(), "{refused:?}");
    }
    let error = p_bfd(&["-undefined-version", "a.o"]).err().unwrap().to_string();
    assert!(
        error.contains("GNU ld reads this as -u ndefined-version") && error.contains("--undefined-version"),
        "{error}"
    );
    assert_eq!(ok_bfd(&["-undefined", "sym", "-lc", "a.o"]).elf.dynamic.undefined, ["sym", "_start"]);
}

/// `-output=x` with one dash is `-o utput=x` in ld, as `-omagic` is.
#[test]
fn single_dash_output_is_the_short_option() {
    let a = ok(&["-output=x", "a.o"]);
    assert_eq!(a.common.output, PathBuf::from("utput=x"));
    assert_eq!(paths(&a), ["F:a.o"]);
    assert_eq!(ok(&["--output=x", "a.o"]).common.output, PathBuf::from("x"));
}

/// `-no-pie` after `-shared` links a position-dependent executable, which
/// keeps ignoring unresolved symbols, as GNU ld does (lld ignores -no-pie
/// beside -shared); before it, -shared still wins.
#[test]
fn shared_then_no_pie_links_an_executable() {
    for spelling in ["-no-pie", "--no-pie", "-nopie"] {
        let args = ["-shared", spelling, "a.o"];
        let a = ok_bfd(&args);
        assert_eq!(a.elf.output_kind, OutputKind::Executable, "{spelling}");
        assert_eq!(a.elf.linking.unresolved, Unresolved::IgnoreAll);
    }
    let a = ok_bfd(&["-shared", "-no-pie", "-z", "defs", "a.o"]);
    assert_eq!(a.elf.linking.unresolved, Unresolved::Default);
    let a = ok_bfd(&["-no-pie", "-shared", "a.o"]);
    assert_eq!(a.elf.output_kind, OutputKind::Shared);
}

/// lld 18 and 23 take `--warn-ifunc-textrel` and warn of nothing.
#[test]
fn warn_ifunc_textrel_is_accepted_as_lld_accepts_it() {
    assert!(p(&["--warn-ifunc-textrel", "o.o"]).is_ok());
    assert!(p(&["--no-warn-ifunc-textrel", "o.o"]).is_ok());
}

/// GNU ld's `-P` is `--depaudit`; `-Bgroup` implies report-all; the last
/// of `-x`/`-X`/`--discard-none` and of `-s`/`-S` decides; ld64 reads
/// `-sectalign` in hexadecimal; lld-link's `/BASE` ignores a size; the
/// last of `-bundle`/`-dylib` decides.
#[test]
fn short_aliases_and_last_wins_modes_follow_the_reference_linkers() {
    let a = ok(&["-P", "libaudit.so", "a.o"]);
    assert_eq!(a.elf.dynamic.depaudit, ["libaudit.so"]);
    assert!(a.elf.dynamic.audit.is_empty());
    assert_eq!(ok(&["-Bgroup", "a.o"]).elf.linking.unresolved, Unresolved::ReportAll);
    assert!(!ok(&["-x", "--discard-none", "a.o"]).common.discard_locals);
    assert!(!ok(&["-x", "-X", "a.o"]).common.discard_locals);
    assert!(ok(&["-X", "-x", "a.o"]).common.discard_locals);
    let stripped = ok(&["-s", "-S", "a.o"]);
    assert!(!stripped.common.strip_all && stripped.common.strip_debug);
    assert!(ok(&["-S", "-s", "a.o"]).common.strip_all);
    let a = ok(&["-sectalign", "__TEXT", "__text", "1000", "a.o"]);
    assert_eq!(a.macho.sectalign, [("__TEXT".into(), "__text".into(), 12)]);
    assert!(p(&["-sectalign", "__TEXT", "__text", "16384", "a.o"]).is_err());
    let a = ok(&["/base:0x180000000,0x100000", "/out:a.dll", "a.obj"]);
    assert_eq!(a.common.image_base, Some(0x1_8000_0000));
    assert!(!ok(&["-bundle", "-dylib", "a.o"]).macho.bundle);
}

#[test]
fn bare_undefined_keeps_macho_treatments_and_gnu_symbol_roots() {
    let gnu = ok_bfd(&["-undefined", "foo", "input.o"]);
    // GNU ld roots the entry like a -u name too.
    assert_eq!(gnu.elf.dynamic.undefined, ["foo", "_start"]);
    let macho = ok(&["-undefined", "dynamic_lookup", "input.o"]);
    assert!(macho.macho.undefined.dynamic());
    let macho = ok(&["-undefined", "error", "-demangle", "input.o"]);
    assert!(!macho.macho.undefined.dynamic());
    assert!(macho.macho.demangle);
}

#[test]
fn empty_macho_filelists_still_count_as_explicit_inputs() {
    let directory = std::env::temp_dir().join(format!("bald-empty-filelist-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let list = directory.join("inputs");
    for contents in ["", " \t\r\n", "#ignored.o\n"] {
        std::fs::write(&list, contents).unwrap();
        let argv = ["-arch", "x86_64", "-dylib", "-filelist", list.to_str().unwrap()];
        let parsed = ok(&argv);
        assert!(parsed.common.inputs.is_empty());
        assert!(parsed.macho.filelist_given);
    }
    assert!(p(&["-arch", "x86_64", "-dylib"]).is_err());
    assert!(p(&["-shared"]).is_err());
    assert!(p(&["-filelist", list.to_str().unwrap()]).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn late_libraries_inherit_final_search_mode_separately_from_static_output() {
    for (flags, explicit_static, late_static) in [
        (vec!["a.o", "-Bstatic"], false, true),
        (vec!["-Bstatic", "a.o", "-Bdynamic"], true, false),
        (vec!["-static", "a.o", "-Bdynamic"], true, false),
        (vec!["-static", "-Bdynamic", "a.o", "-Bstatic"], true, true),
        (vec!["--push-state", "-Bstatic", "a.o", "--pop-state"], true, false),
    ] {
        let args = ok_bfd(&flags);
        assert_eq!(args.elf.linking.static_mode, explicit_static, "{flags:?}");
        assert_eq!(args.elf.linking.late_static, late_static, "{flags:?}");
    }
}

#[test]
fn lld_search_paths_expand_only_equals_sysroot_marker() {
    let ControlFlow::Continue(args) = bald_args::parse_with_diagnostics_and_program(
        &Default::default(),
        ["-nostdlib", "--sysroot=/sdk", "-L=/lib", "-L$SYSROOT/lib", "-L${SYSROOT}/lib", "a.o"].into_iter(),
        Some(std::ffi::OsStr::new("ld.lld")),
    )
    .unwrap() else {
        panic!("unexpected information request")
    };
    let dirs = args.common.lib_dirs;
    let expected = ["/sdk/lib", "$SYSROOT/lib", "${SYSROOT}/lib"].map(PathBuf::from);
    assert!(!dirs.is_empty());
    assert!(dirs.chunks(3).all(|chunk| chunk == expected));
}

#[test]
fn gnu_package_metadata_decodes_named_escapes_and_preserves_unknown_ones() {
    let escaped =
        r#"--package-metadata=%[lbrace]%[quot]key%[quot]:%[quot]%[space]%[rbrace]%GG%[unknown]%%[quot]%[rbrace]"#;
    let input = [escaped, "a.o"];
    let args = ok_bfd(&input);
    assert_eq!(args.elf.layout.package_metadata.as_deref(), Some(r#"{"key":" }%GG%[unknown]%"}"#));
}

#[test]
fn memory_seal_options_use_the_last_explicit_request() {
    for (options, expected) in [
        (&["-z", "memory-seal"][..], Some(true)),
        (&["-z", "memory-seal", "-z", "nomemory-seal"][..], Some(false)),
        (&["-z", "nomemory-seal", "-z", "memory-seal"][..], Some(true)),
        (&[][..], None),
    ] {
        let mut options = options.to_vec();
        options.push("a.o");
        assert_eq!(ok_bfd(&options).elf.linking.z_flags.memory_seal, expected);
    }
}

#[test]
fn lld_does_not_request_gnu_memory_sealing() {
    for keyword in ["memory-seal", "nomemory-seal"] {
        let ControlFlow::Continue(args) = bald_args::parse_with_diagnostics_and_program(
            &Default::default(),
            ["-z", keyword, "a.o"].into_iter(),
            Some(std::ffi::OsStr::new("ld.lld")),
        )
        .unwrap() else {
            panic!("unexpected information request")
        };
        assert_eq!(args.elf.linking.z_flags.memory_seal, None);
    }
}

// GNU accepts its legacy spelling with an explicit conversion warning; LLD
// keeps its stricter spelling contract instead of silently choosing a codec.
#[test]
fn legacy_gnu_debug_compression_reports_the_emitted_format() {
    for value in ["zlib-gnu", "ZLIB-GNU"] {
        for separate in [false, true] {
            let joined = format!("--compress-debug-sections={value}");
            let argv =
                if separate { vec!["--compress-debug-sections", value, "o.o"] } else { vec![joined.as_str(), "o.o"] };
            let diagnostics = bald_args_diagnostics::Diagnostics::default();
            diagnostics.retain_warnings();
            let ControlFlow::Continue(args) = bald_args::parse_with_diagnostics_and_program(
                &diagnostics,
                argv.iter().copied(),
                Some(std::ffi::OsStr::new("ld.bfd")),
            )
            .unwrap() else {
                panic!("unexpected information request")
            };
            assert_eq!(args.elf.layout.compress_debug, DebugCompress::Zlib);
            assert_eq!(args.common.inputs.len(), 1);
            assert_eq!(
                diagnostics.take_retained_warnings(),
                ["--compress-debug-sections=zlib-gnu: writing zlib-gabi sections"]
            );
            let error = bald_args::parse_with_diagnostics_and_program(
                &Default::default(),
                argv.iter().copied(),
                Some(std::ffi::OsStr::new("ld.lld")),
            )
            .err()
            .unwrap();
            assert!(error.to_string().contains("unsupported --compress-debug-sections mode"));
        }
    }
}

#[test]
fn incremental_is_the_default_except_for_release_like_links() {
    let incremental = |flags: &[&str]| {
        let mut flags = flags.to_vec();
        flags.push("a.o");
        p(&flags).unwrap().elf.linking.incremental
    };
    assert!(incremental(&[]));
    // rustc passes --gc-sections to every build, so it does not count.
    assert!(incremental(&["--gc-sections"]));
    assert!(incremental(&["-O0"]));
    assert!(incremental(&["--strip-debug"]));
    for release in [
        &["-O1"][..],
        &["-O", "2"],
        &["-s"],
        &["--strip-all"],
        &["--icf=all"],
        &["--icf=safe"],
        &["-r"],
        &["-Ttext", "0x1000"],
        &["--section-start=.data=0x8000"],
        &["-plugin-opt=O2"],
        &["--plugin-opt=O1"],
        &["--lto-O3"],
    ] {
        assert!(!incremental(release), "{release:?}");
        let mut forced = release.to_vec();
        forced.push("--incremental");
        assert!(incremental(&forced), "{forced:?}");
    }
    assert!(!incremental(&["--no-incremental"]));
    assert!(!incremental(&["--incremental", "--no-incremental"]));
    assert!(incremental(&["--no-incremental", "--incremental"]));
    assert!(!incremental(&["--icf=all", "--icf=none", "-O1"]));
    assert!(incremental(&["--icf=all", "--icf=none"]));
    // An LTO level of 0, or a later one replacing a higher level.
    assert!(incremental(&["-plugin-opt=O0"]));
    assert!(incremental(&["--lto-O2", "--lto-O0"]));
    assert!(!incremental(&["--lto-O0", "-plugin-opt=O2"]));
}
