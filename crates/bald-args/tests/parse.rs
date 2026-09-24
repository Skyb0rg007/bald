use anyhow::{Result, bail};
use std::ops::ControlFlow;
use std::path::PathBuf;

use bald_args_common::InputKind;
use bald_args_elf::HashStyle;
use bald_args_elf::OutputKind;
use bald_args_types::Args;

use bald_elf::{DF_1_ORIGIN, DF_ORIGIN};

use bald_args::*;

// Parse from string slices, as if the program name were already skipped.
fn p<'arg>(args: &'arg [&'arg str]) -> Result<Args<'arg>> {
    match parse(args.iter().copied())? {
        ControlFlow::Continue(args) => Ok(args),
        ControlFlow::Break(_) => bail!("unexpected print-only option"),
    }
}

fn paths(a: &Args<'_>) -> Vec<String> {
    a.common
        .inputs
        .iter()
        .map(|i| match &i.kind {
            InputKind::File(p) => format!("F:{p}"),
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

#[test]
fn informational_options_return_output_without_terminating_the_process() {
    assert_eq!(
        printed(&["--version", "--definitely-not-an-option"]),
        format!("bald {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(printed(&["--help"]).starts_with("bald — a fast ELF linker\n"));
    assert_eq!(
        printed(&["--target-help"]),
        "bald: no target-specific options; see --help\n"
    );
    assert_eq!(printed(&["--print-sysroot"]), "\n");
    assert_eq!(
        printed(&["--sysroot", "/toolchain", "--print-sysroot"]),
        "/toolchain\n"
    );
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
        assert_eq!(
            bald_error::kind(&error),
            bald_error::ErrorKind::InvalidInvocation
        );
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
    assert_eq!(
        bald_error::kind(&error),
        bald_error::ErrorKind::InvalidInvocation
    );
    assert_eq!(bald_error::kind(&error).code(), "invalid-invocation");
}

#[test]
fn output_forms() {
    assert_eq!(
        p(&["-o", "x", "a.o"])
            .unwrap()
            .common
            .output
            .display()
            .to_string(),
        "x"
    );
    assert_eq!(
        p(&["--output", "x", "a.o"])
            .unwrap()
            .common
            .output
            .display()
            .to_string(),
        "x"
    );
    assert_eq!(
        p(&["-ox", "a.o"])
            .unwrap()
            .common
            .output
            .display()
            .to_string(),
        "x"
    ); // glued
}

#[test]
fn entry_forms() {
    assert_eq!(p(&["-e", "start", "a.o"]).unwrap().common.entry, "start");
    assert_eq!(p(&["-estart", "a.o"]).unwrap().common.entry, "start"); // glued
    assert_eq!(p(&["--entry=start", "a.o"]).unwrap().common.entry, "start");
    assert_eq!(p(&["a.o"]).unwrap().common.entry, "_start"); // default
}

#[test]
fn lib_and_libpath_forms() {
    let a = p(&["-L", "/x", "-L/y", "-l", "foo", "-lbar", "a.o"]).unwrap();
    assert_eq!(
        a.common
            .lib_dirs
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>(),
        vec!["/x", "/y"]
    );
    assert_eq!(paths(&a), vec!["L:foo", "L:bar", "F:a.o"]); // order preserved
}

#[test]
fn output_kind_flags() {
    assert_eq!(
        p(&["-shared", "a.o"]).unwrap().elf.output_kind,
        OutputKind::Shared
    );
    assert!(p(&["--dll", "a.o"]).unwrap().common.shared);
    assert_eq!(
        p(&["-pie", "a.o"]).unwrap().elf.output_kind,
        OutputKind::Pie
    );
    assert_eq!(
        p(&["-pie", "-no-pie", "a.o"]).unwrap().elf.output_kind,
        OutputKind::Executable
    ); // last wins
    assert!(p(&["-r", "-shared", "a.o"]).is_err());
    assert!(p(&["-r", "-pie", "a.o"]).is_err());
    assert!(p(&["-static", "a.o"]).unwrap().elf.linking.static_mode);
    assert!(p(&["-s", "a.o"]).unwrap().common.strip_all);
    assert!(p(&["--strip-all", "a.o"]).unwrap().common.strip_all);
    assert!(p(&["-S", "a.o"]).unwrap().common.strip_debug);
    assert!(!p(&["-S", "a.o"]).unwrap().common.strip_all); // -S keeps the symtab
    assert!(p(&["-x", "a.o"]).unwrap().common.discard_locals);
    assert!(p(&["a.o"]).unwrap().common.fork); // fork on by default
    assert!(!p(&["--no-fork", "a.o"]).unwrap().common.fork);
    assert!(p(&["--gc-sections", "a.o"]).unwrap().elf.layout.gc_sections);
    assert!(
        p(&["-ignore_optimization_hints", "a.o"])
            .unwrap()
            .macho
            .ignore_optimization_hints
    );
}

#[test]
fn thread_count_flags() {
    // Default: no request, the pool policy decides.
    assert_eq!(p(&["a.o"]).unwrap().common.threads, None);
    assert_eq!(p(&["--threads=8", "a.o"]).unwrap().common.threads, Some(8));
    assert_eq!(p(&["--no-threads", "a.o"]).unwrap().common.threads, Some(1));
    // Bare --threads is mold's "decide for me", not an error.
    assert_eq!(p(&["--threads", "a.o"]).unwrap().common.threads, None);
    // A build system passing these must never fail the link outright,
    // but a nonsense count is worth rejecting loudly.
    assert!(p(&["--threads=0", "a.o"]).is_err());
    assert!(p(&["--threads=x", "a.o"]).is_err());
}

#[test]
fn mold_symbol_policy_options() {
    let execstack = |args: &[&str]| p(args).unwrap().elf.layout.execstack;
    assert_eq!(execstack(&["-z", "execstack-if-needed", "a.o"]), None);
    assert_eq!(
        execstack(&["-z", "execstack-if-needed", "-z", "noexecstack", "a.o"]),
        None
    );
    assert_eq!(
        execstack(&["-z", "execstack", "-z", "execstack-if-needed", "a.o"]),
        Some(true)
    );
    let policy = |args: &[&str]| p(args).unwrap().elf.linking.z_flags.symbols;
    assert_eq!(policy(&["a.o"]).dynamic_undefined_weak, None);
    assert_eq!(
        policy(&["-z", "dynamic-undefined-weak", "a.o"]).dynamic_undefined_weak,
        Some(true)
    );
    assert_eq!(
        policy(&["-znodynamic-undefined-weak", "a.o"]).dynamic_undefined_weak,
        Some(false)
    );
    assert!(policy(&["-z", "start-stop-visibility=hidden", "a.o"]).start_stop_hidden);
    assert!(
        !policy(&[
            "-z",
            "start-stop-visibility=hidden",
            "-z",
            "start-stop-visibility=protected",
            "a.o"
        ])
        .start_stop_hidden
    );
    assert!(p(&["-z", "start-stop-visibility=default", "a.o"]).is_err());
    assert!(policy(&["--start-stop", "a.o"]).start_stop_all);
    assert!(
        p(&["--print-dependencies", "a.o"])
            .unwrap()
            .elf
            .diagnostics
            .print_dependencies
    );
}

#[test]
fn z_keywords_spaced_and_glued() {
    assert!(p(&["-z", "now", "a.o"]).unwrap().elf.layout.now);
    assert!(p(&["-znow", "a.o"]).unwrap().elf.layout.now); // glued form
    assert_eq!(
        p(&["-z", "noexecstack", "a.o"])
            .unwrap()
            .elf
            .layout
            .execstack,
        Some(false)
    );
    assert_eq!(
        p(&["-zexecstack", "a.o"]).unwrap().elf.layout.execstack,
        Some(true)
    );
    assert!(!p(&["-z", "norelro", "a.o"]).unwrap().elf.layout.relro);
    assert!(p(&["a.o"]).unwrap().elf.layout.relro); // relro on by default
    let a = p(&[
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
    ])
    .unwrap();
    assert!(a.elf.linking.no_undefined);
    assert!(a.common.allow_multiple_def);
    assert!(a.elf.layout.pack_relative_relocs);
    assert!(a.elf.layout.no_section_headers);
    assert!(a.common.strip_all);
    assert_eq!(a.elf.layout.max_page_size, Some(8192));
    assert_eq!(a.elf.linking.z_flags.stack_size, Some(16384));
    assert_ne!(a.elf.linking.z_flags.dt_flags_1 & bald_elf::DF_1_GROUP, 0);
    assert_ne!(a.elf.linking.z_flags.dt_flags_1 & DF_1_ORIGIN, 0);
    assert_ne!(a.elf.linking.z_flags.dt_flags & DF_ORIGIN, 0);
    // Unknown -z keywords are errors rather than silently ignored typos.
    assert!(p(&["-z", "somethingelse", "a.o"]).is_err());
}

#[test]
fn as_needed_is_positional() {
    // Only inputs *after* --as-needed carry the flag; --no-as-needed resets.
    let a = p(&["a.o", "--as-needed", "-lb", "--no-as-needed", "-lc"]).unwrap();
    assert_eq!(a.common.inputs.len(), 3);
    assert!(!a.common.inputs[0].as_needed); // a.o (before)
    assert!(a.common.inputs[1].as_needed); //  -lb (in region)
    assert!(!a.common.inputs[2].as_needed); // -lc (after reset)
}

#[test]
fn whole_archive_is_positional() {
    let a = p(&["--whole-archive", "x.a", "--no-whole-archive", "y.a"]).unwrap();
    assert!(a.common.inputs[0].whole_archive); // x.a bracketed
    assert!(!a.common.inputs[1].whole_archive); // y.a after --no-whole-archive
}

#[test]
fn bstatic_bdynamic_is_positional() {
    // How rustc brackets its static rlibs while leaving system libs dynamic.
    let a = p(&["-Bstatic", "-lfoo", "-Bdynamic", "-lc", "-ldl"]).unwrap();
    assert!(a.common.inputs[0].link_static); // -lfoo inside -Bstatic
    assert!(!a.common.inputs[1].link_static); // -lc after -Bdynamic
    assert!(!a.common.inputs[2].link_static); // -ldl still dynamic
    // -Bstatic is positional, NOT the global -static: a .so must still link.
    assert!(!a.elf.linking.static_mode);
    // -dn/-dy are the classic aliases.
    let b = p(&["-dn", "-lx", "-dy", "-ly"]).unwrap();
    assert!(b.common.inputs[0].link_static);
    assert!(!b.common.inputs[1].link_static);
    // -static remains the global mode and marks every -l static.
    let c = p(&["-static", "-lz"]).unwrap();
    assert!(c.elf.linking.static_mode);
}

#[test]
fn defsym_parsing() {
    assert_eq!(
        p(&["--defsym=a=0x10", "o.o"]).unwrap().elf.dynamic.defsyms,
        vec![("a".into(), 0x10)]
    );
    assert_eq!(
        p(&["--defsym", "b=42", "o.o"]).unwrap().elf.dynamic.defsyms,
        vec![("b".into(), 42)]
    );
    assert!(p(&["--defsym=bad", "o.o"]).is_err()); // no '='
    // A bare identifier RHS is a symbol alias, not an error.
    assert_eq!(
        p(&["--defsym=x=other_sym", "o.o"])
            .unwrap()
            .elf
            .dynamic
            .defsym_aliases,
        vec![("x".into(), "other_sym".into())]
    );
    // Arithmetic expressions are still unsupported.
    assert!(p(&["--defsym=x=other+4", "o.o"]).is_err());
}

#[test]
fn rpath_accumulates() {
    assert_eq!(
        p(&["-rpath", "/a", "-rpath=/b", "-R", "/c", "o.o"])
            .unwrap()
            .common
            .rpath,
        vec!["/a", "/b", "/c"]
    );
}

#[test]
fn wrap_and_export_and_muldefs() {
    assert_eq!(
        p(&["--wrap=malloc", "--wrap", "free", "o.o"])
            .unwrap()
            .elf
            .dynamic
            .wrap,
        vec!["malloc", "free"]
    );
    assert!(p(&["-E", "o.o"]).unwrap().elf.linking.export_dynamic);
    assert!(
        p(&["--export-dynamic", "o.o"])
            .unwrap()
            .elf
            .linking
            .export_dynamic
    );
    assert!(
        p(&["--allow-multiple-definition", "o.o"])
            .unwrap()
            .common
            .allow_multiple_def
    );
}

#[test]
fn soname_forms() {
    assert_eq!(
        p(&["-soname", "libx.so", "o.o"])
            .unwrap()
            .common
            .soname
            .as_deref(),
        Some("libx.so")
    );
    assert_eq!(
        p(&["-h", "libx.so", "o.o"])
            .unwrap()
            .common
            .soname
            .as_deref(),
        Some("libx.so")
    );
    assert_eq!(
        p(&["-hlibx.so", "o.o"]).unwrap().common.soname.as_deref(),
        Some("libx.so")
    ); // glued
    assert_eq!(
        p(&["-soname=libx.so", "o.o"])
            .unwrap()
            .common
            .soname
            .as_deref(),
        Some("libx.so")
    );
    // The glued `-h<soname>` rule must NOT swallow -hash-style=<style>
    // (the GCC driver passes the single-dash form): a shared library's
    // DT_SONAME would otherwise be corrupted to "ash-style=gnu".
    let gnu = p(&["-hash-style=gnu", "o.o"]).unwrap();
    assert_eq!(gnu.common.soname, None);
    assert_eq!(gnu.elf.layout.hash_style, HashStyle::Gnu);
    assert_eq!(
        p(&["--hash-style=sysv", "o.o"])
            .unwrap()
            .elf
            .layout
            .hash_style,
        HashStyle::Sysv
    );
    assert_eq!(
        p(&["--hash-style=both", "o.o"])
            .unwrap()
            .elf
            .layout
            .hash_style,
        HashStyle::Both
    );
    assert!(p(&["--hash-style=unknown", "o.o"]).is_err());
}

#[test]
fn emulation_and_unknown_flags() {
    assert!(p(&["-m", "elf_x86_64", "o.o"]).is_ok());
    assert!(p(&["-m", "i386pep", "o.o"]).is_ok());
    // The 32-bit target is real now; what it does not do (dynamic
    // linking) is refused later, where the link knows it is dynamic.
    assert!(p(&["-m", "elf_i386", "o.o"]).is_ok());
    assert!(p(&["-m", "elf32_x86_64", "o.o"]).is_err()); // x32, which bald has not
    assert!(p(&["--totally-unknown-flag", "o.o"]).is_err());
    // Cross-target emulations the GCC driver passes, in the joined `-m<emu>`
    // spelling it uses — aarch64 and riscv64 must be accepted, not just x86.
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
    assert!(p(&["-m", "elf64ppc", "o.o"]).is_err()); // big-endian ELFv1, which bald has not
    assert!(p(&["-mfoobar", "o.o"]).is_err()); // still rejects unknown targets
    assert!(p(&["-b", "elf32-i386", "o.o"]).is_ok());
    let bundle = p(&["-bundle", "o.o"]).unwrap();
    assert!(bundle.common.shared && bundle.macho.bundle);
    assert!(p(&["-demangle", "o.o"]).unwrap().macho.demangle);
    // Genuine invariants/tuning hints remain accepted no-ops.
    assert!(
        p(&[
            "-O2",
            "--nxcompat",
            "--no-warn-common",
            "--android-memtag-note",
            "-znoexecstack",
            "o.o"
        ])
        .is_ok()
    );
    // The common-symbol options are implemented, not refused.
    assert!(
        p(&["--warn-common", "o.o"])
            .unwrap()
            .elf
            .diagnostics
            .warn_common
    );
    assert_eq!(
        p(&["--sort-common", "o.o"])
            .unwrap()
            .elf
            .linking
            .sort_common,
        bald_args_elf::SortCommon::Descending
    );
    // Output- and diagnostic-changing requests bald lacks are explicit errors.
    assert!(p(&["--warn-backrefs", "o.o"]).is_err());
    assert!(p(&["-X", "-x", "--discard-locals", "--discard-all", "o.o"]).is_ok());
}

#[test]
fn formerly_silent_output_options_are_explicit() {
    assert_eq!(
        p(&["-dynamic-linker=/custom/ld.so", "o.o"])
            .unwrap()
            .elf
            .layout
            .dynamic_linker,
        "/custom/ld.so"
    );
    assert!(
        p(&["--no-dynamic-linker", "o.o"])
            .unwrap()
            .elf
            .layout
            .dynamic_linker
            .is_empty()
    );
    assert!(p(&["--enable-new-dtags", "o.o"]).is_ok());
    assert!(
        p(&["--disable-new-dtags", "o.o"])
            .unwrap()
            .elf
            .dynamic
            .legacy_rpath
    );
    assert!(p(&["--sort-section=name", "o.o"]).is_err());
    assert_eq!(
        p(&["--rpath-link=/tmp", "o.o"])
            .unwrap()
            .elf
            .dynamic
            .rpath_link,
        ["/tmp"]
    );
    assert!(p(&["--compress-debug-sections=zlib-gnu", "o.o"]).is_err());
    let restored = p(&[
        "--as-needed",
        "--push-state",
        "--no-as-needed",
        "--whole-archive",
        "inner.a",
        "--pop-state",
        "outer.so",
    ])
    .unwrap();
    assert!(!restored.common.inputs[0].as_needed);
    assert!(restored.common.inputs[0].whole_archive);
    assert!(restored.common.inputs[1].as_needed);
    assert!(!restored.common.inputs[1].whole_archive);
    assert!(p(&["--push-state", "o.o"]).is_err());
    assert!(p(&["--pop-state", "o.o"]).is_err());
    let fixed = p(&["--fix-cortex-a53-843419", "--fix-cortex-a53-835769", "o.o"]).unwrap();
    assert!(fixed.elf.optimization.fix_cortex_a53_843419);
    assert!(fixed.elf.optimization.fix_cortex_a53_835769);
    let unfixed = p(&[
        "--fix-cortex-a53-843419",
        "--no-fix-cortex-a53-843419",
        "--no-fix-cortex-a53-835769",
        "o.o",
    ])
    .unwrap();
    assert!(!unfixed.elf.optimization.fix_cortex_a53_843419);
    assert!(!unfixed.elf.optimization.fix_cortex_a53_835769);
}

#[test]
fn version_script_missing_file_errors() {
    assert!(p(&["--version-script=/no/such/file", "o.o"]).is_err());
}

#[test]
fn subsystem_forms() {
    assert_eq!(
        p(&["--subsystem", "windows", "o.o"])
            .unwrap()
            .pe
            .subsystem
            .as_deref(),
        Some("windows")
    );
    assert_eq!(
        p(&["--subsystem=console", "o.o"])
            .unwrap()
            .pe
            .subsystem
            .as_deref(),
        Some("console")
    );
    assert_eq!(p(&["o.o"]).unwrap().pe.subsystem, None);
}

#[test]
fn pe_optional_header_controls() {
    let a = p(&[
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
    ])
    .unwrap();
    assert_eq!((a.pe.stack_reserve, a.pe.stack_commit), (0x300000, 0x8000));
    assert_eq!((a.pe.heap_reserve, a.pe.heap_commit), (0x400000, 0x9000));
    assert_eq!((a.pe.file_alignment, a.pe.section_alignment), (1024, 8192));
    assert_eq!(a.pe.os_version, (10, 2));
    assert_eq!(a.pe.image_version, (3, 4));
    assert_eq!(a.pe.subsystem_version, (7, 5));
    assert_eq!(a.pe.subsystem.as_deref(), Some("windows"));
    assert!(p(&["--stack=4096,8192", "o.o"]).is_err());
    assert!(p(&["--file-alignment=768", "o.o"]).is_err());
    assert_eq!(
        p(&["--pdb=app.pdb", "o.o"]).unwrap().pe.pdb.as_deref(),
        Some(std::path::Path::new("app.pdb"))
    );
    let pe = p(&[
        "--out-implib=app.lib",
        "--output-def",
        "app.def",
        "--export-all-symbols",
        "--disable-large-address-aware",
        "o.o",
    ])
    .unwrap();
    assert_eq!(
        pe.pe.out_implib.as_deref(),
        Some(std::path::Path::new("app.lib"))
    );
    assert_eq!(
        pe.pe.output_def.as_deref(),
        Some(std::path::Path::new("app.def"))
    );
    assert!(pe.pe.export_all_symbols);
    assert!(!pe.pe.large_address_aware);
}

#[test]
fn pe_explicit_exports_preserve_absolute_input_paths() {
    let args = p(&[
        "/ExPoRt:public=internal,@7,DATA",
        "--export",
        "forwarded=KERNEL32.GetCurrentProcessId",
        "--export=plain",
        "/DeF:/tmp/exports.txt",
        "/tmp/input.obj",
    ])
    .unwrap();
    assert_eq!(
        args.pe.exports,
        [
            "public=internal,@7,DATA",
            "forwarded=KERNEL32.GetCurrentProcessId",
            "plain",
        ]
    );
    assert_eq!(paths(&args), ["F:/tmp/exports.txt", "F:/tmp/input.obj"]);
    assert_eq!(args.pe.definitions, [PathBuf::from("/tmp/exports.txt")]);
    assert!(p(&["/EXPORT:", "o.obj"]).is_err());
    assert!(p(&["/DEF:", "o.obj"]).is_err());
    assert!(p(&["--export=", "o.obj"]).is_err());
}

#[test]
fn platform_version_is_parsed_and_validated() {
    assert_eq!(
        p(&[
            "-platform_version",
            "ios-simulator",
            "17.2",
            "18.1.3",
            "o.o"
        ])
        .unwrap()
        .macho
        .platform_version,
        (7, (17 << 16) | (2 << 8), (18 << 16) | (1 << 8) | 3)
    );
    assert!(p(&["-platform_version", "plan9", "1", "1", "o.o"]).is_err());
    assert!(p(&["-platform_version", "macos", "14.256", "15", "o.o"]).is_err());
}

#[test]
fn sysroot_expands_marked_library_paths_independent_of_option_order() {
    let args = p(&[
        "-L=/usr/lib",
        "-L$SYSROOT/lib64",
        "-L${SYSROOT}/opt/lib",
        "-L/not/sysrooted",
        "--sysroot=/sdk",
        "o.o",
    ])
    .unwrap();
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
    assert_eq!(
        p(&["-L=/host/lib", "o.o"]).unwrap().common.lib_dirs,
        vec![PathBuf::from("/host/lib")]
    );
}

#[test]
fn pe_opt_ref_icf_are_case_insensitive_and_last_option_wins() {
    assert!(
        p(&["/oPt:ReF,NoIcF", "a.obj"])
            .unwrap()
            .elf
            .layout
            .gc_sections
    );
    assert!(
        !p(&["--gc-sections", "-opt:noref", "a.obj"])
            .unwrap()
            .elf
            .layout
            .gc_sections
    );
    assert_eq!(
        p(&["/OPT:REF,ICF", "a.obj"]).unwrap().common.icf,
        bald_args_common::IcfArg::All
    );
    assert_eq!(
        p(&["/OPT:ICF,NOICF", "a.obj"]).unwrap().common.icf,
        bald_args_common::IcfArg::None
    );
    assert_eq!(
        p(&["/PROFILE", "/oPt:IcF,SaFeIcF", "a.obj"])
            .unwrap()
            .common
            .icf,
        bald_args_common::IcfArg::Safe
    );
    assert_eq!(
        p(&["/OPT:SAFEICF", "--icf=none", "a.obj"])
            .unwrap()
            .common
            .icf,
        bald_args_common::IcfArg::None
    );
    assert!(p(&["/OPT:", "a.obj"]).is_err());
    assert!(p(&["/OPT:unknown", "a.obj"]).is_err());
}

#[test]
fn llvm_backend_options_preserve_arguments_and_validate_optimization_levels() {
    let args = p(&[
        "-mllvm",
        "-inline-threshold=0",
        "--lto-O0",
        "--lto-O=3",
        "/mllvm:-lto-freestanding",
        "a.obj",
    ])
    .unwrap();
    assert_eq!(
        args.common.llvm_options,
        ["-inline-threshold=0", "-O3", "-lto-freestanding"]
    );
    for option in ["--lto-O4", "--lto-O-1", "--lto-O=", "/mllvm:"] {
        assert!(p(&[option, "a.obj"]).is_err(), "{option}");
    }
    assert!(p(&["-mllvm"]).is_err());
}

#[test]
fn native_pe_options_preserve_explicit_optimization_and_version_choices() {
    for flags in [
        [
            "/PROFILE",
            "/OPT:NOREF,ICF",
            "/SUBSYSTEM:CONSOLE,10.0",
            "/OSVERSION:6.1",
        ],
        [
            "/OSVERSION:6.1",
            "/SUBSYSTEM:CONSOLE,10.0",
            "/OPT:NOREF,ICF",
            "/PROFILE",
        ],
    ] {
        let flags = [flags[0], flags[1], flags[2], flags[3], "input.obj"];
        let args = p(&flags).unwrap();
        assert!(!args.elf.layout.gc_sections);
        assert_eq!(args.common.icf, bald_args_common::IcfArg::All);
        assert_eq!(args.pe.os_version, (6, 1));
        assert_eq!(args.pe.subsystem_version, (10, 0));
    }
    let args = p(&[
        "/pRoFiLe",
        "/sUbSyStEm:CoNsOlE,10.0",
        "/DEBUG:GHASH",
        "-out:app.exe",
        "input.obj",
    ])
    .unwrap();
    assert!(args.elf.layout.gc_sections);
    assert_eq!(args.common.icf, bald_args_common::IcfArg::None);
    assert_eq!(args.pe.os_version, (10, 0));
    assert_eq!(args.pe.pdb, Some("app.pdb".into()));
    assert_eq!(
        paths(&p(&["/tmp/input.obj"]).unwrap()),
        ["F:/tmp/input.obj"]
    );
}

#[test]
fn native_pe_cmake_image_options() {
    let flags = ["/SAFESEH:NO", "/IGNORE:4049,4099,4217,4221", "a.obj"];
    assert_eq!(paths(&p(&flags).unwrap()), ["F:a.obj"]);
    assert!(p(&["/SAFESEH", "a.obj"]).is_err());
    assert!(p(&["/IGNORE:9999", "a.obj"]).is_err());
    assert_eq!(
        p(&["/VERSION:7.42", "a.obj"]).unwrap().pe.image_version,
        (7, 42)
    );
    assert!(p(&["/VERSION:65536.0", "a.obj"]).is_err());
    for (flag, id) in [
        ("/MANIFEST:EMBED,ID=1", 1),
        ("/manifest:embed,id=65535", 65535),
    ] {
        let flags = [flag, "a.obj"];
        let args = p(&flags).unwrap();
        assert!(args.pe.manifest_embed);
        assert_eq!(args.pe.manifest_id, Some(id));
    }
    let args = p(&["/MANIFEST:EMBED,ID=42", "/MANIFEST:EMBED", "a.obj"]).unwrap();
    assert_eq!(args.pe.manifest_id, None);
    for flag in [
        "/MANIFEST:EMBED,ID=65536",
        "/MANIFEST:EMBED,ID=-1",
        "/MANIFEST:EMBED,ID=",
        "/MANIFEST:EMBED,ID=1,ID=2",
    ] {
        assert!(p(&[flag, "a.obj"]).is_err());
    }
}

#[test]
fn native_pe_incremental_accepts_standard_controls_and_last_option_wins() {
    assert!(!p(&["input.obj"]).unwrap().elf.linking.incremental);
    for flag in ["/INCREMENTAL", "/INCREMENTAL:YES", "/incremental:yes"] {
        assert!(p(&[flag, "input.obj"]).unwrap().elf.linking.incremental);
        assert!(
            !p(&[flag, "/INCREMENTAL:NO", "input.obj"])
                .unwrap()
                .elf
                .linking
                .incremental
        );
        assert!(
            p(&["/INCREMENTAL:NO", flag, "input.obj"])
                .unwrap()
                .elf
                .linking
                .incremental
        );
    }
}

#[test]
fn native_pe_rejects_invalid_values_and_unimplemented_modes() {
    for flag in [
        "/OUT:",
        "/PDBPAGESIZE:0",
        "/PDBPAGESIZE:3000",
        "/TIMESTAMP:4294967296",
        "/MACHINE:X86",
        "/SUBSYSTEM:CONSOLE,65536.0",
        "/DEBUG:FASTLINK",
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
    let args = p(&[
        "-cache_path_lto",
        "old",
        "-cache_path_lto",
        "new",
        "input.o",
    ])
    .unwrap();
    assert_eq!(
        args.macho.lto_cache.as_deref(),
        Some(std::path::Path::new("new"))
    );
    let args = p(&["--lto-cache-dir", "old", "--lto-cache-dir=new", "input.obj"]).unwrap();
    assert_eq!(
        args.pe.lto_cache.as_deref(),
        Some(std::path::Path::new("new"))
    );
    for flag in ["-cache_path_lto", "--lto-cache-dir"] {
        assert!(p(&[flag]).is_err());
    }
}

#[test]
fn guard_modes_accumulate_and_can_be_disabled() {
    let args = p(&["/GUARD:CF,EHCONT", "input.obj"]).unwrap();
    assert!(args.pe.guard_cf && args.pe.guard_longjmp && args.pe.guard_ehcont);
    let args = p(&["/GUARD:EHCONT", "input.obj"]).unwrap();
    assert!(args.pe.guard_cf && args.pe.guard_ehcont && !args.pe.guard_longjmp);
    let args = p(&["/GUARD:CF,EHCONT", "/GUARD:NOEHCONT,NOLONGJMP", "input.obj"]).unwrap();
    assert!(args.pe.guard_cf && !args.pe.guard_longjmp && !args.pe.guard_ehcont);
    let args = p(&["/GUARD:CF,EHCONT", "/GUARD:NO", "input.obj"]).unwrap();
    assert!(!args.pe.guard_cf && !args.pe.guard_longjmp && !args.pe.guard_ehcont);
}

#[test]
fn elf_mllvm_aliases_preserve_plugin_option_order() {
    let args = p(&[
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
    ])
    .unwrap();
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
    for options in [
        vec!["-mllvm"],
        vec!["--mllvm"],
        vec!["-mllvm="],
        vec!["--mllvm="],
        vec!["-mllvm", "bad\0option"],
    ] {
        assert!(p(&options).is_err(), "{options:?}");
    }
}

#[test]
fn layout_control_options_parse_in_every_spelling() {
    use bald_layout_control::{OrderToken, SectionGroup, SeparateCode};
    let control = |args: &[&str]| p(args).unwrap().elf.layout.control;
    // GNU ld's segment addresses, which `-T<script>` used to swallow.
    for args in [
        &["-Trodata-segment=0x800000", "a.o"][..],
        &["-Trodata-segment", "0x800000", "a.o"],
        &["--Trodata-segment=0x800000", "a.o"],
    ] {
        assert_eq!(control(args).rodata_segment, Some(0x800000), "{args:?}");
        assert!(p(args).unwrap().elf.script.script_sections.is_none());
    }
    assert_eq!(
        control(&["-Tldata-segment=0x10000000", "a.o"]).ldata_segment,
        Some(0x1000_0000)
    );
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
        !control(&[
            "-z",
            "keep-text-section-prefix",
            "-znokeep-text-section-prefix",
            "a.o"
        ])
        .keep_text_section_prefix
    );
    for args in [
        &["--section-order=TEXT =0x1000 BSS", "a.o"][..],
        &["--section-order", "TEXT =0x1000 BSS", "a.o"],
        &["-section-order=TEXT =0x1000 BSS", "a.o"],
    ] {
        assert_eq!(
            control(args).section_order,
            vec![
                OrderToken::Group(SectionGroup::Text),
                OrderToken::Addr(0x1000),
                OrderToken::Group(SectionGroup::Bss),
            ],
            "{args:?}"
        );
    }
    let aligned = control(&[
        "--section-align=.data=64",
        "--section-align",
        ".data=0x100",
        "a.o",
    ]);
    assert_eq!(aligned.section_align(b".data"), Some(0x100));
    assert_eq!(
        control(&["--physical-image-base=0x8000000", "a.o"]).physical_image_base,
        Some(0x800_0000)
    );
    assert_eq!(control(&["--filler", "cc", "a.o"]).filler, Some(0xcc));
    assert!(p(&["--section-align=.data=3", "a.o"]).is_err());
    assert!(p(&["--filler=0x100", "a.o"]).is_err());
    // --section-order turns RELRO off, unless -z relro/norelro was said.
    assert!(
        !p(&["--section-order=TEXT", "a.o"])
            .unwrap()
            .elf
            .layout
            .relro
    );
    assert!(
        p(&["-z", "relro", "--section-order=TEXT", "a.o"])
            .unwrap()
            .elf
            .layout
            .relro
    );
}
