//! PE COMDAT reachability and its interaction with debug/import metadata.
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, assert_windows_exit, bald, bald_as_lld_link, bald_msvc, has, lld_link, readobj, reference_mingw_ld, run,
    run_err, stderr, tools,
};
use std::{fs, path::Path, process::Command};

fn link(t: &P, output: &str, objects: &[&Path], flags: &[&str]) {
    run(bald("mainCRTStartup", &t.path(output)).args(flags).args(objects));
}

fn pdb_symbols(pdb: &Path) -> String {
    run(Command::new("llvm-pdbutil").args(["dump", "-publics", "-globals", "-symbols"]).arg(pdb))
}

fn assert_only_live_function(dump: &str) {
    assert!(dump.contains("live_function"));
    assert!(!dump.contains("unused_function"), "{dump}");
    assert!(!dump.contains("unused_blob"), "{dump}");
}

#[test]
fn gnu_default_keep_roots_unwind_while_lld_and_replacement_scripts_collect_dead_code() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE/PDB tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc_flags("x86_64-pc-windows-msvc", "gc.c", r"
volatile unsigned char unused_blob[65536] = {171};
__declspec(noinline) int unused_function(int n) { volatile int frame[4]; frame[0]=n; return frame[0]+unused_blob[n&65535]; }
__declspec(noinline) int live_function(int n) { volatile int frame[4]; frame[0]=n; return frame[0]+1; }
int mainCRTStartup(void) { return live_function(41); }
", &["-O0", "-ffunction-sections", "-fdata-sections", "-g", "-gcodeview"]);
    link(&t, "all.exe", &[&obj], &["--no-gc-sections"]);
    let pdb = t.path("gc.pdb");
    link(&t, "gc.exe", &[&obj], &["--gc-sections", "--pdb", pdb.to_str().unwrap()]);
    // GNU ld 2.44's built-in KEEP(*(.pdata*)) roots the unwind records,
    // their functions, and the functions' data references. Keeping only the
    // records produces a zero-address entry for the collected function.
    let dump = pdb_symbols(&pdb);
    for name in ["unused_function", "unused_blob", "live_function"] {
        assert!(dump.contains(name), "{dump}");
    }
    let starts = |path: &Path| -> Vec<u64> {
        readobj(&["--unwind"], path)
            .lines()
            .filter_map(|line| {
                let line = line.trim().strip_prefix("StartAddress: ")?;
                let (_, hex) = line.rsplit_once("(0x")?;
                Some(u64::from_str_radix(hex.trim_end_matches(')'), 16).unwrap())
            })
            .collect()
    };
    let kept = starts(&t.path("gc.exe"));
    assert_eq!(kept.len(), 3);
    assert!(kept.iter().all(|&address| address >= 0x1_4000_1000));
    assert!(kept.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(kept, starts(&t.path("all.exe")));
    let lld_pdb = t.path("lld-gc.pdb");
    run(bald_msvc("mainCRTStartup", &t.path("bald-lld.exe"))
        .args(["/opt:ref,noicf", "/debug:full"])
        .arg(format!("/pdb:{}", lld_pdb.display()))
        .arg(&obj));
    assert_only_live_function(&pdb_symbols(&lld_pdb));
    assert!(
        fs::metadata(t.path("all.exe")).unwrap().len() > fs::metadata(t.path("bald-lld.exe")).unwrap().len() + 60_000
    );
    run(lld_link("mainCRTStartup", &t.path("lld.exe")).args(["/opt:ref", "/opt:noicf"]).arg(&obj));
    assert_eq!(starts(&t.path("bald-lld.exe")).len(), 2);
    assert_eq!(starts(&t.path("bald-lld.exe")).len(), starts(&t.path("lld.exe")).len());
    // A replacement script supplies no KEEP: code/data collection remains
    // enabled. GNU 2.44 also leaves the removed function's unwind address 0
    // with this script; that is distinct from the default KEEP policy.
    let script = t.path("replacement.ld");
    fs::write(&script, "SECTIONS { . = 0x140001000; .text : { *(.text*) } .data : { *(.data*) } .rdata : { *(.rdata*) } .pdata : { *(.pdata*) } .xdata : { *(.xdata*) } .bss : { *(.bss*) } }").unwrap();
    let replacement_pdb = t.path("replacement.pdb");
    run(bald("mainCRTStartup", &t.path("replacement.exe"))
        .args(["--gc-sections", "--pdb"])
        .arg(&replacement_pdb)
        .arg("-T")
        .arg(&script)
        .arg(&obj));
    assert_only_live_function(&pdb_symbols(&replacement_pdb));
    if let Some(reference) = reference_mingw_ld() {
        run(Command::new(&reference)
            .args(["--gc-sections", "-e", "mainCRTStartup", "-o"])
            .arg(t.path("gnu.exe"))
            .arg(&obj));
        assert_eq!(starts(&t.path("gnu.exe")).len(), kept.len());
        assert!(starts(&t.path("gnu.exe")).iter().all(|&address| address >= 0x1_4000_1000));
        run(Command::new(&reference)
            .args(["--gc-sections", "-e", "mainCRTStartup", "-o"])
            .arg(t.path("gnu-replacement.exe"))
            .arg("-T")
            .arg(&script)
            .arg(&obj));
        assert_eq!(starts(&t.path("replacement.exe")).len(), starts(&t.path("gnu-replacement.exe")).len());
    }
    if cfg!(windows) && Command::new("cl").arg("/?").output().is_ok() {
        let msvc = t.path("msvc.obj");
        run(Command::new("cl")
            .args(["/nologo", "/c", "/Od", "/Z7", "/Zl", "/GS-", "/Gy", "/Gw"])
            .arg(format!("/Fo{}", msvc.display()))
            .arg(t.path("gc.c")));
        let pdb = t.path("msvc.pdb");
        run(bald_msvc("mainCRTStartup", &t.path("msvc.exe"))
            .args(["/opt:ref,noicf", "/debug:full"])
            .arg(format!("/pdb:{}", pdb.display()))
            .arg(&msvc));
        assert_only_live_function(&pdb_symbols(&pdb));
        assert_windows_exit(&t.path("msvc.exe"), 42);
    }
    assert_windows_exit(&t.path("gc.exe"), 42);
}

#[test]
fn gc_preserves_forced_exported_and_alias_targets() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "roots.c",
        r#"
#pragma comment(linker, "/include:forced")
#pragma comment(linker, "/alternatename:missing=fallback")
__declspec(noinline) int forced(void) { return 11; }
__declspec(dllexport) int exported(void) { return 12; }
int aliased_export(void) { return 13; }
__declspec(noinline) int fallback(void) { return 42; }
int missing(void);
int mainCRTStartup(void) { return missing(); }
"#,
        &["-O0", "-ffunction-sections", "-g", "-gcodeview"],
    );
    let pdb = t.path("roots.pdb");
    run(bald_test_support_pe::pe::bald_msvc("mainCRTStartup", &t.path("roots.exe"))
        .args(["/opt:ref", "/export:renamed=aliased_export", "/debug:full"])
        .arg(format!("/pdb:{}", pdb.display()))
        .arg(&obj));
    let dump = run(Command::new("llvm-pdbutil").args(["dump", "-publics"]).arg(pdb));
    for name in ["forced", "exported", "aliased_export", "fallback"] {
        assert!(dump.contains(name), "missing {name}: {dump}");
    }
    assert_windows_exit(&t.path("roots.exe"), 42);
}

#[test]
fn gc_does_not_follow_relocations_in_dead_functions() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let source = r"
int unavailable(void);
int unused_function(void) { return unavailable(); }
int mainCRTStartup(void) { return 42; }
";
    let obj = t.cc_flags("x86_64-pc-windows-msvc", "dead.c", source, &["-O0", "-ffunction-sections"]);
    let no_unwind = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "dead-no-unwind.c",
        source,
        &["-O0", "-ffunction-sections", "-fno-asynchronous-unwind-tables"],
    );
    link(&t, "dead.exe", &[&no_unwind], &["--gc-sections"]);
    // GNU's default KEEP(.pdata*) roots this compiler-generated function,
    // so its unavailable dependency is live even with --gc-sections.
    let error = run_err(bald("mainCRTStartup", &t.path("gnu-gc.exe")).arg("--gc-sections").arg(&obj));
    assert!(error.contains("unavailable"));
    if let Some(reference) = reference_mingw_ld() {
        let error = run_err(
            Command::new(&reference)
                .args(["--gc-sections", "-e", "mainCRTStartup", "-o"])
                .arg(t.path("gnu.exe"))
                .arg(&obj),
        );
        assert!(error.contains("unavailable"));
        run(Command::new(&reference)
            .args(["--gc-sections", "-e", "mainCRTStartup", "-o"])
            .arg(t.path("gnu-no-unwind.exe"))
            .arg(&no_unwind));
    }
    let error = run_err(bald("mainCRTStartup", &t.path("all.exe")).arg("--no-gc-sections").arg(&no_unwind));
    assert!(error.contains("unavailable"));
}

#[test]
fn gc_keeps_strong_comdat_data_that_overrides_an_earlier_common() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let common = t.cc_flags("x86_64-pc-windows-msvc", "common.c", "int shared;", &["-fcommon"]);
    let strong = t.cc_flags("x86_64-pc-windows-msvc", "strong.c", "int shared = 42;", &["-fdata-sections"]);
    let entry = t.cc("entry.c", "extern int shared; int mainCRTStartup(void) { return shared; }");
    link(&t, "common.exe", &[&common, &strong, &entry], &["/OPT:REF"]);
    let sections = readobj(&["--sections"], &t.path("common.exe"));
    assert!(sections.contains("Name: .data"), "strong definition was replaced by an uninitialized common: {sections}");
    assert_windows_exit(&t.path("common.exe"), 42);
}

#[test]
fn associative_debug_relocations_do_not_keep_data_alive() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc(
        "debug-root.s",
        r#"
.section .text$entry,"xr",discard,mainCRTStartup
.globl mainCRTStartup
mainCRTStartup:
movl $42, %eax
retq
.section .data$dead,"dw",discard,debug_only
.globl debug_only
debug_only:
.long 171
.space 65532
.section .debug$S,"dr",associative,mainCRTStartup
.long 4
.long 0xf1
.long 16
.short 14
.short 0x110d
.long 0x74
.secrel32 debug_only
.secidx debug_only
.asciz "x"
"#,
    );
    link(&t, "debug-root.exe", &[&obj], &["--gc-sections"]);
    assert!(fs::metadata(t.path("debug-root.exe")).unwrap().len() < 10_000);
}

/// A COMDAT that collides with a regular definition is a duplicate even when
/// /OPT:REF would collect it, in either input order, as lld-link resolves
/// symbols before collecting sections.
#[test]
fn collected_comdat_still_duplicates_a_regular_definition() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let comdat = t.cc(
        "comdat.c",
        "__declspec(selectany) int value = 1;\n\
         int value_of(void);\nint mainCRTStartup(void) { return value_of(); }\n",
    );
    let regular = t.cc("regular.c", "int value = 2;\nint value_of(void) { return value; }\n");
    for objects in [[&regular, &comdat], [&comdat, &regular]] {
        for gc in ["--gc-sections", "--no-gc-sections"] {
            let error = run_err(bald("mainCRTStartup", &t.path("dup.exe")).arg(gc).args(objects));
            assert!(error.contains("duplicate symbol `value`"), "{gc}: {error}");
        }
        run_err(lld_link("mainCRTStartup", &t.path("lld.exe")).arg("/opt:ref").args(objects));
    }
}

/// lld-link resolves symbols before /OPT:REF collects anything, so a
/// symbol only a collected COMDAT refers to must still be defined (here, or
/// by another collected COMDAT); `/FORCE:UNRESOLVED` makes it a warning.
#[test]
fn collected_comdat_references_must_resolve() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let missing = t.cc(
        "missing.c",
        "extern int missing(void);\n\
         __declspec(selectany) int (*ptr)(void) = missing;\n\
         int mainCRTStartup(void) { return 0; }\n",
    );
    let between = t.cc(
        "between.c",
        "__declspec(selectany) int value = 1;\n\
         __declspec(selectany) int *ref = &value;\n\
         int mainCRTStartup(void) { return 0; }\n",
    );
    let link = |object: &Path, flags: &[&str]| {
        bald_as_lld_link(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/out:{}", t.path("c.exe").display()))
            .args(flags)
            .arg(object)
            .output()
            .unwrap()
    };
    let output = link(&missing, &[]);
    assert!(!output.status.success(), "an undefined reference linked");
    assert!(stderr(&output).contains("undefined symbol `missing`"));
    let output = link(&missing, &["/force:unresolved"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains("warning: undefined symbol `missing`"));
    let output = link(&between, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
}

/// What a collected COMDAT refers to resolves as a live reference would:
/// through an import library's function (which then gets no import entry)
/// and through the symbols lld-link defines only once it has laid out the
/// load configuration's tables.
#[test]
fn collected_comdat_references_resolve_through_imports_and_linker_symbols() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let Some(library) = t.import_lib("foo2", &["fooget2"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let imported = t.cc(
        "imported.c",
        "int fooget2(void);\n\
         __declspec(selectany) void *p2 = (void *)&fooget2;\n\
         int mainCRTStartup(void) { return 0; }\n",
    );
    let synthesized = t.cc(
        "synthesized.c",
        "extern char __guard_flags, __guard_fids_table, __guard_fids_count,\n\
         __guard_iat_count, __guard_longjmp_table, __guard_eh_cont_table,\n\
         __enclave_config;\n\
         __declspec(selectany) void *p[] = {&__guard_flags, &__guard_fids_table,\n\
         &__guard_fids_count, &__guard_iat_count, &__guard_longjmp_table,\n\
         &__guard_eh_cont_table, &__enclave_config};\n\
         int mainCRTStartup(void) { return 0; }\n",
    );
    for inputs in [vec![&imported, &library], vec![&synthesized]] {
        let mut commands = vec![bald_as_lld_link(t.dir.path())];
        commands.push(reference_lld(Flavor::LldLink));
        for mut command in commands {
            let output = command
                .args(["/entry:mainCRTStartup", "/subsystem:console"])
                .args(["/nodefaultlib", "/opt:ref"])
                .arg(format!("/out:{}", t.path("c.exe").display()))
                .args(&inputs)
                .output()
                .unwrap();
            assert!(output.status.success(), "{command:?}: {}", stderr(&output));
            assert_windows_exit(&t.path("c.exe"), 0);
        }
    }
}

/// A name only a collected COMDAT refers to also resolves, as in lld-link's
/// symbol table, through a weak external's default, an `/ALTERNATENAME` or
/// `__imp_X` (a local import) to a definition /OPT:REF itself collected.
/// rustc's MSVC links rely on it (compiler_builtins' `__udivti3`, ...).
#[test]
fn collected_comdat_references_resolve_to_collected_definitions() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let triple = "x86_64-pc-windows-msvc";
    let dead = |call: &str| {
        format!(
            ".section .text,\"xr\",one_only,start\n.globl start\nstart: ret\n\
             .section .text,\"xr\",one_only,deadfn\n.globl deadfn\ndeadfn: {call}\nret\n"
        )
    };
    let weak_user = t.assemble("wu.s", triple, &dead("call wfun"));
    let weak = t.assemble(
        "wd.s",
        triple,
        ".section .text,\"xr\",one_only,.weak.wfun.default\n\
         .globl .weak.wfun.default\n.weak.wfun.default: ret\n\
         .weak wfun\nwfun = .weak.wfun.default\n",
    );
    let alternate = t.assemble(
        "an.s",
        triple,
        &(dead("call aname")
            + ".section .text,\"xr\",one_only,realimpl\n.globl realimpl\nrealimpl: ret\n\
               .section .drectve,\"yn\"\n.ascii \" /alternatename:aname=realimpl\"\n"),
    );
    let local_import = t.assemble(
        "im.s",
        triple,
        &(dead("call *__imp_foo(%rip)") + ".section .text,\"xr\",one_only,foo\n.globl foo\nfoo: ret\n"),
    );
    for inputs in [vec![&weak_user, &weak], vec![&alternate], vec![&local_import]] {
        let output = bald_as_lld_link(t.dir.path())
            .args(["/entry:start", "/subsystem:console", "/opt:ref"])
            .arg(format!("/out:{}", t.path("c.exe").display()))
            .args(&inputs)
            .output()
            .unwrap();
        assert!(output.status.success(), "{inputs:?}: {}", stderr(&output));
    }
}
