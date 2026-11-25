#![cfg(target_os = "linux")]
use crate::support::Case;
use bald_test_support_base::elf_tools::available;

/// LLD 23 handles `--undefined-glob` after reading every input: it snapshots
/// the matching symbols in symbol-table insertion order and then extracts each
/// lazy one. `libL0.a` is read first (lazy `m_a01`), then `libL1.a` (lazy
/// `m_a10`, `m_a13`), so the snapshot is `m_a01, m_a10, m_a13`. Extracting
/// `a01.o` adds only a *weak* undefined `m_a13`, which neither re-inserts the
/// existing lazy symbol nor extracts its member, so `a10.o` is extracted before
/// `a13.o` and the constructors run `ctor a10`, `ctor a13`. The same with two
/// globs (`m_a01`, `m_a1*`), with `--gc-sections`, and for bitcode members.
#[test]
fn lld_undefined_glob_weak_reference_from_extracted_member_keeps_insertion_order() {
    if !available("clang") || !available("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let t = Case::new();
    for member in ["a10", "a13"] {
        t.cc(
            member,
            &format!(
                "#include <stdio.h>\nlong m_{member}(void) {{ return 1; }}\n\
                 __attribute__((constructor)) static void c(void) {{ puts(\"ctor {member}\"); }}\n"
            ),
            &[],
        );
    }
    t.cc(
        "a01",
        "extern long m_a13(void) __attribute__((weak));\nlong m_a01(void) { return m_a13 ? m_a13() : 0; }\n",
        &[],
    );
    t.cc("a01s", "extern long m_a13(void);\nlong m_a01(void) { return m_a13(); }\n", &[]);
    t.cc("main", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n", &[]);
    t.ar("libL1.a", &["a10.o", "a13.o"]);
    t.ar("libS0.a", &["a01s.o"]);
    t.ar("libL0.a", &["a01.o"]);
    let (reference, bald) = t.both_with(&["main.o", "libS0.a", "libL1.a", "-Wl,--undefined-glob=m_a*"], Case::run_ok);
    assert_eq!(reference, "ctor a13\nctor a10\nmain\n", "a strong reference extracts a13.o at once");
    assert_eq!(bald, reference, "with a strong reference bald already matches LLD");
    let (reference, bald) = t.both_with(&["main.o", "libL0.a", "libL1.a", "-Wl,--undefined-glob=m_a*"], Case::run_ok);
    assert_eq!(reference, "ctor a10\nctor a13\nmain\n", "LLD 23 keeps the glob snapshot's insertion order");
    assert_eq!(bald, reference, "a weak reference from a glob-extracted member must not move m_a13 earlier");
}

/// LLD 23 runs `handleUndefinedGlob` first and only then
/// `addScriptReferencedSymbolsToSymTable`, which adds the names that `--defsym`
/// and script assignment expressions read. So the glob extracts `a02.o` and
/// then `a03.o` (whose call to `m_b01` extracts `libB.a(b01.o)`), and the
/// expression read `alt_a03` is already defined: constructors run `ctor a02`,
/// `ctor b01`. The same for a `--start-lib` `b01.o`; `PROVIDE` and `EXTERN`
/// already match LLD.
#[test]
fn lld_expression_reads_extract_after_undefined_glob() {
    if !available("clang") || !available("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let t = Case::new();
    for member in ["a02", "b01"] {
        t.cc(
            member,
            &format!(
                "#include <stdio.h>\nlong m_{member}(void) {{ return 1; }}\n\
                 __attribute__((constructor)) static void c(void) {{ puts(\"ctor {member}\"); }}\n"
            ),
            &[],
        );
    }
    t.cc("a03", "long m_b01(void);\nlong m_a03(void) { return m_b01(); }\nlong alt_a03(void) { return 3; }\n", &[]);
    t.cc("main", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n", &[]);
    t.ar("libL0.a", &["a02.o", "a03.o"]);
    t.ar("libB.a", &["b01.o"]);
    std::fs::write(t.dir.join("alias.ld"), "f2 = alt_a03;\n").unwrap();
    let line = |extra: &'static str| ["main.o", "libL0.a", "libB.a", "-Wl,--undefined-glob=m_a*", extra];
    let (reference, bald) = t.both_with(&line("-Wl,-u,alt_a03"), Case::run_ok);
    assert_eq!(reference, "ctor b01\nctor a02\nmain\n", "-u is handled before the glob");
    assert_eq!(bald, reference, "for -u bald already matches LLD");
    let (reference, bald) = t.both_with(&line("-Wl,--defsym=f2=alt_a03"), Case::run_ok);
    assert_eq!(reference, "ctor a02\nctor b01\nmain\n", "LLD 23 adds --defsym reads after the glob");
    assert_eq!(bald, reference, "a --defsym read must not extract ahead of --undefined-glob");
    let (reference, bald) = t.both_with(&line("alias.ld"), Case::run_ok);
    assert_eq!(reference, "ctor a02\nctor b01\nmain\n", "LLD 23 adds script reads after the glob");
    assert_eq!(bald, reference, "a script assignment read must not extract ahead of --undefined-glob");
}
