use super::*;

/// `bald -r -o <output> <inputs>`, asserting success.
fn bald_relocatable(output: &Path, inputs: &[PathBuf]) {
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-r")
            .arg("-o")
            .arg(output)
            .args(inputs),
        "bald -r",
    );
}

#[test]
fn relocatable_link_merges_objects() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A bald -r merge keeps relocations and undefined symbols for the system
    // linker's final link.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.c",
        r#"
#include <stdio.h>
extern int addend(void);            /* defined in b.c */
extern int from_final_link(void);   /* stays undefined across -r */
static int local_state = 30;        /* same name in both TUs */
int combined(void) { return local_state + addend() + from_final_link(); }
void report(void) { printf("combined=%d\n", combined()); }
"#,
        &["-fpie", "-g"],
    );
    t.compile(
        "b.c",
        r#"
static int local_state = 5;          /* must not clash with a.c's */
int addend(void) { return local_state + 5; }
"#,
        &["-fpie", "-g"],
    );
    let merged = t.path("merged.o");
    bald_relocatable(&merged, &t.objects);

    // Structural checks: ET_REL, relocations preserved, undef survives.
    let text = readelf_stdout(&["-h", "-r", "-sW"], &merged);
    assert!(
        text.contains("REL (Relocatable file)"),
        "not ET_REL:\n{text}"
    );
    assert!(
        text.contains(".rela.text") || text.contains("R_X86_64"),
        "relocations lost:\n{text}"
    );
    assert!(
        text.contains("UND from_final_link"),
        "undefined symbol lost:\n{text}"
    );

    // Final link with gcc and run.
    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        "extern void report(void);\nint from_final_link(void) { return 2; }\nint main(void) { report(); return 0; }\n",
    )
    .unwrap();
    let exe = t.path("m.out");
    output_ok(
        Command::new("gcc")
            .arg("-o")
            .arg(&exe)
            .arg(&mainsrc)
            .arg(&merged),
        "final link",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "combined=42\n");

    // The merged object's DWARF reaches the final link.
    assert!(readelf_stdout(&["-SW"], &exe).contains(".debug_info"));
}

#[test]
fn relocatable_link_via_bald_final_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Round trip entirely through bald: -r merge, then bald links the merged
    // object into a runnable static executable.
    let mut t = TestDir::new();
    t.compile(
        "one.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
extern int two(void);
void _start(void) { exit(two() + 20); }
"#,
        PLAIN,
    );
    t.compile(
        "two.c",
        "static int t = 22; int two(void) { return t; }",
        PLAIN,
    );
    let merged = t.path("merged.o");
    bald_relocatable(&merged, &t.objects);

    let exe = t.path("out");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&exe)
            .arg(&merged),
        "final bald link",
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn static_pie_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // gcc -static-pie: ET_DYN with .dynamic + RELATIVE records but no
    // PT_INTERP; glibc's rcrt1.o self-relocates via _DYNAMIC.
    if !glibc_static_available() || !Path::new(GLIBC_DIR).join("rcrt1.o").exists() {
        eprintln!("skipping: glibc static-pie startup not installed");
        return;
    }
    let t = TestDir::new();
    let exe = link_via_gcc(
        &t,
        "sp.c",
        r#"
#include <stdio.h>
int answer(void) { return 42; }
int main(void) { printf("static pie %d\n", answer()); return answer(); }
"#,
        &["-static-pie"],
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "static pie 42\n");
    assert_eq!(res.status.code(), Some(42));

    let text = readelf_stdout(&["-hl", "-W"], &exe);
    assert!(text.contains("DYN"), "static PIE must be ET_DYN:\n{text}");
    assert!(
        !text.contains("INTERP"),
        "static PIE must have no interpreter:\n{text}"
    );
    assert!(
        text.contains("DYNAMIC"),
        "static PIE needs PT_DYNAMIC:\n{text}"
    );
}

#[test]
fn relocatable_link_preserves_comdat_groups() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // bald -r deduplicates an inline function and keeps the survivor in a
    // SHT_GROUP, so a later link with another copy still deduplicates.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let header = r#"
inline int shared_inline(int x) { return x * 2 + 1; }
"#;
    let mk = |name: &str, body: &str| -> PathBuf {
        let src = t.path(name);
        std::fs::write(&src, format!("{header}{body}")).unwrap();
        let obj = src.with_extension("o");
        output_ok(
            Command::new("g++")
                .args(["-c", "-O0", "-fpie", "-o"])
                .arg(&obj)
                .arg(&src),
            "g++",
        );
        obj
    };
    let a = mk("ga.cpp", "int use_a(void) { return shared_inline(4); }\n");
    let b = mk("gb.cpp", "int use_b(void) { return shared_inline(10); }\n");

    let merged = t.path("merged.o");
    bald_relocatable(&merged, &[a, b]);

    // Structural: one surviving group naming the inline's section.
    let text = readelf_stdout(&["-g", "-W"], &merged);
    assert!(
        text.contains("shared_inline"),
        "no COMDAT group in output:\n{text}"
    );

    // Final link mixes the merged object with a *third* instantiation.
    let c = mk(
        "gc.cpp",
        r#"
extern int use_a(void); extern int use_b(void);
int main(void) { return shared_inline(1) + use_a() + use_b() - 33; }  /* 3+9+21-33=0 */
"#,
    );
    let exe = t.path("m.out");
    output_ok(
        Command::new("g++").arg("-o").arg(&exe).arg(&c).arg(&merged),
        "final link",
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // Bald consumes its own -r output, including the R_X86_64_NONE entries
    // left in .rela.eh_frame for discarded COMDAT FDEs.
    let bald_exe = t.path("bald-final.out");
    output_ok(
        with_bald("g++", &t)
            .arg("-o")
            .arg(&bald_exe)
            .arg(&c)
            .arg(&merged),
        "final Bald link",
    );
    assert_eq!(run(&bald_exe).status.code(), Some(0));
}
