use super::*;

#[test]
fn relocatable_link_merges_objects() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // bald -r merges two objects into one ET_REL; the system toolchain then
    // final-links it and the result runs. Undefined symbols must survive the
    // merge for the final link to satisfy.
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
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-r")
        .arg("-o")
        .arg(&merged)
        .args(&t.objects)
        .output()
        .expect("run bald -r");
    assert!(
        out.status.success(),
        "bald -r failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Structural checks: ET_REL, relocations preserved, undef survives.
    let re = Command::new(readelf())
        .args(["-h", "-r", "-sW"])
        .arg(&merged)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&re.stdout);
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
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "final link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "combined=42\n");

    // The merged object's DWARF must still resolve after the final link.
    let a2l_ok = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&a2l_ok.stdout).contains(".debug_info"));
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
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-r")
        .arg("-o")
        .arg(&merged)
        .args(&t.objects)
        .output()
        .expect("run bald -r");
    assert!(
        out.status.success(),
        "bald -r failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let exe = t.path("out");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-o")
        .arg(&exe)
        .arg(&merged)
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "final bald link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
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

    let re = Command::new(readelf())
        .args(["-hl", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&re.stdout);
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
    // Inline functions instantiated in two TUs dedup inside bald -r, and the
    // surviving copy is re-wrapped in a SHT_GROUP so a later link against
    // yet another instantiation still deduplicates instead of erroring.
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
        let out = Command::new("g++")
            .args(["-c", "-O0", "-fpie", "-o"])
            .arg(&obj)
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    };
    let a = mk("ga.cpp", "int use_a(void) { return shared_inline(4); }\n");
    let b = mk("gb.cpp", "int use_b(void) { return shared_inline(10); }\n");

    let merged = t.path("merged.o");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-r")
        .arg("-o")
        .arg(&merged)
        .args([&a, &b])
        .output()
        .expect("run bald -r");
    assert!(
        out.status.success(),
        "bald -r failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Structural: one surviving group naming the inline's section.
    let re = Command::new(readelf())
        .args(["-g", "-W"])
        .arg(&merged)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&re.stdout);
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
    let out = Command::new("g++")
        .arg("-o")
        .arg(&exe)
        .arg(&c)
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "final link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // Bald must also be able to consume its own relocatable output. Discarded
    // COMDAT FDEs are represented by R_X86_64_NONE entries in .rela.eh_frame;
    // treating those no-ops as unsupported made this second-stage link fail.
    let bald_exe = t.path("bald-final.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&bald_exe)
        .arg(&c)
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "final Bald link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&bald_exe).status.code(), Some(0));
}
