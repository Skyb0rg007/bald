use super::*;

#[test]
fn lto_and_regular_objects_mix() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // One IR object and one ordinary (non-LTO) object in the same link: the
    // regular object's definition must preempt anything, and the reference
    // from IR to the regular symbol must resolve.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let ir = {
        let s = t.path("ir.c");
        std::fs::write(
            &s,
            "extern int plain(void); int viair(void) { return plain() + 2; }\n",
        )
        .unwrap();
        let o = s.with_extension("o");
        assert!(
            Command::new("gcc")
                .args(["-O2", "-flto", "-c"])
                .arg(&s)
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap()
                .status
                .success()
        );
        o
    };
    let plain = {
        let s = t.path("plain.c");
        std::fs::write(&s, "int plain(void) { return 40; }\n").unwrap();
        let o = s.with_extension("o");
        assert!(
            Command::new("gcc")
                .args(["-O2", "-c"])
                .arg(&s)
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap()
                .status
                .success()
        );
        o
    };
    let m = {
        let s = t.path("mm.c");
        std::fs::write(&s, "#include <stdio.h>\nextern int viair(void);\nint main(void){printf(\"%d\\n\",viair());return viair()-42;}\n").unwrap();
        let o = s.with_extension("o");
        assert!(
            Command::new("gcc")
                .args(["-O2", "-flto", "-c"])
                .arg(&s)
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap()
                .status
                .success()
        );
        o
    };
    let exe = t.path("mix.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-no-pie", "-o"])
        .arg(&exe)
        .args([&m, &ir, &plain])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mixed link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "42\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn lto_weak_definition_satisfies_ir_references() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    // ld-plugin.h numbers UNDEF before COMMON. Bald once had those enum
    // values swapped, so an undefined IR reference looked like a tentative
    // definition and incorrectly preempted a later weak definition. Strong
    // definitions hid the mistake by displacing the false COMMON entry.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let compile = |name: &str, source: &str| {
        let src = t.path(name);
        std::fs::write(&src, source).unwrap();
        let obj = src.with_extension("o");
        let out = Command::new("gcc")
            .args(["-O2", "-flto", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "compile {name} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    };
    let main = compile(
        "weak-main.c",
        "extern int weak_hook(void); int main(void) { return weak_hook() - 42; }\n",
    );
    let weak = compile(
        "weak-def.c",
        "__attribute__((weak)) int weak_hook(void) { return 42; }\n",
    );
    let exe = t.path("weak-lto.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-no-pie", "-o"])
        .arg(&exe)
        // Reference first: this order exposed the false-COMMON bug.
        .args([&main, &weak])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "weak LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn lto_archive_member_dead_code_is_stripped() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A -flto build where an LTO object lives in a static archive and contains
    // a *dead* function referencing a symbol absent from the link. Pulling the
    // member in for its live function must not drag in the dead reference:
    // (1) the archive member is named `libfoo.a(member.o)`, which gcc's
    //     lto-wrapper cannot open by name — bald must extract it to a real file;
    // (2) the dead function must be marked IR-only so the plugin dead-strips it,
    //     or the link fails with an undefined reference to the absent symbol.
    // Both used to break; the whole grep -flto build hit exactly this.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let mk_lto = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        assert!(
            Command::new("gcc")
                .args(["-O2", "-g", "-flto", "-c"])
                .arg(&s)
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap()
                .status
                .success(),
            "compile {name}"
        );
        o
    };
    // libdead.a member: one live function + one dead function that references a
    // symbol nothing in the final link defines.
    let libo = mk_lto(
        "dead.c",
        r#"
extern int never_defined(int);
int live(int x) { return x * 3; }
int dead(int x) { return never_defined(x) + 1; }
"#,
    );
    let arc = t.path("libdead.a");
    assert!(
        Command::new("ar")
            .arg("rcs")
            .arg(&arc)
            .arg(&libo)
            .output()
            .unwrap()
            .status
            .success()
    );
    // main uses only live(); dead() is unreachable and must be stripped.
    let mo = mk_lto(
        "dmain.c",
        r#"
#include <stdio.h>
extern int live(int);
int main(void){ printf("%d\n", live(7)); return live(7) - 21; }
"#,
    );

    let exe = t.path("deadlto.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        // GCC may return an auxiliary debug object beside Bald's extracted
        // archive member. -save-temps keeps that path observable and guards
        // against deleting the extraction directory before mapping every
        // plugin output.
        .args(["-O2", "-g", "-flto", "-save-temps", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&mo)
        .arg(&arc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "LTO archive-member link failed (dead code not stripped?):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "21\n");
    assert_eq!(res.status.code(), Some(0));
}
