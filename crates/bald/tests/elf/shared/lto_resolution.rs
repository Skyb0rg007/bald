use super::*;

#[test]
fn lto_and_regular_objects_mix() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An IR reference resolves to an ordinary object's definition.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let lto = ["-O2", "-flto"];
    let ir = compile_with(
        &t,
        "gcc",
        &lto,
        "ir.c",
        "extern int plain(void); int viair(void) { return plain() + 2; }\n",
    );
    let plain = compile_with(
        &t,
        "gcc",
        &["-O2"],
        "plain.c",
        "int plain(void) { return 40; }\n",
    );
    let m = compile_with(
        &t,
        "gcc",
        &lto,
        "mm.c",
        "#include <stdio.h>\nextern int viair(void);\nint main(void){printf(\"%d\\n\",viair());return viair()-42;}\n",
    );
    let exe = t.path("mix.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-no-pie", "-o"])
            .arg(&exe)
            .args([&m, &ir, &plain]),
        "mixed link",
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
    // An undefined IR reference (LDPK_UNDEF, not LDPK_COMMON) must not
    // preempt a later weak definition.
    let t = TestDir::new();
    let compile = |name: &str, src: &str| compile_with(&t, "gcc", &["-O2", "-flto"], name, src);
    let main = compile(
        "weak-main.c",
        "extern int weak_hook(void); int main(void) { return weak_hook() - 42; }\n",
    );
    let weak = compile(
        "weak-def.c",
        "__attribute__((weak)) int weak_hook(void) { return 42; }\n",
    );
    let exe = t.path("weak-lto.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-no-pie", "-o"])
            .arg(&exe)
            // Reference first.
            .args([&main, &weak]),
        "weak LTO link",
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn lto_archive_member_dead_code_is_stripped() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An LTO archive member is extracted to a real file for lto-wrapper, and
    // its dead function's reference to a missing symbol is stripped.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let mk_lto =
        |name: &str, src: &str| compile_with(&t, "gcc", &["-O2", "-g", "-flto"], name, src);
    let libo = mk_lto(
        "dead.c",
        r#"
extern int never_defined(int);
int live(int x) { return x * 3; }
int dead(int x) { return never_defined(x) + 1; }
"#,
    );
    let arc = t.path("libdead.a");
    output_ok(Command::new("ar").arg("rcs").arg(&arc).arg(&libo), "ar");
    let mo = mk_lto(
        "dmain.c",
        r#"
#include <stdio.h>
extern int live(int);
int main(void){ printf("%d\n", live(7)); return live(7) - 21; }
"#,
    );

    let exe = t.path("deadlto.out");
    // -save-temps keeps GCC's auxiliary debug object beside the extracted
    // member, which must outlive every plugin output.
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-g", "-flto", "-save-temps", "-no-pie", "-o"])
            .arg(&exe)
            .arg(&mo)
            .arg(&arc),
        "LTO archive-member link",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "21\n");
    assert_eq!(res.status.code(), Some(0));
}
