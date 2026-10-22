use super::*;

fn gcc_lto_host() -> bool {
    bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc static not installed",
    )
}

fn archive(t: &TestDir, name: &str, members: &[&Path]) -> PathBuf {
    let path = t.path(name);
    output_ok(Command::new("ar").arg("rc").arg(&path).args(members), "ar");
    path
}

#[test]
fn ir_strong_references_extract_after_codegen_weakens_them() {
    if !gcc_lto_host() {
        return;
    }
    // main declares the names weak, file1 references them strongly: GCC's
    // merged module keeps only weak references, yet the IR's strong ones
    // extract the archive member, as in GNU ld.
    let t = TestDir::new();
    let ir = |name: &str, src: &str| compile_with(&t, "gcc", &["-O1", "-flto"], name, src);
    let main = ir(
        "main.c",
        r#"#include <stdio.h>
int file1(void);
__attribute__((weak)) int s1(void); extern int s1_v __attribute__((weak));
int main(void) {
  printf("file1=%d\n", file1());
  printf("s1=%d %d\n", s1 ? s1() : -1, &s1_v ? s1_v : -1);
  return 0;
}
"#,
    );
    let file1 = ir(
        "f1.c",
        "int s1(void); extern int s1_v;\nint file1(void) { return s1() * 1000 + s1_v; }\n",
    );
    let file0 = compile_with(
        &t,
        "gcc",
        &["-O1"],
        "f0.c",
        "__attribute__((weak)) int s1_v = 2; __attribute__((weak)) int s1(void) { return 2; }\n",
    );
    let lib = archive(&t, "libz.a", &[&file0]);
    let exe = t.path("weakened.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-flto", "-Wl,--gc-sections", "-o"])
            .arg(&exe)
            .args([&main, &file1, &lib]),
        "LTO link",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "file1=2002\ns1=2 2\n");
}

#[test]
fn gcc_ir_members_with_several_symbol_tables_extract_for_each() {
    if !gcc_lto_host() {
        return;
    }
    // `ld -r` of two GCC IR objects keeps a `.gnu.lto_.symtab` for each.
    let t = TestDir::new();
    let ir = |name: &str, src: &str| compile_with(&t, "gcc", &["-O2", "-flto"], name, src);
    let a = ir("a.c", "int first(void) { return 1; }\n");
    let b = ir("b.c", "int second(void) { return 2; }\n");
    let main = ir(
        "m.c",
        "#include <stdio.h>\nint second(void);\nint main(void) { printf(\"%d\\n\", second()); return 0; }\n",
    );
    let combined = t.path("cat.o");
    output_ok(
        Command::new("ld")
            .arg("-r")
            .arg(&a)
            .arg(&b)
            .arg("-o")
            .arg(&combined),
        "ld -r",
    );
    let lib = archive(&t, "l.a", &[&combined]);
    let exe = t.path("second.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .args([&main, &lib]),
        "LTO link",
    );
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "2\n");
}

#[test]
fn plugin_pass_through_libraries_add_no_unneeded_dt_needed() {
    if !gcc_lto_host() {
        return;
    }
    // GCC's plugin passes -lgcc_s back; nothing here needs it.
    let t = TestDir::new();
    let main = compile_with(
        &t,
        "gcc",
        &["-O2", "-flto"],
        "m.c",
        "#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n",
    );
    let exe = t.path("needed.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .arg(&main),
        "LTO link",
    );
    let dynamic = readelf_stdout(&["-dW"], &exe);
    assert!(!dynamic.contains("libgcc_s"), "{dynamic}");
    assert!(dynamic.contains("libc.so"), "{dynamic}");
}

#[test]
fn exclude_libs_hides_symver_aliases_of_gcc_ir() {
    if !gcc_lto_host() {
        return;
    }
    // GCC's IR symbol table omits `.symver` aliases. GNU ld tells the
    // plugin an excluded archive's definitions are IR-only, so they and
    // their aliases are gone.
    let t = TestDir::new();
    let member = compile_with(
        &t,
        "gcc",
        &["-O2", "-flto", "-fPIC"],
        "s.c",
        "__asm__(\".symver impl_v1,api@VER_1\");\n\
         int impl_v1(void) { return 1; }\nint api(void) { return 2; }\n",
    );
    let lib = archive(&t, "l.a", &[&member]);
    let map = t.path("v.map");
    std::fs::write(
        &map,
        "VER_1 { global: *; };\nVER_2 { global: api; } VER_1;\n",
    )
    .unwrap();
    let so = t.path("o.so");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-shared", "-Wl,--whole-archive"])
            .arg(&lib)
            .args(["-Wl,--no-whole-archive", "-Wl,--exclude-libs,ALL"])
            .arg(format!("-Wl,--version-script={}", map.display()))
            .arg("-o")
            .arg(&so),
        "LTO shared link",
    );
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &so);
    for name in ["api", "impl_v1"] {
        assert!(
            !symbols.lines().any(|line| line.contains(" FUNC ")
                && line.split_whitespace().last().unwrap().starts_with(name)),
            "{symbols}"
        );
    }
}

#[test]
fn equal_weak_ir_definitions_go_to_the_first_extracted_member() {
    if !elf_x86_64_host() || !clang_llvmgold_available() {
        return;
    }
    // f1 is extracted first (for file1), then f0 (for dep): f1's pick wins,
    // although f0 comes first in the archive.
    let t = TestDir::new();
    let ir = |name: &str, src: &str| compile_with(&t, "clang", &["-O2", "-flto"], name, src);
    let f0 = ir(
        "f0.c",
        "__attribute__((weak)) int pick(void) { return 0; }\nint dep(void) { return 100; }\n",
    );
    let f1 = ir(
        "f1.c",
        "__attribute__((weak)) int pick(void) { return 1; }\n\
         int dep(void);\nint file1(void) { return dep(); }\n",
    );
    let main = ir(
        "m.c",
        "#include <stdio.h>\nint file1(void);\n__attribute__((weak)) int pick(void);\n\
         int main(void) { printf(\"%d %d\\n\", file1(), pick()); return 0; }\n",
    );
    let lib = archive(&t, "l.a", &[&f0, &f1]);
    let exe = t.path("pick.out");
    output_ok(
        Command::new("clang")
            .arg("-flto")
            .arg(format!("--ld-path={}", bald_executable().display()))
            .arg("-o")
            .arg(&exe)
            .args([&main, &lib]),
        "clang LTO link",
    );
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "100 1\n");
}

#[test]
fn ld_lld_defsym_and_script_assignments_preempt_ir_definitions() {
    if !elf_x86_64_host() || !clang_llvmgold_available() {
        return;
    }
    let t = TestDir::new();
    let ir = |name: &str, src: &str| compile_with(&t, "clang", &["-O2", "-flto"], name, src);
    let f = ir(
        "f.c",
        "int foo(void) { return 1; }\nint bar(void) { return 2; }\n",
    );
    let main = ir(
        "m.c",
        "#include <stdio.h>\nint foo(void);\nint main(void) { printf(\"%d\\n\", foo()); return 0; }\n",
    );
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    let script = t.path("s.lds");
    std::fs::write(&script, "foo = bar;\n").unwrap();
    for (name, option) in [
        ("defsym", "-Wl,--defsym,foo=bar".to_string()),
        ("script", format!("-Wl,{}", script.display())),
    ] {
        let exe = t.path(&format!("{name}.out"));
        output_ok(
            Command::new("clang")
                .args(["-flto", "-fuse-ld=lld"])
                .arg(format!("--ld-path={}", lld.display()))
                .arg(option)
                .arg("-o")
                .arg(&exe)
                .args([&main, &f]),
            name,
        );
        assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "2\n", "{name}");
    }
}

#[test]
fn plugin_libraries_follow_a_positional_bstatic() {
    if !gcc_lto_host() {
        return;
    }
    // No leading -static, but -Bstatic is in effect at the end of the line
    // (as GCC's -static passes it on some targets): GNU ld adds the
    // plugin's -lc as libc.a, not libc.so.
    let t = TestDir::new();
    let main = compile_with(
        &t,
        "gcc",
        &["-O2", "-flto"],
        "m.c",
        "char buf[4096];\nint main(int c, char **v) {\n\
         for (int i = 0; i < 4096; i++) buf[i] = c;\n  return buf[100] + 2;\n}\n",
    );
    let exe = t.path("bstatic.out");
    let out = output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-no-pie", "-static-libgcc", "-o"])
            .arg(&exe)
            .arg(&main)
            .args(["-Wl,-Bstatic", "-Wl,--trace"]),
        "LTO link",
    );
    let trace = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(trace.contains("libc.a"), "{trace}");
    assert!(!trace.contains(".so"), "{trace}");
    let program = readelf_stdout(&["-lW"], &exe);
    assert!(!program.contains("INTERP"), "{program}");
    assert_eq!(run(&exe).status.code(), Some(3));
}
