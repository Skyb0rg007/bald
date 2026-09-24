use super::*;

/// A library that exports an IFUNC and calls it itself binds the IFUNC
/// inside (its `.iplt` stub is the address its own code uses), so that stub
/// is what it exports — as a plain function. Exported as an IFUNC, another
/// module's reference would call the stub as a resolver and jump to
/// whatever the implementation returned.
#[test]
fn an_ifunc_a_library_calls_is_exported_as_its_stub() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let lib_src = t.path("l.c");
    std::fs::write(
        &lib_src,
        "static int triple(int x) { return x * 3; }\n\
         static void *pick(void) { return (void *)triple; }\n\
         int f(int) __attribute__((ifunc(\"pick\")));\n\
         int g(int x) { return f(x) + 1; }\n\
         int (*address_of_f(void))(int) { return f; }\n",
    )
    .unwrap();
    let library = t.path("libifunc_export.so");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-fPIC", "-shared", "-o"])
        .arg(&library)
        .arg(&lib_src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let main_src = t.path("main.c");
    std::fs::write(
        &main_src,
        "#include <stdio.h>\n\
         int f(int); int g(int); int (*address_of_f(void))(int);\n\
         int main(void) { int (*p)(int) = f;\n\
         printf(\"%d %d %d %d\\n\", f(2), g(2), p(3), p == address_of_f()); return 0; }\n",
    )
    .unwrap();
    let program = t.path("main");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&program)
        .arg(&main_src)
        .arg(&library)
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let output = run(&program);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "6 7 9 1\n",
        "{output:?}"
    );
    let symbols = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&library)
        .output()
        .unwrap();
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    assert!(
        symbols
            .lines()
            .any(|line| line.ends_with(" f") && line.contains(" FUNC ")),
        "{symbols}"
    );
}
