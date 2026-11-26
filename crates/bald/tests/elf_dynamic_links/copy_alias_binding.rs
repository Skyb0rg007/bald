// These fixtures execute through the Linux x86-64 ELF loader.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{run_with_library_path, with_bald};
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::{gnu_ld, have};
use std::process::Command;

fn library(t: &TestDir, name: &str, source: &str, dependencies: &[&str]) {
    let input = format!("{name}.c");
    std::fs::write(t.path(&input), source).unwrap();
    output_ok(
        Command::new("cc")
            .current_dir(t.dir.path())
            .args(["-shared", "-fPIC", &input, "-L."])
            .args(dependencies)
            .args(["-o", &format!("lib{name}.so")]),
        "build alias provider",
    );
}

/// Check both the executable's own references and the loader's binding of
/// references from its libraries. GNU ld establishes the runtime oracle.
fn check(t: &TestDir, source: &str, libraries: &[&str], expected: &str, other_count: usize) {
    std::fs::write(t.path("main.c"), source).unwrap();
    for pie in [false, true] {
        for style in ["sysv", "gnu", "both"] {
            for threads in ["1", "8"] {
                for reference in [true, false] {
                    let mut cc = if reference { Command::new("cc") } else { with_bald("cc", t) };
                    cc.current_dir(t.dir.path())
                        .env("BALD_CACHE", "0")
                        .args(if pie { ["-fPIE", "-pie"] } else { ["-fno-pie", "-no-pie"] })
                        .arg(format!("-Wl,--hash-style={style}"))
                        .args(["main.c", "-L.", "-Wl,-rpath-link,."])
                        .args(libraries)
                        .args(["-o", "out"]);
                    if !reference {
                        cc.arg(format!("-Wl,--threads={threads},--no-fork"));
                    }
                    output_ok(&mut cc, "link copy-alias consumer");
                    let out = run_with_library_path(&t.path("out"), t.dir.path());
                    assert!(out.status.success(), "{pie} {style} {threads}: {out:?}");
                    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
                    if !reference {
                        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
                        let other: Vec<_> = symbols.lines().filter(|line| line.ends_with(" other")).collect();
                        assert_eq!(other.len(), other_count, "{symbols}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_copy_alias_does_not_replace_an_executable_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    library(
        &t,
        "provider",
        "int original = 7;\n\
         extern int other __attribute__((alias(\"original\")));\n\
         int read_other(void) { return other; }\n",
        &[],
    );
    check(
        &t,
        "#include <stdio.h>\nextern int original;\nint other = 29;\n\
         int read_other(void);\nint main(void) {\n\
           printf(\"%d %d %d\\n\", original, other, read_other());\n\
           return original != 7 || other != 29 || read_other() != 29;\n}\n",
        &["-lprovider"],
        "7 29 29\n",
        1,
    );
}

#[test]
fn a_copy_does_not_export_its_protected_alias() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    library(
        &t,
        "provider",
        "int original = 7;\n\
         extern int other __attribute__((alias(\"original\"), visibility(\"protected\")));\n\
         int read_other(void) { return other; }\n",
        &[],
    );
    library(&t, "reader", "extern int other;\nint read_external(void) { return other; }\n", &["-lprovider"]);
    check(
        &t,
        "#include <stdio.h>\nextern int original;\n\
         int read_other(void);\nint read_external(void);\nint main(void) {\n\
           original = 19;\n\
           printf(\"%d %d %d\\n\", original, read_other(), read_external());\n\
           return read_other() != 7 || read_external() != 7;\n}\n",
        &["-lreader", "-lprovider"],
        "19 7 7\n",
        0,
    );
}

#[test]
fn a_copy_alias_uses_the_first_retained_provider() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    for (name, variable, value) in [("a", "first", 7), ("b", "second", 11)] {
        library(
            &t,
            name,
            &format!(
                "int {variable} = {value};\n\
                 extern int other __attribute__((weak,alias(\"{variable}\")));\n\
                 int read_{name}(void) {{ return other; }}\n"
            ),
            &[],
        );
    }
    library(&t, "dropped", "int other = 99;\n", &[]);
    for libraries in [&["-la", "-lb"][..], &["-Wl,--as-needed", "-ldropped", "-Wl,--no-as-needed", "-la", "-lb"][..]] {
        check(
            &t,
            "#include <stdio.h>\nextern int first, second;\n\
         int read_a(void);\nint read_b(void);\nint main(void) {\n\
           printf(\"%d %d %d %d\\n\", second, first, read_a(), read_b());\n\
           return first != 7 || second != 11 || read_a() != 7 || read_b() != 7;\n}\n",
            libraries,
            "11 7 7 7\n",
            1,
        );
    }
}

fn copy_library(t: &GccLinks) {
    t.write("lib.c", "int v=5; extern int w __attribute__((weak,alias(\"v\")));");
    t.run("gcc", &["-shared", "-fPIC", "lib.c", "-o", "libcopy.so"]);
}

/// The `.dynsym` binding of the `OBJECT` named `name` in `program`.
fn object_binding(t: &GccLinks, program: &str, name: &str) -> String {
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path(program));
    let row = symbols.lines().map(|row| row.split_whitespace().collect::<Vec<_>>()).find(|row| {
        row.len() == 8 && row[3] == "OBJECT" && row[5] == "DEFAULT" && row[6].parse::<u32>().is_ok() && row[7] == name
    });
    row.unwrap_or_else(|| panic!("no copied {name}:\n{symbols}"))[4].to_owned()
}

/// GNU copy definitions keep the DSO binding: a copied weak alias stays WEAK.
#[test]
fn gnu_copy_definitions_keep_the_library_binding() {
    if !elf_x86_64_host() || !have(&["gcc"]) {
        return;
    }
    let t = GccLinks::new();
    copy_library(&t);
    let rpath = format!("-Wl,-rpath,{}", t.path("").display());
    let reference = t.linker_dir("gnu", "ld.bfd", Some(&gnu_ld()));
    let bald = t.linker_dir("bald", "ld.bfd", None);
    for (name, binding) in [("v", "GLOBAL"), ("w", "WEAK")] {
        t.write("main.c", &format!("extern int {name}; int main(void){{return {name};}}"));
        for pie in ["-pie", "-no-pie"] {
            for folder in [&reference, &bald] {
                let why = format!("{name} {pie} {}", folder.display());
                t.link(folder, "bfd", &[pie, "main.c", "./libcopy.so", &rpath], "out");
                assert!(readelf_stdout(&["-rW"], &t.path("out")).contains("COPY"), "{why}");
                assert_eq!(object_binding(&t, "out", name), binding, "{why}");
                let status = Command::new(t.path("out")).current_dir(t.path("")).status().unwrap();
                assert_eq!(status.code(), Some(5), "{why}");
            }
        }
    }
}

/// LLD retains GLOBAL for the copy of a weak alias.
#[test]
fn lld_copy_of_a_weak_alias_is_global() {
    if !elf_x86_64_host() || !have(&["gcc"]) {
        return;
    }
    let t = GccLinks::new();
    copy_library(&t);
    t.write("main.c", "extern int w; int main(void){return w;}");
    let bald = t.linker_dir("lld", "ld.lld", None);
    t.link(&bald, "lld", &["-no-pie", "main.c", "./libcopy.so"], "out");
    assert_eq!(object_binding(&t, "out", "w"), "GLOBAL");
}
