#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_libc::{bald_as_ld, glibc_static_available};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::{Path, PathBuf};
use std::process::Command;

fn host() -> bool {
    if elf_x86_64_host() && glibc_static_available() {
        true
    } else {
        eprintln!("skipping: x86-64 ELF compiler and glibc required");
        false
    }
}

fn library(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.c"));
    std::fs::write(&src, source).unwrap();
    let library = t.path(&format!("lib{name}.so"));
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(src),
        "compile reference DSO",
    );
    library
}

fn link(
    t: &TestDir,
    object: &Path,
    libraries: &[&Path],
    options: &[&str],
    reference: bool,
    threads: usize,
) -> PathBuf {
    let exe = t.path("consumer");
    let mut command = Command::new("cc");
    if !reference {
        command
            .arg(format!("-B{}", bald_as_ld(t).display()))
            .arg(format!("-Wl,--no-fork,--threads={threads}"));
    }
    output_ok(
        command
            .env("BALD_CACHE", "off")
            .args(options)
            .arg(object)
            .args(libraries)
            .args(["-ldl", "-o"])
            .arg(&exe)
            .arg(format!("-Wl,-rpath,{}", t.dir.path().display())),
        "cold COPY-alias link",
    );
    let relocations = readelf_stdout(&["-rW"], &exe);
    assert!(relocations.contains("R_X86_64_COPY"), "{relocations}");
    output_ok(&mut Command::new(&exe), "run COPY-alias consumer");
    exe
}

fn dynamic_rows(exe: &Path, name: &str) -> Vec<String> {
    readelf_stdout(&["--dyn-syms", "-W"], exe)
        .lines()
        .filter(|row| row.split_whitespace().nth(7) == Some(name))
        .map(str::to_owned)
        .collect()
}

#[test]
fn copy_aliases_do_not_replace_regular_definitions() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let library = library(
        &t,
        "data",
        "int data=7; extern int other __attribute__((alias(\"data\")));\n\
         int get(void) { return other; }\n",
    );
    for definition in [
        "int other=23;",
        "int other;",
        "int other __attribute__((weak))=23;",
    ] {
        let object = t.obj(
            "main.c",
            &format!(
                "extern int data; extern int get(void); {definition}\n\
                 int main(void) {{ other=23; return data==7 && get()==23 ? 0 : 1; }}\n"
            ),
            &["-fcommon", "-fno-pic"],
        );
        for hash in ["sysv", "gnu", "both"] {
            for pie in ["-no-pie", "-pie"] {
                for (reference, threads) in [(true, 1), (false, 1), (false, 8)] {
                    for export_all in [false, true] {
                        let hash_flag = format!("-Wl,--hash-style={hash}");
                        let mut options = vec![pie, hash_flag.as_str(), "-Wl,--gc-sections"];
                        if export_all {
                            options.push("-Wl,--export-dynamic");
                        }
                        let exe = link(&t, &object, &[&library], &options, reference, threads);
                        let rows = dynamic_rows(&exe, "other");
                        assert_eq!(rows.len(), 1, "{rows:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn copy_aliases_respect_retained_library_precedence() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let early = library(
        &t,
        "early",
        "int other=23; int early_get(void) { return other; }\n",
    );
    let data = library(
        &t,
        "data",
        "int data=7; extern int other __attribute__((weak,alias(\"data\")));\n\
         int get(void) { return other; }\n",
    );
    // `other` has no object-file reference in the first two cases. It still
    // must not be synthesized over an earlier retained DSO's definition.
    for (earlier, retained, referenced) in [
        (true, true, false),
        (true, true, true),
        (false, true, false),
        (false, true, true),
        (true, false, false),
    ] {
        let expected = if earlier && retained { 23 } else { 7 };
        let call = if retained { "early_get()" } else { "get()" };
        let check = if referenced {
            format!("other=={expected} && ")
        } else {
            String::new()
        };
        let object = t.obj(
            "main.c",
            &format!(
                "extern int data, other; int early_get(void); int get(void);\n\
                 int main(void) {{ return data==7 && {check}{call}=={expected} ? 0 : 2; }}\n"
            ),
            &["-fno-pic"],
        );
        let libraries: [&Path; 2] = if earlier {
            [&early, &data]
        } else {
            [&data, &early]
        };
        for hash in ["sysv", "gnu", "both"] {
            for (reference, threads) in [(true, 1), (false, 1), (false, 8)] {
                let exe = link(
                    &t,
                    &object,
                    &libraries,
                    &[
                        "-no-pie",
                        "-Wl,--as-needed",
                        &format!("-Wl,--hash-style={hash}"),
                    ],
                    reference,
                    threads,
                );
                assert_eq!(
                    dynamic_rows(&exe, "other").len(),
                    usize::from(referenced || expected == 7),
                    "earlier={earlier} retained={retained} referenced={referenced} reference={reference} hash={hash}"
                );
            }
        }
    }
}

#[test]
fn protected_copy_aliases_keep_their_library_address() {
    if !host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "main.c",
        "#include <dlfcn.h>\nextern int data; int *get_address(void);\n\
         int main(void) {\n\
           void *h=dlopen(0,RTLD_NOW); if (!h) return 3;\n\
           void *p=dlsym(h,\"other\");\n\
           return data==7 && p==get_address() && p!=&data ? 0 : 4;\n}\n",
        &["-fno-pic"],
    );
    for source in [
        "int data=7;\n\
         extern int other __attribute__((alias(\"data\"),visibility(\"protected\")));\n\
         int *get_address(void) { return &other; }\n",
        // A larger alias must not supply the COPY record either: glibc
        // diagnoses that protected name as non-copyable at runtime.
        "int other[4] __attribute__((visibility(\"protected\")))={7,8,9,10};\n\
         __asm__(\".globl data\\n.type data,@object\\n.set data,other\\n.size data,4\");\n\
         int *get_address(void) { return other; }\n",
    ] {
        let library = library(&t, "data", source);
        for hash in ["sysv", "gnu", "both"] {
            for (reference, threads) in [(true, 1), (false, 1), (false, 8)] {
                let exe = link(
                    &t,
                    &object,
                    &[&library],
                    &["-no-pie", &format!("-Wl,--hash-style={hash}")],
                    reference,
                    threads,
                );
                assert!(dynamic_rows(&exe, "other").is_empty());
                let relocations = readelf_stdout(&["-rW"], &exe);
                assert!(!relocations.contains(" other"), "{relocations}");
            }
        }
    }
}
