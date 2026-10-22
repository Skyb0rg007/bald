#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use std::path::{Path, PathBuf};
use std::process::Command;

fn provider(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let input = t.path(&format!("{name}.c"));
    std::fs::write(&input, source).unwrap();
    let library = t.path(&format!("{name}.so"));
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(&input)
            .arg("-o")
            .arg(&library),
        "build weak provider",
    );
    library
}

fn check(t: &TestDir, source: &Path, library: &Path, model: &[&str], names: &[&str]) {
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    make_file_link(bald_executable(), driver.join("ld")).unwrap();
    for pie in ["-pie", "-no-pie"] {
        for dynamic in [false, true] {
            for retained in [false, true] {
                for threads in ["1", "4"] {
                    for reference in [true, false] {
                        let image = t.path("consumer");
                        let mut cc = Command::new("cc");
                        cc.env("BALD_CACHE", "off");
                        if !reference {
                            cc.arg(format!("-B{}", driver.display()))
                                .arg(format!("-Wl,--threads={threads},--no-fork"));
                        }
                        let binding = if dynamic {
                            "-Wl,-z,dynamic-undefined-weak"
                        } else {
                            "-Wl,-z,nodynamic-undefined-weak"
                        };
                        output_ok(
                            cc.args(["-fPIC", pie, binding])
                                .args(model)
                                .arg(source)
                                .arg(if retained {
                                    "-Wl,--no-as-needed"
                                } else {
                                    "-Wl,--as-needed"
                                })
                                .arg(library)
                                .arg("-o")
                                .arg(&image),
                            "cold weak-provider selection",
                        );
                        // Force a runtime provider even when its link-time
                        // occurrence was dropped. Only dynamic weak binding
                        // or a retained provider may expose it to these refs.
                        output_ok(
                            Command::new(&image)
                                .arg(if dynamic || retained { "1" } else { "0" })
                                .env("LD_PRELOAD", library),
                            &format!(
                                "weak binding {pie}/{dynamic}/{retained}/{threads}/{reference}"
                            ),
                        );
                        if !dynamic && !retained {
                            let records = readelf_stdout(&["-rW"], &image);
                            let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                            for name in names {
                                assert!(!records.contains(name), "{records}");
                                assert!(!symbols.contains(name), "{symbols}");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn dropped_providers_do_not_make_locally_bound_weak_references_dynamic() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let t = TestDir::new();
    let library = provider(
        &t,
        "provider",
        "int hookfn(void) { return 42; } int hookdata = 42;",
    );
    let source = t.path("main.c");
    std::fs::write(
        &source,
        r#"
extern int hookfn(void) __attribute__((weak));
extern int hookdata __attribute__((weak));
int (*volatile fn_pointer)(void) = hookfn;
int *volatile data_pointer = &hookdata;
int main(int argc, char **argv) {
    if (argv[1][0] == '0')
        return hookfn || &hookdata || fn_pointer || data_pointer;
    if (!hookfn || !&hookdata) return 1;
    // GNU leaves unprovided non-PIE weak initializers at zero even with
    // dynamic weak binding enabled. Check any supplied pointers too.
    return hookfn() != 42 || hookdata != 42
        || (fn_pointer && fn_pointer() != 42)
        || (data_pointer && *data_pointer != 42);
}
"#,
    )
    .unwrap();
    check(&t, &source, &library, &[], &["hookfn", "hookdata"]);
}

#[test]
fn dropped_tls_providers_do_not_change_executable_relaxation_binding() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    for model in [
        &[][..],
        &["-mtls-dialect=gnu2"][..],
        &["-ftls-model=initial-exec"][..],
    ] {
        let t = TestDir::new();
        let library = provider(&t, "tlsprovider", "__thread int hooktls = 42;");
        let source = t.path("main.c");
        std::fs::write(
            &source,
            r#"
#include <dlfcn.h>
extern __thread int hooktls __attribute__((weak));
__thread int anchor[16] = { 17 };
int main(int argc, char **argv) {
    int *actual = &hooktls;
    int *provided = dlsym(RTLD_DEFAULT, "hooktls");
    if (!provided || anchor[0] != 17) return 1;
    if (argv[1][0] == '0') return actual == provided;
    return actual != provided || *actual != 42;
}
"#,
        )
        .unwrap();
        check(&t, &source, &library, model, &["hooktls"]);
    }
}

#[test]
fn locally_bound_versioned_weak_references_need_no_dropped_provider() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let t = TestDir::new();
    let source = t.path("provider.c");
    std::fs::write(&source, "int hookfn(void) { return 42; }").unwrap();
    let versions = t.path("versions");
    std::fs::write(&versions, "V1 { global: hookfn; };").unwrap();
    let library = t.path("provider.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(&source)
            .arg(format!("-Wl,--version-script={}", versions.display()))
            .arg("-o")
            .arg(&library),
        "build versioned provider",
    );
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "extern int hookfn(void) __attribute__((weak));\n\
         __asm__(\".symver hookfn,hookfn@V1\");\n\
         int main(void) { return hookfn ? hookfn() : 0; }\n",
    )
    .unwrap();
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    make_file_link(bald_executable(), driver.join("ld")).unwrap();
    for reference in [true, false] {
        for retained in [false, true] {
            for dynamic in [false, true] {
                let image = t.path("consumer");
                let mut command = Command::new("cc");
                command.env("BALD_CACHE", "off");
                if !reference {
                    command
                        .arg(format!("-B{}", driver.display()))
                        .arg("-Wl,--no-fork,--threads=4");
                }
                let result = command
                    .args(["-fPIC", "-pie"])
                    .arg(if dynamic {
                        "-Wl,-z,dynamic-undefined-weak"
                    } else {
                        "-Wl,-z,nodynamic-undefined-weak"
                    })
                    .arg(&main)
                    .arg(if retained {
                        "-Wl,--no-as-needed"
                    } else {
                        "-Wl,--as-needed"
                    })
                    .arg(&library)
                    .arg("-o")
                    .arg(&image)
                    .output()
                    .unwrap();
                if dynamic && !retained {
                    assert!(
                        !result.status.success(),
                        "version requirement lost its provider"
                    );
                    continue;
                }
                assert!(result.status.success(), "{result:?}");
                let result = Command::new(&image)
                    .env("LD_PRELOAD", &library)
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(if retained { 42 } else { 0 }));
                let records = readelf_stdout(&["-rW"], &image);
                assert_eq!(records.contains("hookfn"), retained, "{records}");
            }
        }
    }
}

/// A position-dependent executable's SIZE word naming a weak reference
/// nothing defines holds 0 at link time with no dynamic record (GNU ld,
/// lld): glibc would dereference the record's null symbol before `main`.
/// So does a GNU-mode PIE (GNU ld); an ld.lld-mode one keeps the loader
/// record, as lld 23 does.
#[test]
fn undefined_weak_size_is_link_time_zero_without_pie() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    for name in ["ld.bfd", "ld.lld"] {
        std::os::unix::fs::symlink(bald_executable(), driver.join(name)).unwrap();
    }
    let main = t.obj(
        "main.c",
        "extern const unsigned long size64, size64ro;\n\
         extern const unsigned size32;\n\
         int main(void) { return size64 + size32 + size64ro != 0; }\n",
        &["-O1"],
    );
    let sizes = t.obj(
        "sizes.s",
        ".data\n.globl size64,size32\nsize64: .quad wsym@SIZE\n\
         size32: .long wsym@SIZE\n\
         .section .rodata,\"a\"\n.globl size64ro\nsize64ro: .quad wsym@SIZE\n\
         .weak wsym\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    // Read-only bytes of a PIE take no record, so only the data word does.
    let pie_sizes = t.obj(
        "pie-sizes.s",
        ".data\n.globl size64,size32,size64ro\n\
         size64: .quad wsym@SIZE\nsize64ro: .quad 0\nsize32: .long 0\n\
         .weak wsym\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for fuse in ["-fuse-ld=bfd", "-fuse-ld=lld"] {
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("sizes");
            output_ok(
                Command::new("cc")
                    .env("BALD_CACHE", "off")
                    .arg(format!("-B{}", driver.display()))
                    .args([fuse, "-no-pie", "-Wl,--no-fork", &format!("-Wl,{threads}")])
                    .arg(&main)
                    .arg(&sizes)
                    .arg("-o")
                    .arg(&image),
                &format!("link -no-pie {fuse} {threads}"),
            );
            let records = readelf_stdout(&["-rW"], &image);
            assert!(!records.contains("R_X86_64_SIZE"), "{fuse}:\n{records}");
            assert!(
                !readelf_stdout(&["-dW"], &image).contains("TEXTREL"),
                "{fuse}"
            );
            assert_eq!(run(&image).status.code(), Some(0), "{fuse} {threads}");

            output_ok(
                Command::new("cc")
                    .env("BALD_CACHE", "off")
                    .arg(format!("-B{}", driver.display()))
                    .args([fuse, "-pie", "-Wl,--no-fork", &format!("-Wl,{threads}")])
                    .arg(&main)
                    .arg(&pie_sizes)
                    .arg("-o")
                    .arg(&image),
                &format!("link -pie {fuse} {threads}"),
            );
            // GNU ld gives it size 0 in place; lld leaves it to the loader.
            let records = readelf_stdout(&["-rW"], &image);
            assert_eq!(
                records
                    .lines()
                    .any(|line| line.contains("R_X86_64_SIZE64") && line.contains("wsym")),
                fuse == "-fuse-ld=lld",
                "{fuse}: PIE loader record:\n{records}"
            );
        }
    }
}
