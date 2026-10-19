//! DSO definitions and transitive references make executable addresses observable.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout, sym_addr};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn library(t: &TestDir, name: &str, source: &str, dependencies: &[&Path]) -> std::path::PathBuf {
    let input = t.path(&format!("{name}.c"));
    std::fs::write(&input, source).unwrap();
    let output = t.path(name);
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(input)
            .args(dependencies)
            .arg(format!("-Wl,-soname,{name}"))
            .arg("-o")
            .arg(&output),
        "build ICF provider",
    );
    output
}

#[test]
fn safe_icf_preserves_executable_exports_selected_by_library_definitions_and_dependencies() {
    if !elf_x86_64_host() || !available("clang") {
        eprintln!("skipping: Linux x86-64 compiler and clang addrsig required");
        return;
    }
    let t = TestDir::new();
    let provider = library(
        &t,
        "libprovider.so",
        "int exported_one(void) { return 1; } int exported_two(void) { return 2; } int trigger(void) { return 3; } int private_one(void) { return 4; } int private_two(void) { return 5; }",
        &[],
    );
    let wrapper = library(
        &t,
        "libwrapper.so",
        "extern int trigger(void); int wrapper(void) { return trigger(); }",
        &[&provider],
    );
    // No relocation in either library names exported_one/exported_two.
    // Their definitions nevertheless cause the executable to export its twins.
    let object = clang_object(
        &t.path("main.c"),
        r#"
#include <dlfcn.h>
int exported_one(void) { return 42; }
int exported_two(void) { return 42; }
__attribute__((visibility("hidden"))) int private_one(void) { return 42; }
__attribute__((visibility("hidden"))) int private_two(void) { return 42; }
int main(void) {
    void *one = dlsym(RTLD_DEFAULT, "exported_one");
    void *two = dlsym(RTLD_DEFAULT, "exported_two");
    return !one || !two || one == two;
}
"#,
        &["-O2", "-ffunction-sections", "-faddrsig"],
    );
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    make_file_link(bald_executable(), driver.join("ld")).unwrap();
    let lld_driver = t.path("reference");
    std::fs::create_dir(&lld_driver).unwrap();
    make_file_link(reference_lld_path(Flavor::LdLld), lld_driver.join("ld")).unwrap();
    for transitive in [false, true] {
        for gc in [false, true] {
            for pie in ["-pie", "-no-pie"] {
                for threads in ["1", "4"] {
                    for icf in [false, true] {
                        let image = t.path("consumer");
                        let mut cc = Command::new("cc");
                        cc.env("BALD_CACHE", "off")
                            .arg(format!("-B{}", driver.display()))
                            .arg(format!(
                                "-Wl,--threads={threads},--no-fork,--print-icf-sections"
                            ))
                            .arg(format!("-Wl,-rpath-link,{}", t.dir.path().display()))
                            .args([pie, "-Wl,--no-as-needed"])
                            .arg(if icf {
                                "-Wl,--icf=safe"
                            } else {
                                "-Wl,--icf=none"
                            });
                        if gc {
                            cc.arg("-Wl,--gc-sections");
                        }
                        let linked = output_ok(
                            cc.arg(&object)
                                .arg(if transitive { &wrapper } else { &provider })
                                .args(["-ldl", "-o"])
                                .arg(&image),
                            "link ICF exports",
                        );
                        output_ok(
                            Command::new(&image).env("LD_LIBRARY_PATH", t.dir.path()),
                            "run ICF exports",
                        );
                        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                        for name in ["exported_one", "exported_two"] {
                            assert!(
                                symbols
                                    .lines()
                                    .any(|line| line.split_whitespace().last() == Some(name)),
                                "{symbols}"
                            );
                        }
                        assert_ne!(
                            sym_addr(&image, "exported_one"),
                            sym_addr(&image, "exported_two")
                        );
                        if !gc && icf {
                            let report = String::from_utf8_lossy(&linked.stdout);
                            assert!(
                                report.contains(".text.private_one")
                                    && report.contains(".text.private_two"),
                                "{report}"
                            );
                        }
                    }
                }
            }
        }
    }
    // LLD independently preserves the direct-library case. GNU ld follows
    // transitive DT_NEEDED inputs but offers no --icf=safe switch.
    for (reference, library) in [(Some(&lld_driver), &provider), (None, &wrapper)] {
        let image = t.path("reference-consumer");
        let mut cc = Command::new("cc");
        if let Some(driver) = reference {
            cc.arg(format!("-B{}", driver.display()))
                .arg("-Wl,--icf=safe");
        }
        output_ok(
            cc.arg(format!("-Wl,-rpath-link,{}", t.dir.path().display()))
                .arg(&object)
                .arg("-Wl,--no-as-needed")
                .arg(library)
                .args(["-ldl", "-o"])
                .arg(&image),
            "link reference exports",
        );
        output_ok(
            Command::new(&image).env("LD_LIBRARY_PATH", t.dir.path()),
            "run reference exports",
        );
    }
}

#[test]
fn all_icf_preserves_exported_readonly_object_identity() {
    if !elf_x86_64_host() || !available("clang") {
        eprintln!("skipping: Linux x86-64 compiler and clang addrsig required");
        return;
    }
    let t = TestDir::new();
    let provider = library(
        &t,
        "libobjects.so",
        "const long exported_one = 1; const long exported_two = 2;",
        &[],
    );
    let object = clang_object(
        &t.path("objects.c"),
        r#"
#include <dlfcn.h>
const long exported_one = 42;
const long exported_two = 42;
int main(void) {
    const long *one = dlsym(RTLD_DEFAULT, "exported_one");
    const long *two = dlsym(RTLD_DEFAULT, "exported_two");
    return !one || !two || one == two || *one != 42 || *two != 42;
}
"#,
        &["-O2", "-fdata-sections", "-faddrsig"],
    );
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    make_file_link(bald_executable(), driver.join("ld")).unwrap();
    for gc in [false, true] {
        let image = t.path("objects");
        let mut cc = Command::new("cc");
        cc.env("BALD_CACHE", "off")
            .arg(format!("-B{}", driver.display()))
            .args(["-Wl,--icf=all,--no-fork,--no-as-needed"]);
        if gc {
            cc.arg("-Wl,--gc-sections");
        }
        output_ok(
            cc.arg(&object)
                .arg(&provider)
                .args(["-ldl", "-o"])
                .arg(&image),
            "link readonly exports",
        );
        output_ok(
            Command::new(&image).env("LD_LIBRARY_PATH", t.dir.path()),
            "run readonly exports",
        );
        assert_ne!(
            sym_addr(&image, "exported_one"),
            sym_addr(&image, "exported_two")
        );
    }
}
