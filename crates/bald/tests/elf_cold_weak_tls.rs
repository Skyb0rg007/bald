#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{available, read_at_va, readelf_stdout};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

const GETTER: &str =
    "extern __thread int hook __attribute__((weak)); int *get(void) { return &hook; }";

fn provider(t: &TestDir) -> std::path::PathBuf {
    let source = t.path("provider.c");
    std::fs::write(&source, "__thread int hook = 42;").unwrap();
    let library = t.path("provider.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(&source)
            .arg("-o")
            .arg(&library),
        "compile TLS provider",
    );
    library
}

fn check_hook_record(image: &Path, kind: &str) {
    let records = readelf_stdout(&["-rW"], image);
    let hook: Vec<_> = records
        .lines()
        .filter(|line| line.split_whitespace().nth(4) == Some("hook"))
        .collect();
    assert!(
        hook.iter().any(|line| line.contains(kind)),
        "missing symbolic {kind} record for weak TLS:\n{records}"
    );
    // The loader must receive a zero addend, including on REL targets.
    for line in hook {
        if line.contains(" + ") {
            assert!(line.ends_with("+ 0"), "{records}");
        } else {
            let address = u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap();
            assert_eq!(read_at_va(image, address, 4), [0; 4], "{records}");
        }
    }
}

#[test]
fn executable_weak_tls_relaxations_preserve_loader_binding() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    let library = provider(&t);
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    make_file_link(bald_executable(), driver.join("ld")).unwrap();
    let main = t.obj(
        "main.c",
        r#"
#include <dlfcn.h>
#include <pthread.h>
extern int *get(void);
__thread int anchor[8] = { 17 };
static void *check(void *unused) {
    int *expected = dlsym(RTLD_DEFAULT, "hook");
    int *actual = get();
    return (void *)(long)(!expected || actual != expected || *actual != 42 || anchor[0] != 17);
}
int main(void) {
    if (check(0)) return 1;
    pthread_t thread;
    void *result;
    if (pthread_create(&thread, 0, check, 0)) return 2;
    if (pthread_join(thread, &result)) return 3;
    return (int)(long)result;
}
"#,
        &["-O1", "-fPIC"],
    );
    for (name, options) in [
        ("gd", vec![]),
        ("gd-indirect", vec!["-fno-plt"]),
        ("gd-large", vec!["-mcmodel=large"]),
        ("desc", vec!["-mtls-dialect=gnu2"]),
        ("ie", vec!["-ftls-model=initial-exec"]),
    ] {
        let mut flags = vec!["-O1", "-fPIC"];
        flags.extend(options);
        let getter = t.obj(&format!("{name}.c"), GETTER, &flags);
        for pie in ["-pie", "-no-pie"] {
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("executable");
                output_ok(
                    Command::new("cc")
                        .env("BALD_CACHE", "off")
                        .arg(format!("-B{}", driver.display()))
                        .args([
                            pie,
                            "-Wl,--no-fork",
                            "-Wl,-z,dynamic-undefined-weak",
                            &format!("-Wl,{threads}"),
                        ])
                        .arg(&main)
                        .arg(&getter)
                        .args(["-pthread", "-ldl", "-o"])
                        .arg(&image),
                    &format!("link {name}/{pie}/{threads}"),
                );
                output_ok(
                    Command::new(&image).env("LD_PRELOAD", &library),
                    &format!("run {name}/{pie}/{threads} with runtime TLS provider"),
                );
                check_hook_record(&image, "TPOFF64");
            }
        }
    }
}

#[test]
fn shared_weak_tls_under_report_all_stays_dynamic() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    let library = provider(&t);
    let loader_source = t.path("loader.c");
    std::fs::write(
        &loader_source,
        r#"
#include <dlfcn.h>
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) return 1;
    int *(*get)(void) = dlsym(h, "get");
    int *expected = dlsym(RTLD_DEFAULT, "hook");
    if (!get || !expected) return 2;
    int *actual = get();
    return actual != expected || *actual != 42;
}
"#,
    )
    .unwrap();
    let loader = t.path("loader");
    output_ok(
        Command::new("cc")
            .arg(&loader_source)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader),
        "compile TLS consumer loader",
    );
    for (name, options, record) in [
        ("gd", vec![], "DTPMOD64"),
        ("desc", vec!["-mtls-dialect=gnu2"], "TLSDESC"),
        ("ie", vec!["-ftls-model=initial-exec"], "TPOFF64"),
    ] {
        let mut flags = vec!["-O1", "-fPIC"];
        flags.extend(options);
        let object = t.obj(&format!("{name}.c"), GETTER, &flags);
        for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
            for report_all in [false, true] {
                let consumer = t.path("consumer.so");
                let mut command = Command::new(&linker);
                command.env("BALD_CACHE", "off").arg("-shared");
                if linker == bald_executable() {
                    command.args(["--no-fork", "--threads=4"]);
                }
                if report_all {
                    command.arg("--unresolved-symbols=report-all");
                }
                // The real resolver satisfies the GD call under report-all.
                output_ok(
                    command
                        .arg(&object)
                        .arg("/lib64/ld-linux-x86-64.so.2")
                        .arg("-o")
                        .arg(&consumer),
                    &format!("link {linker:?}/{name}/report-all={report_all}"),
                );
                output_ok(
                    Command::new(&loader)
                        .arg(&consumer)
                        .env("LD_PRELOAD", &library),
                    &format!("load {linker:?}/{name}/report-all={report_all}"),
                );
                check_hook_record(&consumer, record);
            }
        }
    }
}

#[test]
fn cross_target_weak_tls_slots_name_the_runtime_symbol() {
    if !available("clang") {
        eprintln!("skipping: clang required for cross TLS objects");
        return;
    }
    let t = TestDir::new();
    let source = t.path("weak.c");
    std::fs::write(&source, GETTER).unwrap();
    for (target, model, record) in [
        ("aarch64-linux-gnu", "global-dynamic", "TLS_TPREL"),
        ("aarch64-linux-gnu", "initial-exec", "TLS_TPREL"),
        ("i386-linux-gnu", "initial-exec", "TLS_TPOFF"),
        ("armv7-linux-gnueabihf", "initial-exec", "TLS_TPOFF32"),
        ("riscv64-linux-gnu", "initial-exec", "TLS_TPREL64"),
    ] {
        let object = t.path("weak.o");
        let mut compile = Command::new("clang");
        compile
            .arg(format!("--target={target}"))
            .args(["-O1", "-fPIC", "-c"])
            .arg(format!("-ftls-model={model}"))
            .arg(&source)
            .arg("-o")
            .arg(&object);
        if target.starts_with("armv7-") {
            // This standalone ARMv7 fixture has no compiler runtime helper.
            compile.arg("-mtp=cp15");
        }
        output_ok(&mut compile, &format!("compile {target}/{model}"));
        let image = t.path("image");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "off")
                .args([
                    "--no-fork",
                    "-pie",
                    "--dynamic-linker=/runtime/loader",
                    "-z",
                    "dynamic-undefined-weak",
                    "-e",
                    "get",
                ])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            &format!("link {target}/{model}"),
        );
        check_hook_record(&image, record);
    }
}

#[test]
fn locally_resolved_weak_tls_does_not_gain_dynamic_records() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    for hidden in [false, true] {
        for model in ["global-dynamic", "initial-exec"] {
            let source = if hidden {
                GETTER.replace("weak", "weak, visibility(\"hidden\")")
            } else {
                GETTER.to_string()
            };
            let object = t.obj(
                "weak.c",
                &source,
                &["-O1", "-fPIC", &format!("-ftls-model={model}")],
            );
            for loader in [false, true] {
                let image = t.path("image");
                let mut command = Command::new(bald_executable());
                command
                    .env("BALD_CACHE", "off")
                    .args(["--no-fork", "-pie", "-e", "get"]);
                if loader {
                    command.args([
                        "--dynamic-linker=/runtime/loader",
                        "-z",
                        "nodynamic-undefined-weak",
                    ]);
                }
                output_ok(
                    command.arg(&object).arg("-o").arg(&image),
                    "link local weak TLS",
                );
                let records = readelf_stdout(&["-rW"], &image);
                assert!(!records.contains("hook"), "{records}");
            }
        }
    }
}

#[test]
fn imported_tls_index_without_interpreter_keeps_both_records_and_the_plt() {
    if !available("clang") {
        eprintln!("skipping: clang required for RISC-V TLS objects");
        return;
    }
    let t = TestDir::new();
    let mut objects = Vec::new();
    for (name, source) in [
        (
            "provider",
            "__thread int hook = 42; void *__tls_get_addr(void *p) { return p; }",
        ),
        (
            "consumer",
            "extern __thread int hook; int *get(void) { return &hook; }",
        ),
    ] {
        let path = t.path(&format!("{name}.c"));
        std::fs::write(&path, source).unwrap();
        let object = t.path(&format!("{name}.o"));
        output_ok(
            Command::new("clang")
                .args(["--target=riscv64-linux-gnu", "-fPIC", "-O1", "-c"])
                .arg(&path)
                .arg("-o")
                .arg(&object),
            "compile RISC-V TLS fixture",
        );
        objects.push(object);
    }
    let provider = t.path("provider.so");
    let reference = reference_lld_path(Flavor::LdLld);
    output_ok(
        Command::new(&reference)
            .arg("-shared")
            .arg(&objects[0])
            .arg("-o")
            .arg(&provider),
        "link RISC-V provider",
    );
    for linker in [reference, bald_executable()] {
        for interpreter in [false, true] {
            let image = t.path("consumer");
            let mut command = Command::new(&linker);
            command.env("BALD_CACHE", "off").args(["-pie", "-e", "get"]);
            if linker == bald_executable() {
                command.arg("--no-fork");
            }
            command.arg(if interpreter {
                "--dynamic-linker=/runtime/loader"
            } else {
                "--no-dynamic-linker"
            });
            output_ok(
                command
                    .arg(&objects[1])
                    .arg(&provider)
                    .arg("-o")
                    .arg(&image),
                "link RISC-V imported tls_index",
            );
            let records = readelf_stdout(&["-rW"], &image);
            let (dynamic, plt) = records
                .split_once("Relocation section '.rela.plt'")
                .unwrap();
            assert!(dynamic.contains("R_RISCV_TLS_DTPMOD64"), "{records}");
            assert!(dynamic.contains("R_RISCV_TLS_DTPREL64"), "{records}");
            assert!(plt.contains("R_RISCV_JUMP_SLOT"), "{records}");
            assert!(!plt.contains("TLS_"), "{records}");
        }
    }
}
