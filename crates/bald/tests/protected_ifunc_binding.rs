#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFINITION: &str = "static int impl(void){return 7;} static void *res(void){return (void*)impl;} \
    __attribute__((visibility(\"protected\"))) int prot(void) __attribute__((ifunc(\"res\")));";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}
fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}
fn compile(dir: &Path, compiler: &str, target: Option<&str>, name: &str, source: &str) -> PathBuf {
    let path = dir.join(format!("{name}.c"));
    let object = dir.join(format!("{name}.o"));
    std::fs::write(&path, source).unwrap();
    let mut command = Command::new(compiler);
    if let Some(target) = target {
        command.arg(format!("--target={target}"));
    }
    checked(command.args(["-O1", "-fPIC", "-fno-asynchronous-unwind-tables", "-c"]).arg(path).arg("-o").arg(&object));
    object
}

#[test]
fn gnu_ppc_loader_bound_ifunc_word_does_not_allocate_a_local_resolver_slot() {
    if !have("clang") || !have("readelf") {
        return;
    }
    let gnu = have("powerpc64le-linux-gnu-ld").then_some(PathBuf::from("powerpc64le-linux-gnu-ld"));
    for (target, emulation, record) in [
        ("powerpc-linux-gnu", "elf32ppclinux", "R_PPC_ADDR32"),
        ("powerpc64le-linux-gnu", "elf64lppc", "R_PPC64_ADDR64"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        // A separate translation unit prevents clang folding an IFUNC address
        // to an ordinary alias or a canonical stub before the linker sees it.
        let pointers =
            compile(dir.path(), "clang", Some(target), "pointers", "extern int prot(void); void *word=(void*)prot;");
        for visibility in ["protected", "hidden"] {
            let definition =
                compile(dir.path(), "clang", Some(target), "definition", &DEFINITION.replace("protected", visibility));
            for policy in [None, Some("-Bsymbolic"), Some("-Bsymbolic-functions")] {
                for lld in [false, true] {
                    let reference = if lld { Some(reference_lld_path(Flavor::LdLld)) } else { gnu.clone() };
                    for (is_reference, linker) in
                        reference.iter().map(|path| (true, path)).chain([(false, &bald_executable())])
                    {
                        let image = dir.path().join("library.so");
                        let mut command = Command::new(linker);
                        command
                            .args(["-m", emulation, "-shared", "-o"])
                            .arg(&image)
                            .arg(&definition)
                            .arg(&pointers)
                            .args(policy);
                        if !is_reference {
                            command
                                .arg(if lld { "--personality=lld" } else { "--personality=gnu" })
                                .env("BALD_CACHE", "0");
                        }
                        checked(&mut command);
                        let relocs = checked(Command::new("readelf").arg("-rW").arg(&image));
                        if visibility == "protected" {
                            let symbols = checked(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(&image));
                            let kind = if lld { "FUNC" } else { "IFUNC" };
                            assert!(
                                symbols.lines().any(|line| {
                                    line.split_whitespace().nth(3) == Some(kind) && line.ends_with(" prot")
                                }),
                                "{symbols}"
                            );
                        }
                        if lld || visibility == "hidden" || policy.is_some() {
                            assert!(
                                relocs.contains("IRELATIVE"),
                                "local resolver mapping {target} {visibility} {policy:?} lld={lld} reference={is_reference}: {relocs}"
                            );
                        } else {
                            assert!(!relocs.contains("IRELATIVE"), "{target}, reference={is_reference}: {relocs}");
                            assert!(
                                relocs.lines().any(|line| line.contains(record) && line.contains(" prot")),
                                "{relocs}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn ppc64_mixed_ifunc_calls_got_loads_and_words_keep_their_function_addresses() {
    if !have("powerpc64le-linux-gnu-gcc") || !have("qemu-ppc64le") {
        return;
    }
    let prefix = std::env::var_os("BALD_TEST_SYSROOT_PREFIX").map(PathBuf::from).unwrap_or_default();
    let sysroot = prefix.join("usr/powerpc64le-linux-gnu");
    let sysroot =
        if sysroot.join("lib/ld64.so.2").exists() { sysroot } else { PathBuf::from("/usr/powerpc64le-linux-gnu") };
    if !sysroot.join("lib/ld64.so.2").exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let definition = compile(dir.path(), "powerpc64le-linux-gnu-gcc", None, "definition", DEFINITION);
    let uses = compile(
        dir.path(),
        "powerpc64le-linux-gnu-gcc",
        None,
        "uses",
        "extern int prot(void); void *word=(void*)prot; int call_prot(void){return prot();} void *address(void){return (void*)prot;}",
    );
    let main = dir.path().join("main.c");
    std::fs::write(&main, "extern int prot(void),call_prot(void); extern void *word,*address(void); int main(void){return word==(void*)prot && address()==(void*)prot && call_prot()==7 ? 0:1;}").unwrap();
    for lld in [false, true] {
        let reference = if lld { reference_lld_path(Flavor::LdLld) } else { PathBuf::from("powerpc64le-linux-gnu-ld") };
        for linker in [reference, bald_executable()] {
            for policy in [None, Some("-Bsymbolic"), Some("-Bsymbolic-functions")] {
                let library = dir.path().join("libcheck.so");
                let mut command = Command::new(&linker);
                command.args(["-shared", "-o"]).arg(&library).arg(&definition).arg(&uses).args(policy);
                if linker == bald_executable() {
                    command.arg(if lld { "--personality=lld" } else { "--personality=gnu" }).env("BALD_CACHE", "0");
                }
                checked(&mut command);
                let executable = dir.path().join("program");
                checked(
                    Command::new("powerpc64le-linux-gnu-gcc")
                        .arg("-pie")
                        .arg(&main)
                        .arg(&library)
                        .arg("-Wl,-rpath,$ORIGIN")
                        .arg("-o")
                        .arg(&executable),
                );
                checked(Command::new("qemu-ppc64le").arg("-L").arg(&sysroot).arg(&executable));
            }
        }
    }
}
