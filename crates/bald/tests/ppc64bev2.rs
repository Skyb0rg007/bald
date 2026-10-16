//! Big-endian ELFv2 uses direct entries like ppc64le and big-endian fields.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

const START: &str = ".abiversion 2\n.text\n.globl _start\n_start:\n lis 2,.TOC.@ha\n addi 2,2,.TOC.@l\n bl entry\n nop\n li 0,1\n sc\n";

fn tools() -> bool {
    if available("powerpc64-linux-gnu-gcc") && available("qemu-ppc64-static") {
        true
    } else {
        eprintln!("skipping: big-endian PPC64 compiler or QEMU unavailable");
        false
    }
}
fn compile(t: &TestDir, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = t.path(name);
    let object = src.with_extension("o");
    std::fs::write(&src, source).unwrap();
    let mut command = Command::new(compiler);
    if compiler.starts_with("clang") {
        command.arg("--target=powerpc64-linux-musl");
    }
    output_ok(
        command
            .args(["-mabi=elfv2", "-O2", "-c"])
            .args(flags)
            .arg(src)
            .arg("-o")
            .arg(&object),
        "PPC64 ELFv2 compiler",
    );
    object
}
fn run(image: &Path) {
    let result = Command::new("qemu-ppc64-static")
        .args(["-cpu", "power10"])
        .arg(image)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(42),
        "{}: {result:?}",
        image.display()
    );
}

#[test]
fn direct_calls_toc_got_function_pointers_and_partial_links_run() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let start = compile(&t, "powerpc64-linux-gnu-gcc", "start.s", START, &[]);
    for compiler in ["powerpc64-linux-gnu-gcc", "clang"] {
        if !available(compiler) {
            continue;
        }
        for flags in [&["-mcpu=power8"][..], &["-mcpu=power10", "-mpcrel"][..]] {
            let library = compile(
                &t,
                compiler,
                "library.c",
                r#"
volatile long first=20;
__attribute__((noinline)) long helper(long n) { return first+n; }
"#,
                flags,
            );
            let main = compile(
                &t,
                compiler,
                "main.c",
                r#"
extern long helper(long);
volatile long second=22;
long (*volatile pointer)(long)=helper;
long entry(void) { return pointer(second)==helper(second) ? pointer(second) : 1; }
"#,
                flags,
            );
            for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
                let partial = t.path("partial.o");
                output_ok(
                    Command::new(&linker)
                        .args(["-r", "-o"])
                        .arg(&partial)
                        .args([&main, &library]),
                    "PPC64 partial link",
                );
                let header = readelf_stdout(&["-h"], &partial);
                assert!(
                    header.contains("big endian") && header.contains("abiv2"),
                    "{header}"
                );
                for combine in [false, true] {
                    let image = t.path("program");
                    let mut command = Command::new(&linker);
                    command
                        .args(["--gc-sections", "--emit-relocs", "-o"])
                        .arg(&image)
                        .arg(&start);
                    if combine {
                        command.arg(&partial);
                    } else {
                        command.args([&main, &library]);
                    }
                    output_ok(&mut command, "PPC64 ELFv2 link");
                    run(&image);
                }
            }
        }
    }
}

#[test]
fn abi_unspecified_inputs_do_not_override_an_explicit_elfv2_input() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let start = compile(&t, "powerpc64-linux-gnu-gcc", "start.s", START, &[]);
    let mut data = std::fs::read(&start).unwrap();
    data[48..52].fill(0);
    std::fs::write(&start, data).unwrap();
    let main = compile(
        &t,
        "powerpc64-linux-gnu-gcc",
        "main.c",
        "long entry(void){return 42;}",
        &[],
    );
    let image = t.path("abi-zero");
    output_ok(
        Command::new(bald_executable())
            .arg("-o")
            .arg(&image)
            .args([start, main]),
        "ABI-zero then ELFv2",
    );
    assert!(readelf_stdout(&["-h"], &image).contains("abiv2"));
    run(&image);
}

/// Optional libc coverage uses a real ELFv2 musl sysroot; no files from the
/// installed ELFv1 glibc cross sysroot may enter these links.
#[test]
fn musl_static_dynamic_tls_and_cross_dso_calls() {
    if !tools() {
        return;
    }
    let Some(root) = std::env::var_os("BALD_PPC64BE_MUSL_ROOT").map(PathBuf::from) else {
        eprintln!("skipping: set BALD_PPC64BE_MUSL_ROOT to an ELFv2 musl sysroot");
        return;
    };
    let t = TestDir::new();
    let include = format!("-I{}", root.join("include").display());
    for power10 in [false, true] {
        let mut flags = vec!["-fPIC", "-nostdinc", &include];
        if power10 {
            flags.extend(["-mcpu=power10", "-mpcrel"]);
        }
        let library = compile(
            &t,
            "powerpc64-linux-gnu-gcc",
            "library.c",
            r#"
__thread int in_dso=21;
int shared_data=20;
__attribute__((noinline)) int shared_function(void) { return in_dso+shared_data+1; }
"#,
            &flags,
        );
        let shared = t.path("libpayload.so");
        output_ok(
            Command::new(bald_executable())
                .args(["-shared", "-soname", "libpayload.so", "-o"])
                .arg(&shared)
                .arg(&library),
            "ELFv2 DSO",
        );
        let main = compile(
            &t,
            "powerpc64-linux-gnu-gcc",
            "main.c",
            r#"
#include <stdio.h>
#include <pthread.h>
__thread int local=41;
extern int shared_function(void);
static void *worker(void *p) { (void)p; return (void*)(long)(++local==42 && shared_function()==42); }
int main(void) { pthread_t thread; void *result; if(pthread_create(&thread,0,worker,0)) return 1;
 pthread_join(thread,&result); if(result!=(void*)1 || local!=41) return 2;
 for(int i=0;i<3;i++) if(shared_function()!=42) return 3; puts("elfv2-be ok"); return 42; }
"#,
            &flags,
        );
        for mode in ["static", "static-pie", "dynamic"] {
            let dynamic = mode == "dynamic";
            let image = t.path("musl-program");
            let mut command = Command::new(bald_executable());
            command
                .arg("-o")
                .arg(&image)
                .arg(root.join(if mode == "static-pie" {
                    "lib/rcrt1.o"
                } else {
                    "lib/crt1.o"
                }))
                .arg(root.join("lib/crti.o"))
                .arg(&main);
            if dynamic {
                command
                    .args(["-pie", "-dynamic-linker"])
                    .arg(root.join("lib/libc.so"))
                    .arg(&shared)
                    .arg(root.join("lib/libc.so"))
                    .arg("-rpath")
                    .arg(t.dir.path());
            } else {
                command
                    .args(["-static"])
                    .arg(&library)
                    .arg(root.join("lib/libc.a"));
            }
            if mode == "static-pie" {
                command.args(["-pie", "--no-dynamic-linker"]);
            }
            if !dynamic {
                command.env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", "16384");
            }
            command.arg(root.join("lib/crtn.o"));
            output_ok(&mut command, "ELFv2 musl link");
            run(&image);
        }
    }
}

#[test]
fn static_ifunc_address_and_call_stubs_have_big_endian_fields() {
    if !tools() {
        return;
    }
    let t = TestDir::new();
    let start = compile(&t, "powerpc64-linux-gnu-gcc", "start.s", START, &[]);
    for flags in [&[][..], &["-mcpu=power10", "-mpcrel"][..]] {
        let object = compile(
            &t,
            "powerpc64-linux-gnu-gcc",
            "ifunc.c",
            r#"
struct Rela { unsigned long offset, info; long addend; };
extern struct Rela __rela_iplt_start[], __rela_iplt_end[];
static volatile int value=42;
static int implementation(void) { return value; }
static void *resolve(void) { return implementation; }
int selected(void) __attribute__((ifunc("resolve")));
int (*volatile pointer)(void)=selected;
long entry(void) {
 for(struct Rela *r=__rela_iplt_start;r!=__rela_iplt_end;r++) {
  void *(*resolver)(void)=(void*)r->addend; *(void**)r->offset=resolver();
 }
 return selected()==42 && pointer()==42 ? 42 : 1;
}
"#,
            flags,
        );
        let image = t.path("ifunc");
        output_ok(
            Command::new(bald_executable())
                .args(["-static", "-o"])
                .arg(&image)
                .args([&start, &object]),
            "ELFv2 IFUNC link",
        );
        assert!(readelf_stdout(&["-r"], &image).contains("R_PPC64_IRELATIVE"));
        run(&image);
    }
}

#[test]
fn llvm_lto_generates_big_endian_elfv2_objects() {
    if !tools() {
        return;
    }
    let (bin, lib) = bald_test_support_lto::llvm_toolchain();
    let t = TestDir::new();
    let start = compile(&t, "powerpc64-linux-gnu-gcc", "start.s", START, &[]);
    for mode in ["-flto", "-flto=thin"] {
        let object = compile(
            &t,
            bin.join("clang").to_str().unwrap(),
            "lto.c",
            "long entry(void) { return 42; }",
            &[mode, "--target=powerpc64-linux-musl"],
        );
        let image = t.path("lto");
        output_ok(
            Command::new(bald_executable())
                .arg("-plugin")
                .arg(lib.with_file_name("LLVMgold.so"))
                .arg("-o")
                .arg(&image)
                .args([&start, &object]),
            "ELFv2 LTO link",
        );
        assert!(readelf_stdout(&["-h"], &image).contains("abiv2"));
        run(&image);
    }
}
