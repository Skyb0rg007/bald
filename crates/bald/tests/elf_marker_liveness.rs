//! Weak marker liveness must survive bounded-name and fallback queries.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn collected_and_retained_markers_cover_the_64_name_boundary() {
    if !elf_x86_64_host() {
        return;
    }
    for count in [1, 63, 64, 65] {
        let mut t = TestDir::new();
        let mut source = String::from(".text\n.globl _start\n_start:\n");
        for index in 0..count {
            let retained = count == 64 || (count != 1 && index % 3 == 0);
            if retained {
                source.push_str(&format!("mov value_{index}(%rip),%eax\n"));
            }
            source.push_str(&format!(
                ".weak __start_marker_{index}\nlea __start_marker_{index}(%rip),%rax\n\
                 test %rax,%rax\n{} fail\n",
                if retained { "jz" } else { "jnz" }
            ));
        }
        source.push_str(
            "mov $42,%edi\nmov $60,%eax\nsyscall\nfail:mov $1,%edi\nmov $60,%eax\nsyscall\n",
        );
        for index in 0..count {
            source.push_str(&format!(
                ".section marker_{index},\"aw\",@progbits\nvalue_{index}:.long 37\n"
            ));
        }
        source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        // Earlier matching sections are all dead. A later file's live match
        // must still define the marker, including when all 64 bits are set.
        let mut dead = String::new();
        for index in 0..count {
            dead.push_str(&format!(
                ".section marker_{index},\"aw\",@progbits\n.long 91\n"
            ));
        }
        dead.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        t.compile("dead.s", &dead, &[]);
        t.compile("markers.s", &source, &[]);
        let lld = t.path("ld.lld");
        make_file_link(bald_executable(), &lld).unwrap();
        for linker in [bald_executable(), lld, "ld".into()] {
            let image = t.path("image");
            let mut command = Command::new(&linker);
            command
                .env("BALD_CACHE", "off")
                .args(["--gc-sections", "-z", "start-stop-gc"])
                .args(&t.objects)
                .arg("-o")
                .arg(&image);
            output_ok(&mut command, "link marker liveness boundary");
            assert_eq!(
                run(&image).status.code(),
                Some(42),
                "count={count}, linker={linker:?}"
            );
        }
    }
}

#[test]
fn markers_demanded_only_by_a_shared_library_cover_both_search_paths() {
    if !elf_x86_64_host() || !std::path::Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
        return;
    }
    for count in [1, 64, 65] {
        let mut t = TestDir::new();
        let mut source = String::from("int probe(void) { long n = 0;\n");
        let mut sections = String::new();
        for i in 0..count {
            source.push_str(&format!(
                "extern int __start_bound_{i}[], __stop_bound_{i}[];\n\
                 n += __stop_bound_{i} - __start_bound_{i};\n"
            ));
            sections.push_str(&format!(".section bound_{i},\"aw\",@progbits\n.long 19\n"));
        }
        source.push_str(&format!("return n == {count} ? 42 : 1; }}\n"));
        let object = t.obj("probe.c", &source, &["-fPIC"]);
        let library = t.path("libmarkers.so");
        output_ok(
            Command::new("ld")
                .arg("-shared")
                .arg(&object)
                .arg("-o")
                .arg(&library),
            "link marker-demanding shared library",
        );
        t.compile("bounds.s", &sections, &[]);
        t.compile(
            "entry.s",
            ".text\n.globl _start\n_start: call probe@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
            &[],
        );
        let lld = t.path("ld.lld");
        make_file_link(bald_executable(), &lld).unwrap();
        for linker in [bald_executable(), lld, "ld".into()] {
            let image = t.path("image");
            output_ok(
                Command::new(&linker)
                    .env("BALD_CACHE", "off")
                    .args(["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"])
                    .args(&t.objects)
                    .arg(&library)
                    .arg("-rpath")
                    .arg(t.dir.path())
                    .arg("-o")
                    .arg(&image),
                "link DSO-demanded marker definitions",
            );
            assert_eq!(
                run(&image).status.code(),
                Some(42),
                "count={count}, linker={linker:?}"
            );
        }
    }
}

#[test]
fn collected_weak_markers_keep_shared_definitions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let libobj = t.obj("lib.c", "int arr[3]={5,6,7}; extern int __start_myset[] __attribute__((alias(\"arr\"))); asm(\".globl __stop_myset\\n.set __stop_myset,arr+12\"); int lfun(void){return 0;}\n", &["-fPIC"]);
    let library = t.path("libmarkers.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(&libobj)
            .arg("-o")
            .arg(&library),
        "link marker provider",
    );
    let object = t.obj("main.c", "extern int __start_myset[] __attribute__((weak)); extern int __stop_myset[] __attribute__((weak)); static __attribute__((section(\"myset\"),used)) int me=1; int lfun(void); int main(void){int n=0; for(int *q=__start_myset;q<__stop_myset;q++)n+=*q; return n==18 ? lfun() : 1;}\n", &["-fPIC"]);
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for mode in ["-pie", "-no-pie"] {
        let image = t.path("markers");
        output_ok(
            Command::new("clang")
                .arg(format!("-fuse-ld={}", lld.display()))
                .arg(mode)
                .arg(&object)
                .arg(&library)
                .arg("-Wl,--gc-sections")
                .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
                .arg("-o")
                .arg(&image),
            "link collected markers",
        );
        assert_eq!(run(&image).status.code(), Some(0));
    }
}
