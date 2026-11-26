//! A shared library's data pointer to a definition in an SHF_EXCLUDE section:
//! GNU ld 2.44's silent zero and LLD's preemptible import.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

const LOADER: &str = r#"#include <dlfcn.h>
int main(int argc, char **argv) {
  void *library = dlopen(argv[1], RTLD_NOW);
  if (!library) return 2;
  int (*read_value)(void) = (int (*)(void))dlsym(library, "read_value");
  return read_value && read_value() == 42 ? 0 : 3;
}
"#;

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["clang", "llvm-readelf"]) {
        eprintln!("skipping: needs clang and llvm-readelf on an x86-64 Linux ELF host");
        return false;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return false;
    }
    true
}

fn relocations(t: &AsmLinks) -> String {
    let out = output_ok(Command::new("llvm-readelf").arg("-rW").arg(t.path("out")), "llvm-readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// GNU silently resolves the discarded target to image-relative zero;
/// it does not create a dynamic import that a provider could satisfy.
#[test]
fn gnu_shared_pointer_to_excluded_definition_is_image_relative_zero() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj(
        "excluded-runtime",
        ".text\n.globl read_value\nread_value:ret\n.data\n.globl pointer\npointer:.quad hidden\n\
         .section .omit,\"ae\",@progbits\n.globl hidden\nhidden:.long 17\n",
    );
    t.link_to_ok(&gnu_ld(), "out", &["-shared", &obj], false);
    let image = Image::read(&t.path("out"));
    assert!(!image.symbol_records(true).contains_key("hidden"));
    assert_eq!(image.bytes_at(image.symbol("pointer"), 8), [0; 8]);
    let relocations = relocations(&t);
    let relative = relocations.lines().any(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        words.get(2) == Some(&"R_X86_64_RELATIVE")
            && words.get(3).is_some_and(|addend| addend.trim_start_matches('0').is_empty())
    });
    assert!(relative, "{relocations}");
}

#[test]
fn lld_shared_pointer_to_excluded_definition_imports_it_for_a_provider() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj(
        "excluded-loader",
        ".text\n.globl read_value\nread_value:\nmov pointer@GOTPCREL(%rip),%rax;mov (%rax),%rax;mov (%rax),%eax;ret\n\
         .data\n.globl pointer\npointer:.quad hidden\n\
         .section .omit,\"ae\",@progbits\n.globl hidden\nhidden:.long 17\n",
    );
    let provider = t.compile("clang", "excluded-provider.c", &["-fPIC"], "int hidden=42;");
    t.link_to_ok(&gnu_ld(), "provider.so", &["-shared", &provider], false);
    t.write("loader.c", LOADER);
    output_ok(Command::new("clang").current_dir(t.path("")).args(["loader.c", "-ldl", "-o", "loader"]), "clang");
    for driver in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_to_ok(&driver, "out", &["-shared", &obj], false);
        assert_eq!(Image::read(&t.path("out")).symbol_records(true)["hidden"].shndx, 0, "{}", driver.display());
        let relocations = relocations(&t);
        let import = relocations.lines().any(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            words.get(2) == Some(&"R_X86_64_64")
                && words.get(3).is_some_and(|value| value.trim_start_matches('0').is_empty())
                && words.get(4) == Some(&"hidden")
        });
        assert!(import, "{}: {relocations}", driver.display());
        let run = Command::new(t.path("loader")).arg(t.path("out")).env("LD_PRELOAD", t.path("provider.so")).output();
        assert_eq!(run.unwrap().status.code(), Some(0), "{}", driver.display());
        assert!(!t.link(&driver, &["-shared", "-z", "defs", &obj]).status.success(), "{}", driver.display());
    }
}
