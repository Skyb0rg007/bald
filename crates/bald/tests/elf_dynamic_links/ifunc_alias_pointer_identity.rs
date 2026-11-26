//! A PIC library's hidden IFUNC and its exported alias: whether `dlsym` of
//! the alias, the library's own address-of and its stored pointer agree.
//! Pinned LLD 23 returns unequal pointers for a hidden alias, so each
//! frontend is compared with its corresponding runtime reference.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use std::path::Path;
use std::process::Command;

const LIBRARY: &str = r#"
static int implementation(void) { return 41; }
static void *pick(void) { return implementation; }
int local(void) __attribute__((ifunc("pick")));
__asm__(".hidden local");
int public(void) __attribute__((alias("local")));
void *address(void) { return local; }
void *stored = local;
int call(void) { return local(); }
"#;

const LOADER: &str = r#"
#include <dlfcn.h>
int main(int argc, char **argv) {
  void *h = dlopen(argv[1], RTLD_NOW);
  if (!h) return 90;
  void *p = dlsym(h, "public");
  void *(*address)(void) = dlsym(h, "address");
  void **stored = dlsym(h, "stored");
  int (*call)(void) = dlsym(h, "call");
  return !p || !address || !stored || !call || p != address()
      || p != *stored || call() != 41;
}
"#;

fn lld(linker: &Path) -> bool {
    linker.file_name().is_some_and(|name| name.to_string_lossy().starts_with("ld.lld"))
}

fn loader_status(t: &AsmLinks) -> Option<i32> {
    Command::new(t.path("loader")).arg(t.path("library.so")).output().unwrap().status.code()
}

#[test]
fn exported_ifunc_alias_addresses_follow_each_reference() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld 2.44");
        return;
    }
    let t = AsmLinks::new();
    let library = t.compile("cc", "library.c", &["-fPIC", "-O2"], LIBRARY);
    t.write("loader.c", LOADER);
    t.tool("cc", &["loader.c", "-ldl", "-o", "loader"]);
    for linker in t.gnu_lld_and_bald() {
        for flags in [&[][..], &["-Bsymbolic"], &["-z", "pack-relative-relocs"]] {
            t.link_to_ok(&linker, "library.so", &[&["-shared", &library][..], flags].concat(), false);
            let expected = if lld(&linker) { 1 } else { 0 };
            assert_eq!(loader_status(&t), Some(expected), "{linker:?} {flags:?}");
            let records = readelf_stdout(&["-rW"], &t.path("library.so"));
            assert!(records.contains("R_X86_64_IRELATIVE"), "{linker:?} {flags:?}: {records}");
        }
    }
}

/// Script-assigned IFUNCs have no input symbol at the alias name. Their
/// dynamic symbol must still export the resolver, not the stub. Script
/// aliases follow the same frontend-specific pointer policy as native
/// aliases.
#[test]
fn script_assigned_ifunc_alias_exports_the_resolver() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld 2.44");
        return;
    }
    let t = AsmLinks::new();
    t.write("loader.c", LOADER);
    t.tool("cc", &["loader.c", "-ldl", "-o", "loader"]);
    let scripted = t.obj(
        "scripted",
        ".text\nimplementation: mov $41,%eax\nret\n.globl local\n.type local,@gnu_indirect_function\n\
         local: lea implementation(%rip),%rax\nret\n.globl address\naddress: mov public@GOTPCREL(%rip),%rax\nret\n\
         .globl call\ncall: jmp public@PLT\n.data\n.globl stored\nstored: .quad public\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    t.write("alias.ld", "public = local;");
    for linker in t.gnu_lld_and_bald() {
        t.link_to_ok(&linker, "library.so", &["-shared", "-Bsymbolic", &scripted, "-T", "alias.ld"], false);
        let expected = if lld(&linker) { 1 } else { 0 };
        assert_eq!(loader_status(&t), Some(expected), "{linker:?}");
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("library.so"));
        let exported = symbols.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() >= 8
                && fields[3..6] == ["IFUNC", "GLOBAL", "DEFAULT"]
                && fields[6].bytes().all(|byte| byte.is_ascii_digit())
                && (fields[7] == "public" || fields[7].starts_with("public@"))
        });
        assert!(exported, "{linker:?}: {symbols}");
    }
}
