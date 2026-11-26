//! `extern "C++"` version-script patterns in each reference's documented
//! demangled spelling: GNU ld 2.44 writes `A<B<int> >` and
//! `decltype(nullptr)`, LLD 23 `A<B<int>>` and `std::nullptr_t`.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;

#[test]
fn each_personality_matches_its_references_cxx_spelling() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld 2.44");
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj("cpp", ".text\n.globl _Z1f1AI1BIiEE, _Z1fDn\n_Z1f1AI1BIiEE: ret\n_Z1fDn: ret\n");
    for linker in t.gnu_lld_and_bald() {
        let lld = linker.file_name().is_some_and(|name| name.to_string_lossy().starts_with("ld.lld"));
        let patterns = if lld {
            "\"f(A<B<int>>)\"; \"f(std::nullptr_t)\";"
        } else {
            "\"f(A<B<int> >)\"; \"f(decltype(nullptr))\";"
        };
        t.write("v.map", &format!("V {{ global: extern \"C++\" {{ {patterns} }}; local: *; }};"));
        t.link_ok(&linker, &["-shared", &object, "--version-script=v.map", "--no-undefined-version"]);
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
        for name in ["_Z1f1AI1BIiEE@@V", "_Z1fDn@@V"] {
            assert!(symbols.contains(name), "{linker:?} {name}: {symbols}");
        }
    }
}
