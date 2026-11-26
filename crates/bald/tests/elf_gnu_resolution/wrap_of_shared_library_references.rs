#![cfg(target_os = "linux")]
//! `--wrap` of a symbol a shared library references: GNU-personality bald
//! exports the executable's definitions under their wrapped names, so the
//! library's weak reference to `s1` (or `__real_s1`) finds `__wrap_s1` (or
//! `s1`) and no definition of its own name; bald's ld.lld exports the names
//! as written.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::have;
use std::process::Command;

#[test]
fn gnu_wrap_renames_the_dynamic_exports_a_library_references() {
    if !elf_x86_64_host() || !have(&["gcc", "nm"]) {
        eprintln!("skipping: needs gcc and nm on an x86-64 Linux ELF host");
        return;
    }
    let t = GccLinks::new();
    let modes = [(t.linker_dir("gnu", "ld.bfd", None), "bfd", 0), (t.linker_dir("lld", "ld.lld", None), "lld", 1)];
    t.write("main.c", "long s1=5, __wrap_s1=9, __real_s1=7; long *lib_s1(void); int main(){return lib_s1()!=0;}");
    for (name, renamed) in [("s1", "__wrap_s1"), ("__real_s1", "s1")] {
        t.write("lib.c", &format!("extern long {name} __attribute__((weak)); long *lib_s1(void){{return &{name};}}"));
        t.run("gcc", &["-shared", "-fPIC", "lib.c", "-o", "libl.so"]);
        for (folder, fuse, expected) in &modes {
            t.link(folder, fuse, &["main.c", "-L.", "-ll", "-Wl,-rpath,$ORIGIN,--wrap=s1"], "out");
            let status = Command::new(t.path("out")).status().unwrap();
            assert_eq!(status.code(), Some(*expected), "{name} {fuse}");
            let symbols = String::from_utf8(t.run("nm", &["-D", "out"])).unwrap();
            let (exported, absent) = if *fuse == "bfd" { (renamed, name) } else { (name, renamed) };
            assert!(symbols.contains(&format!(" {exported}\n")), "{name} {fuse}: {symbols}");
            assert!(!symbols.contains(&format!(" {absent}\n")), "{name} {fuse}: {symbols}");
        }
    }
}
