//! GCC-driven programs bald links as `ld.bfd` with `--wrap`: a `PROVIDE` of
//! the wrapped symbol and a versioned shared reference keep the real
//! definition.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::have;

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["gcc"]) {
        eprintln!("skipping: needs gcc on an x86-64 Linux ELF host");
        return false;
    }
    true
}

fn gnu_link(t: &GccLinks, args: &[&str]) {
    let folder = t.linker_dir("gnu", "ld.bfd", None);
    t.link(&folder, "bfd", args, "gnu.out");
    t.run(t.path("gnu.out"), &[]);
}

#[test]
fn provide_keeps_a_prior_definition_of_the_wrapped_symbol() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let main = t.obj("main", "extern int __real_x; int __wrap_x=99; int main(void){return __real_x!=10;}", &[]);
    t.write("provide.lds", "PROVIDE(x = 6);");
    for binding in ["", "__attribute__((weak))", "__attribute__((visibility(\"hidden\")))"] {
        let definition = t.obj("def", &format!("{binding} int x=10;"), &[]);
        gnu_link(&t, &[&main, &definition, "provide.lds", "-Wl,--wrap=x"]);
    }
}

#[test]
fn versioned_shared_reference_reaches_the_real_definition() {
    if !ready() {
        return;
    }
    let t = GccLinks::new();
    let provider = t.obj("provider", "int x(void){return 3;}", &[]);
    t.write("v.map", "V1 { global: x; local: *; };");
    t.run("gcc", &["-shared", &provider, "-Wl,--version-script=v.map", "-o", "libv.so"]);
    let consumer = t.obj("consumer", "int x(void); int call(void){return x();}", &[]);
    t.run("gcc", &["-shared", &consumer, "-L.", "-lv", "-o", "libcsm.so"]);
    let main = t.obj(
        "main",
        "int call(void); int x(void); int __real_x(void); int __wrap_x(void){return 1000+__real_x();} \
         int main(void){return call()!=3 || x()!=1003;}",
        &[],
    );
    gnu_link(&t, &[&main, "./libcsm.so", "./libv.so", "-Wl,--wrap=x"]);
}
