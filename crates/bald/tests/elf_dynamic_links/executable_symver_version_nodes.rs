//! GNU executable `.symver` exports obey every version node's base-name
//! rules, compared with GNU ld 2.44 and LLD 23.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::BTreeSet;

const HIDING_MAPS: [&str; 2] =
    ["VX { global: keep; }; VY { local: *; } VX;", "VX { global: keep; }; VY { global: x; } VX; VZ { local: *; } VY;"];

/// The versioned `f` and `keep` names `readelf --dyn-syms` lists in `image`.
fn versioned_exports(t: &AsmLinks, image: &str) -> BTreeSet<String> {
    let report = readelf_stdout(&["--dyn-syms", "-W"], &t.path(image));
    report
        .split_whitespace()
        .filter(|field| field.starts_with("f@") || field.starts_with("keep@"))
        .map(|field| field.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '@')).next().unwrap())
        .map(str::to_owned)
        .collect()
}

#[test]
fn named_nodes_classify_executable_symver_by_base_name() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let dependency = t.obj("dependency", ".text\n.globl dependency\n.type dependency,@function\ndependency: ret\n");
    t.link_to_ok(&gnu_ld(), "libdependency.so", &["-shared", &dependency], false);
    let object = t.obj(
        "versions",
        ".text\n.globl _start,old,new,keep\n\
         .globl x\nx: ret\n.type old,@function\n.type new,@function\n.type keep,@function\n\
         _start: call dependency@PLT; xor %edi,%edi; mov $60,%eax; syscall\n\
         old: ret\nnew: ret\nkeep: ret\n\
         .symver old,f@VX,remove\n.symver new,f@@VY,remove\n",
    );
    let maps = [
        HIDING_MAPS[0],
        HIDING_MAPS[1],
        "VX { global: keep; f; }; VY { global: x; } VX;",
        "VX { global: keep; }; VY { global: f; } VX;",
    ];
    for map in maps {
        t.write("versions.map", map);
        for mode in [&[][..], &["-pie"], &["-shared"]] {
            for dynamic in [&[][..], &["-E"]] {
                for (reference, bald) in
                    [(gnu_ld(), t.bald("ld.bfd")), (reference_lld_path(Flavor::LdLld), t.bald("ld.lld"))]
                {
                    let why = format!("{map} {mode:?} {dynamic:?} {}", bald.display());
                    let args =
                        [mode, dynamic, &["--version-script=versions.map", &object, "libdependency.so"]].concat();
                    let exports: Vec<_> = [reference, bald.clone()]
                        .iter()
                        .map(|linker| {
                            t.link_to_ok(linker, "out", &args, false);
                            versioned_exports(&t, "out")
                        })
                        .collect();
                    assert_eq!(exports[0], exports[1], "{why}");
                    if bald.ends_with("bald")
                        && !dynamic.is_empty()
                        && mode != ["-shared"]
                        && HIDING_MAPS.contains(&map)
                    {
                        assert_eq!(exports[1], BTreeSet::from(["keep@@VX".to_owned()]), "{why}");
                    }
                }
            }
        }
    }
}

#[test]
fn hidden_versions_are_absent_from_runtime_lookup() {
    if !elf_x86_64_host() || !have(&["gcc"]) {
        return;
    }
    let t = GccLinks::new();
    t.write(
        "runtime.c",
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n\
         int old(void){return 1;} int new(void){return 2;} int keep(void){return 3;}\n\
         __asm__(\".symver old,f@VX\"); __asm__(\".symver new,f@@VY\");\n\
         int main(void){return dlvsym(RTLD_DEFAULT,\"f\",\"VX\") != 0 || dlvsym(RTLD_DEFAULT,\"f\",\"VY\") != 0;}\n",
    );
    let linkers = [t.linker_dir("gnu", "ld.bfd", Some(&gnu_ld())), t.linker_dir("bald", "ld.bfd", None)];
    for map in HIDING_MAPS {
        t.write("runtime.map", map);
        for pie in ["-pie", "-no-pie"] {
            for folder in &linkers {
                t.link(folder, "bfd", &[pie, "-rdynamic", "runtime.c", "-Wl,--version-script=runtime.map"], "runtime");
                t.run(t.path("runtime"), &[]);
            }
        }
    }
}
