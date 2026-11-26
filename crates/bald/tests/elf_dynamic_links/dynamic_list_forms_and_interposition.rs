//! `-Bsymbolic` shared libraries with dynamic-list forms export the symbols
//! GNU ld 2.44 and LLD export, and an `LD_PRELOAD` provider interposes the
//! same references at run time.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use std::path::{Path, PathBuf};
use std::process::Command;

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return false;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return false;
    }
    true
}

/// Build `main` against the library `image` and run it with `preload`.
fn run_preloaded(t: &AsmLinks, main: &str, image: &str, preload: &Path) -> String {
    output_ok(
        Command::new("clang").current_dir(t.path("")).arg(main).arg(t.path(image)).args(["-o", "program"]),
        "clang",
    );
    let run = output_ok(Command::new(t.path("program")).env("LD_PRELOAD", preload), "program");
    String::from_utf8_lossy(&run.stdout).into_owned()
}

/// (reference, bald) pairs: GNU ld's alone when `gnu_only`.
fn pairs(t: &AsmLinks, gnu_only: bool) -> Vec<(PathBuf, PathBuf)> {
    let [gnu, lld, bald_gnu, bald_lld] = t.gnu_lld_and_bald();
    let mut pairs = vec![(gnu, bald_gnu)];
    if !gnu_only {
        pairs.push((lld, bald_lld));
    }
    pairs
}

#[test]
fn dynamic_list_forms_match_exports_and_native_interposition() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.compile(
        "clang",
        "dynamic.c",
        &["-fPIC"],
        "int counter=5; int chosen(void){return 7;}\nint call(void){return chosen()+counter;}\n",
    );
    let override_obj = t.compile("clang", "override.c", &["-fPIC"], "int counter=11; int chosen(void){return 13;}\n");
    t.link_to_ok(&gnu_ld(), "override.so", &["-shared", &override_obj], false);
    t.write("main.c", "#include <stdio.h>\nint call(void);int main(void){printf(\"%d\\n\",call());}\n");
    let list = t.path("dynamic.list").display().to_string();
    for (option, contents) in [
        ("--dynamic-list", Some("{ chosen; };")),
        ("--dynamic-list", Some("{ cho*; };")),
        ("--dynamic-list", Some("{ \"chosen\"; };")),
        ("--dynamic-list", Some("{ \"cho*\"; };")),
        ("--dynamic-list", Some("{ counter; };")),
        ("--dynamic-list", Some("{ chosen; counter; };")),
        ("--export-dynamic-symbol-list", Some("{ chosen; };")),
        ("--export-dynamic-symbol", None),
        ("--dynamic-list-data", None),
    ] {
        let flag = match contents {
            Some(contents) => {
                t.write("dynamic.list", contents);
                format!("{option}={list}")
            }
            None if option == "--export-dynamic-symbol" => format!("{option}=chosen"),
            None => option.to_owned(),
        };
        for (reference, bald) in pairs(&t, option == "--dynamic-list-data") {
            let outcomes = [(&reference, "reference.so"), (&bald, "bald.so")].map(|(linker, image)| {
                if !t.link_to(linker, image, &["-shared", "-Bsymbolic", &flag, &obj], false).status.success() {
                    return None;
                }
                let mut exported: Vec<_> = Image::read(&t.path(image))
                    .symbol_records(true)
                    .into_iter()
                    .filter(|(name, _)| ["counter", "chosen", "call"].contains(&name.as_str()))
                    .map(|(name, symbol)| (name, symbol.kind, symbol.bind))
                    .collect();
                exported.sort();
                Some((exported, run_preloaded(&t, "main.c", image, &t.path("override.so"))))
            });
            assert_eq!(outcomes[0], outcomes[1], "{flag} {}", bald.display());
        }
    }
}

#[test]
fn generated_cpp_lists_preserve_pointer_and_call_binding() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj(
        "cpp",
        ".text\n.globl _Znwm,exported_call\n.type _Znwm,@function\n\
         _Znwm:mov $17,%eax;ret\n.type exported_call,@function\n\
         exported_call:call _Znwm;ret\n.data\n.globl _ZTI1A,ptr\n\
         .type _ZTI1A,@object\n.size _ZTI1A,8\n_ZTI1A:.quad 31\nptr:.quad _ZTI1A\n",
    );
    let override_obj = t.obj(
        "override-cpp",
        ".text\n.globl _Znwm\n.type _Znwm,@function\n_Znwm:mov $29,%eax;ret\n.data\n.globl _ZTI1A\n\
         .type _ZTI1A,@object\n.size _ZTI1A,8\n_ZTI1A:.quad 43\n",
    );
    t.link_to_ok(&gnu_ld(), "override.so", &["-shared", &override_obj], false);
    t.write(
        "cpp-main.c",
        "#include <stdio.h>\nlong exported_call(void);extern long *ptr;\n\
         int main(void){printf(\"%ld %ld\\n\",exported_call(),*ptr);}\n",
    );
    for flags in [
        &[][..],
        &["--dynamic-list-cpp-new"],
        &["--dynamic-list-cpp-typeinfo"],
        &["--dynamic-list-cpp-new", "--dynamic-list-cpp-typeinfo"],
    ] {
        for (reference, bald) in pairs(&t, !flags.is_empty()) {
            let values = [(&reference, "reference.so"), (&bald, "bald.so")].map(|(linker, image)| {
                t.link_to_ok(linker, image, &[&["-shared", "-Bsymbolic"], flags, &[&obj]].concat(), false);
                run_preloaded(&t, "cpp-main.c", image, &t.path("override.so"))
            });
            assert_eq!(values[0], values[1], "{flags:?} {}", bald.display());
        }
    }
}
