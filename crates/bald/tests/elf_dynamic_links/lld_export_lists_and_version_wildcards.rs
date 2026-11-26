//! LLD 23's `-Bsymbolic` export lists, `-Bsymbolic-functions`' data
//! exemption under each list form, and version-script wildcard precedence.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};

const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !have(&["clang"]) {
        return None;
    }
    let t = AsmLinks::new();
    t.write("exports", "{ foo; };\n");
    let linkers = [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")];
    Some((t, linkers))
}

fn read(t: &AsmLinks, image: &str, flags: &[&str]) -> String {
    readelf_stdout(flags, &t.path(image))
}

#[test]
fn lld_bsymbolic_export_lists_keep_dt_symbolic_and_a_dynamic_relocation() {
    let Some((t, linkers)) = setup() else { return };
    let provider = t.obj(
        "provider",
        ".text\n.globl foo,probe\n.type foo,@function\n\
         foo: mov $7,%eax\nret\n.type probe,@function\nprobe: jmp foo@PLT\n",
    );
    let main = t.obj(
        "interposer",
        ".text\n.globl foo,_start\n.type foo,@function\n\
         foo: mov $3,%eax\nret\n_start: call probe@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
    );
    let runs = elf_x86_64_host() && Path::new(LOADER).exists();
    for flag in ["--export-dynamic-symbol=foo", "--export-dynamic-symbol-list=exports", "--dynamic-list=exports"] {
        for linker in &linkers {
            let why = format!("{flag} {}", linker.display());
            t.link_to_ok(linker, "provider.so", &["-shared", "-Bsymbolic", flag, &provider], false);
            assert!(read(&t, "provider.so", &["-rW"]).contains("foo"), "{why}");
            assert!(read(&t, "provider.so", &["-dW"]).contains("SYMBOLIC"), "{why}");
            if runs {
                let args = ["--dynamic-linker", LOADER, "-rpath", "$ORIGIN", &main, "provider.so"];
                t.link_to_ok(&linkers[0], "image", &args, false);
                assert_eq!(t.exit_code("image"), Some(7), "{why}");
            }
        }
    }
}

#[test]
fn lld_bsymbolic_functions_data_exemption_depends_on_the_list_form() {
    let Some((t, linkers)) = setup() else { return };
    let object = t.obj(
        "data",
        ".text\n.globl foo,probe\nfoo:ret\nprobe: mov data@GOTPCREL(%rip),%rax\nret\n.data\n\
         .globl data\n.type data,@object\ndata:.long 4\n",
    );
    for (flag, preemptible) in [
        ("--export-dynamic-symbol=foo", true),
        ("--export-dynamic-symbol-list=exports", true),
        ("--dynamic-list=exports", false),
    ] {
        for linker in &linkers {
            t.link_to_ok(linker, "data.so", &["-shared", "-Bsymbolic-functions", flag, &object], false);
            let relocations = read(&t, "data.so", &["-rW"]);
            assert_eq!(relocations.contains("GLOB_DAT"), preemptible, "{flag} {}", linker.display());
        }
    }
}

#[test]
fn lld_version_wildcards_and_exact_names_take_precedence_as_in_lld() {
    let Some((t, linkers)) = setup() else { return };
    let object = t.obj("versioned", ".text\n.globl foo,foobar,exact\nfoo: ret\nfoobar: ret\nexact: ret\n");
    for script in [
        "V1 { global: foo*; exact; }; V2 { local: f*; };",
        "V1 { local: f*; }; V2 { global: foo*; exact; };",
        "V1 { global: foo*; exact; }; V2 { local: *; };",
    ] {
        t.write("versions", script);
        let exported = linkers.each_ref().map(|linker| {
            t.link_to_ok(linker, "versioned.so", &["-shared", "--version-script=versions", &object], false);
            let names = read(&t, "versioned.so", &["--dyn-syms", "-W"]);
            let defaults: Vec<_> = names
                .lines()
                .filter_map(|row| row.split_whitespace().nth(7))
                .map(|name| match name.split_once("@@V") {
                    Some((name, version)) if version.len() == 1 && version.as_bytes()[0].is_ascii_digit() => name,
                    _ => name,
                })
                .collect();
            ["foo", "foobar", "exact"].map(|name| defaults.contains(&name))
        });
        assert_eq!(exported[1], exported[0], "{script}");
    }
}
