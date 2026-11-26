//! ELF driver options compared with GNU ld 2.44 and LLD: retained and
//! exported symbols, `-static` positions, version nodes and their symbols,
//! dynamic flags, section headers, BTI reports and `--just-symbols`.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const STACK: &str = "\n.section .note.GNU-stack,\"\",@progbits\n";
const PT_GNU_RELRO: u32 = 0x6474_e552;

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    let t = AsmLinks::new();
    obj(&t, "entry", ".text\n.globl _start\n_start: ret\n");
    Some(t)
}

fn obj(t: &AsmLinks, name: &str, source: &str) -> String {
    t.obj(name, &format!("{source}{STACK}"))
}

/// The reference linker and bald, as GNU ld or as LLD.
fn pair(t: &AsmLinks, lld: bool) -> [PathBuf; 2] {
    if lld { [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] } else { [gnu_ld(), t.bald("bald")] }
}

fn fails(t: &AsmLinks, linker: &Path, args: &[&str]) -> bool {
    !t.link(linker, args).status.success()
}

/// `readelf` rows of `out`'s `.symtab`, or `.dynsym`, by name: value, size,
/// type, binding and section index.
fn symbols(t: &AsmLinks, dynamic: bool) -> HashMap<String, (u64, u64, String, String, String)> {
    let text = readelf_stdout(&[if dynamic { "--dyn-syms" } else { "--syms" }, "-W"], &t.path("out"));
    let text = if dynamic { text.as_str() } else { text.rsplit("Symbol table '.symtab'").next().unwrap() };
    text.lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let numbered = fields.first()?.strip_suffix(':')?.bytes().all(|byte| byte.is_ascii_digit());
            if !numbered || fields.len() < 8 {
                return None;
            }
            let value = u64::from_str_radix(fields[1], 16).ok()?;
            let row = (value, fields[2].parse().ok()?, fields[3].into(), fields[4].into(), fields[6].into());
            Some((fields[7].to_owned(), row))
        })
        .collect()
}

#[test]
fn retain_symbols_file_does_not_hide_dynamic_exports() {
    let Some(t) = setup() else { return };
    let object = obj(&t, "exports", ".data\n.globl keep,other\nkeep: .quad 1\nother: .quad 2\n");
    t.write("retain", "keep\n");
    t.write("versions", "V1 { global: keep; other; };");
    for lld in [false, true] {
        for (script, exported) in [(&[][..], "other"), (&["--version-script=versions"][..], "other@@V1")] {
            for linker in pair(&t, lld) {
                t.link_ok(&linker, &[&["-shared", &object, "--retain-symbols-file=retain"], script].concat());
                let why = format!("{} {script:?}", linker.display());
                assert!(symbols(&t, true).contains_key(exported), "{why}");
                assert!(!symbols(&t, false).contains_key("other"), "{why}");
                assert!(symbols(&t, false).contains_key("keep"), "{why}");
            }
        }
    }
}

/// GNU's default executable retains static output selection.
#[test]
fn static_is_positional() {
    let Some(t) = setup() else { return };
    t.dso(&gnu_ld(), "libfoo", ".data\n.globl foo\nfoo: .quad 7\n");
    t.write("script", "INPUT(-lfoo)");
    t.write("deps.c", "#pragma comment(lib, \"foo\")\nint dep;\n");
    output_ok(
        Command::new("clang").current_dir(t.path("")).args(["-fms-extensions", "-c", "deps.c", "-o", "deps.o"]),
        "clang deps.c",
    );
    let modes: [&[&str]; 4] =
        [&[], &["-shared"], &["--no-dynamic-linker"], &["--dynamic-linker=/lib64/ld-linux-x86-64.so.2"]];
    for lld in [false, true] {
        let mut tails: Vec<&[&str]> = vec![&["libfoo.so"], &["-L.", "-lfoo"], &["-L.", "script"]];
        if lld {
            tails.push(&["-L.", "deps.o"]);
        }
        for tail in &tails {
            for linker in pair(&t, lld) {
                for mode in modes {
                    let why = format!("{} {mode:?} {tail:?}", linker.display());
                    let prefix: &[&str] = if lld || !mode.is_empty() { &["-static"] } else { &[] };
                    t.link_ok(&linker, &[prefix, &["-Bdynamic"], mode, &["entry.o"], tail].concat());
                    assert!(t.readelf("-dW").contains("NEEDED"), "{why}");
                    assert!(fails(&t, &linker, &[&["-static"], mode, &["entry.o"], tail].concat()), "{why}");
                }
                if !lld {
                    let args = [&["-static", "-Bdynamic", "entry.o"][..], tail].concat();
                    assert!(fails(&t, &linker, &args), "{} {tail:?}", linker.display());
                }
            }
        }
    }
}

#[test]
fn noinhibit_exec_writes_a_link_with_shared_undefined_references() {
    let Some(t) = setup() else { return };
    let object = obj(&t, "lib", ".data\n.quad missing\n");
    t.link_to_ok(&gnu_ld(), "lib.so", &["-shared", &object], false);
    for lld in [false, true] {
        for linker in pair(&t, lld) {
            let _ = std::fs::remove_file(t.path("out"));
            t.link_ok(&linker, &["--noinhibit-exec", "entry.o", "lib.so"]);
            assert!(t.path("out").is_file(), "{}", linker.display());
        }
    }
}

#[test]
fn lld_accepts_version_nodes_gnu_rejects() {
    let Some(t) = setup() else { return };
    for text in ["V2 { } V1; V1 { };", "V1 { }; V1 { };"] {
        t.write("versions", text);
        let args = ["-shared", "entry.o", "--version-script=versions"];
        for linker in pair(&t, true) {
            t.link_ok(&linker, &args);
        }
        for linker in pair(&t, false) {
            assert!(fails(&t, &linker, &args), "{} {text}", linker.display());
        }
    }
}

#[test]
fn gnu_warns_about_text_relocations_by_default() {
    let Some(t) = setup() else { return };
    let object = obj(&t, "textrel", ".text\n.quad foo\n.data\n.globl foo\nfoo: .quad 1\n");
    for (flags, success) in [(&[][..], false), (&["-z", "notext"][..], true), (&["--warn-textrel"][..], false)] {
        for linker in pair(&t, false) {
            let output = t.link(&linker, &[&["-shared", "--fatal-warnings"], flags, &[&object]].concat());
            let why = format!("{} {flags:?}: {}", linker.display(), String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.status.success(), success, "{why}");
        }
    }
}

#[test]
fn lld_executables_keep_library_dynamic_flags() {
    let Some(t) = setup() else { return };
    let object = obj(&t, "lib", ".data\n.globl foo\nfoo: .quad 1\n");
    t.link_to_ok(&gnu_ld(), "lib.so", &["-shared", &object], false);
    let flags = ["-z", "nodelete", "-z", "nodlopen", "-z", "initfirst"];
    for linker in pair(&t, true) {
        for mode in [&[][..], &["-pie"], &["-shared"]] {
            t.link_ok(&linker, &[mode, &["entry.o", "lib.so"], &flags].concat());
            let dynamic = t.readelf("-dW");
            for flag in ["NODELETE", "NOOPEN", "INITFIRST"] {
                assert!(dynamic.contains(flag), "{} {mode:?} {flag}", linker.display());
            }
        }
    }
}

#[test]
fn lld_section_header_switches_take_the_last_one() {
    let Some(t) = setup() else { return };
    let cases =
        [(&["-z", "nosectionheader"][..], true), (&["-z", "nosectionheader", "-z", "sectionheader"][..], false)];
    for linker in pair(&t, true) {
        for (flags, omitted) in cases {
            t.link_ok(&linker, &[&["entry.o"], flags].concat());
            let data = std::fs::read(t.path("out")).unwrap();
            let shoff = u64::from_le_bytes(data[40..48].try_into().unwrap());
            assert_eq!(shoff == 0, omitted, "{} {flags:?}", linker.display());
        }
    }
}

#[test]
fn gnu_bti_report_fails_only_when_bti_is_forced() {
    let Some(t) = setup() else { return };
    let object = t.obj_for("arm", "aarch64-linux-gnu", &[], &format!(".text\n.globl _start\n_start: ret\n{STACK}"));
    for force in [false, true] {
        let forced: &[&str] = if force { &["-z", "force-bti"] } else { &[] };
        let output = t.link(&t.bald("bald"), &[&[&object[..], "-z", "bti-report=error"], forced].concat());
        assert_eq!(output.status.success(), !force, "force={force}: {}", String::from_utf8_lossy(&output.stderr));
    }
    assert!(fails(&t, &t.bald("ld.lld"), &[&object, "-z", "bti-report=error"]));
}

#[test]
fn lld_bss_rel_ro_lies_in_relro() {
    let Some(t) = setup() else { return };
    let object = obj(
        &t,
        "relro",
        ".section .bss.rel.ro,\"aw\",@nobits\n.globl ro\nro: .zero 16\n.data\n.quad 1\n.bss\n.zero 16\n",
    );
    for linker in pair(&t, true) {
        t.link_ok(&linker, &["-shared", &object]);
        let address = symbols(&t, true)["ro"].0;
        let image = Image::read(&t.path("out"));
        let relro = image.segments.iter().find(|segment| segment.kind == PT_GNU_RELRO).unwrap();
        let why = format!("{}: {relro:?} {address:#x}", linker.display());
        assert!(relro.vaddr <= address && address + 16 <= relro.vaddr + relro.memsz, "{why}");
    }
}

#[test]
fn bare_package_metadata_does_not_consume_the_next_input() {
    let Some(t) = setup() else { return };
    for linker in pair(&t, false) {
        t.link_ok(&linker, &["--package-metadata", "entry.o"]);
        assert!(symbols(&t, false).contains_key("_start"), "{}", linker.display());
        assert!(!t.readelf("-SW").contains(".note.package"), "{}", linker.display());
        t.link_ok(&linker, &["--package-metadata={\"x\":1}", "entry.o"]);
        assert!(t.readelf("-SW").contains(".note.package"), "{}", linker.display());
    }
}

#[test]
fn gnu_qmagic_is_ignored() {
    let Some(t) = setup() else { return };
    for linker in pair(&t, false) {
        t.link_ok(&linker, &["-qmagic", "entry.o"]);
        assert!(symbols(&t, false).contains_key("_start"), "{}", linker.display());
    }
}

/// This GNU 2.44 build aborts internally with -r and a symbols-only
/// executable.
#[test]
fn just_symbols_keeps_type_and_size() {
    let Some(t) = setup() else { return };
    let object = obj(
        &t,
        "symbols",
        ".data\n.globl data\n.type data,@object\ndata: .quad 1\n.size data,8\n\
         .text\n.globl func\n.type func,@function\nfunc: ret\n.size func,.-func\n",
    );
    t.link_to_ok(&gnu_ld(), "symbols.exe", &[&object, "-e", "func"], false);
    for lld in [false, true] {
        let modes: &[&[&str]] = if lld { &[&[], &["-shared"], &["-r"]] } else { &[&[], &["-shared"]] };
        for linker in pair(&t, lld) {
            for mode in modes {
                let args = ["entry.o", "--just-symbols=symbols.exe", "-u", "data", "-u", "func"];
                t.link_ok(&linker, &[mode, &args[..]].concat());
                for dynamic in [false, true] {
                    if dynamic && *mode != ["-shared"] {
                        continue;
                    }
                    let table = symbols(&t, dynamic);
                    let why = format!("{} {mode:?} dynamic={dynamic}", linker.display());
                    assert_eq!((table["data"].1, table["data"].2.as_str()), (8, "OBJECT"), "{why}");
                    assert_eq!((table["func"].1, table["func"].2.as_str()), (1, "FUNC"), "{why}");
                }
            }
        }
    }
}

fn absolute_object() -> (u64, u64, String, String, String) {
    (0, 0, "OBJECT".into(), "GLOBAL".into(), "ABS".into())
}

#[test]
fn gnu_defines_version_name_symbols_in_libraries() {
    let Some(t) = setup() else { return };
    let gnu = gnu_ld();
    let args = ["-shared", "entry.o", "--version-script=versions"];
    for local in ["", "local: *;"] {
        t.write("versions", &format!("V1 {{ global: _start; {local} }}; V2 {{ }} V1;"));
        for linker in pair(&t, false) {
            t.link_ok(&linker, &args);
            for dynamic in [false, true] {
                let table = symbols(&t, dynamic);
                for name in ["V1", "V2"] {
                    let key = if dynamic && linker != gnu { format!("{name}@@{name}") } else { name.to_owned() };
                    let why = format!("{} {local:?} dynamic={dynamic}", linker.display());
                    assert_eq!(table.get(&key), Some(&absolute_object()), "{why} {key}");
                }
            }
        }
        for linker in pair(&t, true) {
            t.link_ok(&linker, &args);
            assert!(!symbols(&t, true).contains_key("V1"), "{} {local:?}", linker.display());
        }
    }
    for linker in pair(&t, false) {
        t.link_ok(&linker, &[&args[..], &["--defsym=alias=V1"]].concat());
        let dynamic = symbols(&t, true);
        assert!(dynamic.contains_key(if linker != gnu { "V1@@V1" } else { "V1" }), "{}", linker.display());
        assert!(!dynamic.contains_key("alias"), "{}", linker.display());
    }
    let collision = obj(&t, "collision", ".data\n.globl V1\nV1: .quad 1\n");
    for linker in pair(&t, false) {
        assert!(fails(&t, &linker, &["-shared", &collision, "--version-script=versions"]), "{}", linker.display());
    }
}

#[test]
fn gnu_defines_version_name_symbols_in_executables() {
    let Some(t) = setup() else { return };
    let gnu = gnu_ld();
    let object = obj(&t, "lib", ".data\n.globl data\ndata: .quad 1\n");
    t.link_to_ok(&gnu, "lib.so", &["-shared", &object], false);
    t.write("versions", "V1 { global: _start; local: *; };");
    for linker in pair(&t, false) {
        for mode in [&[][..], &["-pie"]] {
            t.link_ok(&linker, &[mode, &["entry.o", "lib.so", "--version-script=versions"]].concat());
            let key = if linker != gnu { "V1@@V1" } else { "V1" };
            assert_eq!(symbols(&t, true).get(key), Some(&absolute_object()), "{} {mode:?}", linker.display());
        }
    }
}
