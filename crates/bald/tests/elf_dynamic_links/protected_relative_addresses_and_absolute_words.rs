//! Protected PC-relative addresses stay local while absolute words stay
//! symbolic, compared with GNU ld 2.44 and LLD 23.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::{Command, Output};

const NATIVE: &str = "x86_64-linux-gnu";

/// Links `objects` into `output` with bald under the GNU or LLD
/// personality, or with that personality's reference linker.
fn link(t: &AsmLinks, lld: bool, reference: bool, objects: &[&str], flags: &[&str], output: &str) -> Output {
    let linker = match (lld, reference) {
        (false, true) => gnu_ld(),
        (true, true) => reference_lld_path(Flavor::LdLld),
        (false, false) => t.bald("ld.bfd"),
        (true, false) => t.bald("ld.lld"),
    };
    t.link_to(&linker, output, &[flags, objects].concat(), false)
}

fn linked(t: &AsmLinks, lld: bool, reference: bool, objects: &[&str], flags: &[&str], output: &str) -> Image {
    let result = link(t, lld, reference, objects, flags, output);
    assert!(result.status.success(), "lld={lld} reference={reference}: {}", String::from_utf8_lossy(&result.stderr));
    Image::read(&t.path(output))
}

/// The `readelf -rW` rows of `output` naming `pf`.
fn pf_rows(t: &AsmLinks, output: &str) -> Vec<String> {
    let report = readelf_stdout(&["-rW"], &t.path(output));
    report.lines().filter(|row| row.split_whitespace().any(|field| field == "pf")).map(str::to_owned).collect()
}

/// A PC-relative relocation type: `R_*_PC32`, `_PC64`, `_REL32`, `_PREL<n>`
/// or `_DISP<n>`.
fn pc_relative(kind: &str) -> bool {
    let tail = kind.rsplit('_').next().unwrap();
    let digits = |rest: Option<&str>| rest.is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()));
    kind.starts_with("R_")
        && (["PC32", "PC64", "REL32"].contains(&tail)
            || digits(tail.strip_prefix("PREL"))
            || digits(tail.strip_prefix("DISP")))
}

/// A program that `dlopen`s its argument and requires `getpf()` to return
/// the address `dlsym` gives `pf`, and `pf()` to return 7.
fn loader(t: &AsmLinks) -> String {
    t.write(
        "loader.c",
        "#include <dlfcn.h>\nint main(int argc, char **argv) {\n\
           void *h = dlopen(argv[1], RTLD_NOW);\n\
           if (!h) return 100;\n\
           int (*pf)(void) = dlsym(h, \"pf\");\n\
           void *(*getpf)(void) = dlsym(h, \"getpf\");\n\
           return getpf() == (void *)pf && pf() == 7 ? 0 : 101;\n}\n",
    );
    t.tool("cc", &["loader.c", "-ldl", "-o", "loader"]);
    t.path("loader").display().to_string()
}

#[test]
fn protected_relative_words_stay_local_and_absolute_words_symbolic() {
    if !elf_x86_64_host() || !have(&["clang", "gcc"]) {
        return;
    }
    let t = AsmLinks::new();
    let loader = loader(&t);
    let source = "int pf(void){return 7;} void *getpf(void){return (void*)pf;}\nvoid *absolute_word = (void*)pf;\n";
    let words = ".section .rodata\n.globl rel_ro\nrel_ro: .long pf - .\n.data\n.globl rel_rw\nrel_rw: .long pf - .\n";
    for target in [
        NATIVE,
        "aarch64-linux-gnu",
        "riscv64-linux-gnu",
        "riscv32-linux-gnu",
        "i386-linux-gnu",
        "armv7-linux-gnueabihf",
        "powerpc-linux-gnu",
        "powerpc64le-linux-gnu",
        "s390x-linux-gnu",
    ] {
        let big = target.starts_with("powerpc-") || target.starts_with("s390x");
        let compilers: &[&str] = if target == NATIVE { &["clang", "gcc"] } else { &["clang"] };
        for &cc in compilers {
            let target_flag = format!("--target={target}");
            let mut flags = vec!["-O1", "-fPIC", "-fvisibility=protected"];
            if cc == "clang" {
                flags.push(&target_flag);
            }
            let library = t.compile(cc, "library.c", &flags, source);
            let words = t.obj_for("words", target, &[], words);
            for lld in [false, true] {
                // Native GNU is the binding oracle; cross relative fields also
                // agree with LLD, whose absolute protected policy differs.
                let references: &[bool] = if target == NATIVE || lld { &[true, false] } else { &[false] };
                for &reference in references {
                    let why = format!("{target} {cc} lld={lld} reference={reference}");
                    let output = format!("{target}-{cc}-{lld}-{reference}.so");
                    let objects = [library.as_str(), &words];
                    let image = linked(&t, lld, reference, &objects, &["-shared", "-z", "noexecstack"], &output);
                    let pf = image.symbol("pf") as i64;
                    for name in ["rel_ro", "rel_rw"] {
                        let address = image.symbol(name);
                        let bytes: [u8; 4] = image.bytes_at(address, 4).try_into().unwrap();
                        let value = if big { i32::from_be_bytes(bytes) } else { i32::from_le_bytes(bytes) };
                        assert_eq!(i64::from(value), pf - address as i64, "{why}: {name}");
                    }
                    // Only the absolute pointer is loader-bound in GNU mode.
                    let rows = pf_rows(&t, &output);
                    assert_eq!(!rows.is_empty(), !lld, "{why}: {rows:?}");
                    assert!(!rows.iter().any(|row| row.split_whitespace().any(pc_relative)), "{why}: {rows:?}");
                    if target == NATIVE {
                        let status = Command::new(&loader).arg(t.path(&output)).status().unwrap();
                        assert!(status.success(), "{why}: {status}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_default_visibility_function_still_needs_symbolic_binding() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj(
        "default",
        ".text\n.globl pf,getpf\n.type pf,@function\npf: ret\ngetpf: lea pf(%rip),%rax; ret\nmovabs $pf@GOTOFF,%rax; ret\n",
    );
    for mode in [&[][..], &["-Bsymbolic"], &["-Bsymbolic-functions"]] {
        for lld in [false, true] {
            for reference in [true, false] {
                let result = link(&t, lld, reference, &[&object], &[&["-shared"], mode].concat(), "out");
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.success(), !mode.is_empty(), "{mode:?} lld={lld} {reference}: {stderr}");
            }
        }
    }
}

#[test]
fn s390x_protected_pc64_word_is_local() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj_for(
        "pc64",
        "s390x-linux-gnu",
        &[],
        ".text\n.globl pf\n.protected pf\n.type pf,@function\npf: br %r14\n\
         .data\n.globl relative\nrelative: .quad pf - .\n",
    );
    for lld in [false, true] {
        let image = linked(&t, lld, false, &[&object], &["-shared"], "out");
        let address = image.symbol("relative");
        let value = i64::from_be_bytes(image.bytes_at(address, 8).try_into().unwrap());
        assert_eq!(value, image.symbol("pf") as i64 - address as i64, "lld={lld}");
        assert!(pf_rows(&t, "out").is_empty(), "lld={lld}");
    }
}

#[test]
fn x86_64_full_scanner_keeps_protected_relative_words_local() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj(
        "full",
        ".text\n.globl pf,getpf\n.protected pf\n.type pf,@function\n\
         pf: ret\ngetpf: lea pf(%rip),%rax; ret\nmovabs $pf@GOTOFF,%rax; ret\n\
         .section .rodata\n.long pf - .\n.data\n.long pf - .\n",
    );
    for reference in [true, false] {
        linked(&t, false, reference, &[&object], &["-shared", "--defsym=absolute=1"], "out");
        if !reference {
            assert!(pf_rows(&t, "out").is_empty());
        }
    }
}

/// GNU binds its own protected function's GOT locally, while an absolute
/// pointer remains symbolic for canonical address binding.
#[test]
fn x86_64_protected_got_binds_locally_while_absolute_word_stays_symbolic() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj(
        "got",
        ".text\n.globl pf,getpf\n.protected pf\n.type pf,@function\n\
         pf: ret\n.type getpf,@function\ngetpf: mov pf@GOTPCREL(%rip),%rax; ret\n\
         .data\n.globl absolute_word\nabsolute_word: .quad pf\n",
    );
    for reference in [true, false] {
        let image = linked(&t, false, reference, &[&object], &["-shared", "--no-relax"], "out");
        let getpf = image.symbol("getpf");
        let code = image.bytes_at(getpf, 8);
        assert_eq!(code[..3], [0x48, 0x8b, 0x05], "reference={reference}");
        let got = getpf.wrapping_add_signed(7 + i64::from(i32::from_le_bytes(code[3..7].try_into().unwrap())));
        let report = readelf_stdout(&["-rW"], &t.path("out"));
        let record = |offset: u64| -> Vec<&str> {
            let row = report.lines().map(|row| row.split_whitespace().collect::<Vec<_>>()).find(|fields| {
                fields.first().is_some_and(|field| field.len() == 16 && u64::from_str_radix(field, 16) == Ok(offset))
            });
            row.unwrap_or_else(|| panic!("no record at {offset:#x}:\n{report}"))
        };
        let pf = format!("{:x}", image.symbol("pf"));
        assert_eq!(record(got)[2..], ["R_X86_64_RELATIVE", &pf], "reference={reference}: {report}");
        let absolute = record(image.symbol("absolute_word"));
        assert_eq!((absolute[2], absolute.get(4).copied()), ("R_X86_64_64", Some("pf")), "{report}");
    }
}
