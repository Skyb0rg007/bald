#![cfg(target_os = "linux")]

use crate::support::{ClangDir, s, succeeded};
use bald_test_support_base::cross::{Cross, Ld};

/// Links an executable whose only reference to a shared library's variable
/// `obj` is a PC-relative word in `.data`, and checks that GNU ld's copy
/// relocation elimination applies: a dynamic `reloc` against `obj` and no
/// copy relocation.
fn writable_pc_relative_word_stays_dynamic(triple: &str, emulation: &str, words: &[(&str, &str)]) {
    let Some(t) = ClangDir::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    let lib = t.asm(triple, "lib", ".data\n.globl obj\n.type obj,@object\n.size obj,8\nobj: .quad 7\n");
    succeeded(&t.gnu(&["-m", emulation, "-shared", s(&lib), "-o", "libobj.so"]), "library");
    let mut failures = Vec::new();
    for (index, (word, reloc)) in words.iter().enumerate() {
        let main = t.asm(
            triple,
            &format!("main{index}"),
            &format!(".text\n.globl _start\n_start: nop\n.data\nword: {word}\n.long 0x11223344\n"),
        );
        for (mode, high) in [("-no-pie", false), ("-pie", false), ("-no-pie", true)] {
            if mode == "-pie" && triple.starts_with("s390x") {
                // GNU ld refuses the PIE form on s390x; only the executable is compared.
                continue;
            }
            let mut args = vec!["-m", emulation, mode, "-dynamic-linker", "/lib/ld.so.1"];
            if high {
                args.push("-Tdata=0x90000000");
            }
            args.extend([s(&main), "libobj.so", "-o", "exe"]);
            let out = t.gnu(&args);
            succeeded(&out, &format!("{word} {mode}"));
            let data = t.tool("llvm-readelf", &["-x", ".data"], "exe");
            let sentinel = if triple.starts_with("s390x") { "11223344" } else { "44332211" };
            assert!(data.contains(sentinel), "loader-field clearing overwrote adjacent data: {data}");
            let relocs = t.tool("llvm-readelf", &["-rW"], "exe");
            let copy = relocs.lines().any(|line| line.contains("_COPY"));
            let dynamic = relocs.lines().any(|line| line.contains(reloc) && line.contains("obj"));
            if copy || !dynamic {
                failures
                    .push(format!("`{word}` {mode}: expected a dynamic {reloc} obj and no copy relocation:\n{relocs}"));
            }
        }
    }
    assert!(failures.is_empty(), "{triple}: GNU ld keeps writable PC-relative words dynamic:\n{}", failures.join("\n"));
}

#[test]
fn ppc64_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic() {
    writable_pc_relative_word_stays_dynamic(
        "powerpc64le-linux-gnu",
        "elf64lppc",
        &[(".long obj - .", "R_PPC64_REL32"), (".quad obj - .", "R_PPC64_REL64")],
    );
}

#[test]
fn ppc64_gnu_pie_readonly_rel32_to_dso_object_uses_a_copy() {
    let Some(t) = ClangDir::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    let triple = "powerpc64le-linux-gnu";
    let lib = t.asm(triple, "lib", ".data\n.globl obj\n.type obj,@object\n.size obj,8\nobj: .quad 7\n");
    succeeded(&t.gnu(&["-m", "elf64lppc", "-shared", s(&lib), "-o", "libobj.so"]), "library");
    let main = t.asm(triple, "main", ".text\n.globl _start\n_start: nop\n.long obj - .\n");
    let out = t.gnu(&[
        "-m",
        "elf64lppc",
        "-pie",
        "-z",
        "notext",
        "-dynamic-linker",
        "/lib64/ld64.so.2",
        s(&main),
        "libobj.so",
        "-o",
        "exe",
    ]);
    succeeded(&out, "PowerPC64 PIE");
    let relocs = t.tool("llvm-readelf", &["-rW"], "exe");
    assert!(relocs.lines().any(|line| line.contains("R_PPC64_COPY") && line.contains("obj")), "{relocs}");
    assert!(!relocs.contains("R_PPC64_REL32"), "{relocs}");
}

#[test]
fn s390x_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic() {
    writable_pc_relative_word_stays_dynamic(
        "s390x-linux-gnu",
        "elf64_s390",
        &[(".long obj - .", "R_390_PC32"), (".quad obj - .", "R_390_PC64")],
    );
}

const PROTECTED_IFUNC_LIB: &str = "static int impl(void) { return 3; }\n\
     static void *res(void) { return (void *)impl; }\n\
     __attribute__((visibility(\"protected\"))) int prot(void) __attribute__((ifunc(\"res\")));\n\
     ";

#[test]
fn gnu_shared_protected_ifunc_address_stays_preemptible_on_other_targets() {
    let Some(t) = ClangDir::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    let mut failures = Vec::new();
    for (triple, word) in [
        ("s390x-linux-gnu", "R_390_64"),
        ("arm-linux-gnueabihf", "R_ARM_ABS32"),
        ("powerpc64le-linux-gnu", "R_PPC64_ADDR64"),
    ] {
        let object = t.cc(triple, &format!("prot-{triple}"), PROTECTED_IFUNC_LIB);
        // Keep the pointer initializer outside the resolver's translation unit;
        // clang can fold a same-TU IFUNC address to its known implementation.
        let pointers =
            t.cc(triple, &format!("pointers-{triple}"), "extern int prot(void); void *tab[] = { (void *)prot };\n");
        let lib = format!("libprot-{triple}.so");
        succeeded(&t.gnu(&["-shared", s(&object), s(&pointers), "-o", &lib]), triple);
        let dynsym = t.tool("llvm-readelf", &["--dyn-syms", "-W"], &lib);
        let relocs = t.tool("llvm-readelf", &["-rW"], &lib);
        let export = dynsym.lines().find(|line| line.split_whitespace().last() == Some("prot"));
        if !export.is_some_and(|line| line.contains("IFUNC")) {
            failures.push(format!("{triple}: `prot` must stay an IFUNC export: {export:?}"));
        }
        if !triple.starts_with("s390x") {
            assert!(
                !relocs.contains("IRELATIVE"),
                "{triple}: an unused local resolver slot would run an extra resolver: {relocs}"
            );
        }
        if !relocs.lines().any(|line| line.contains(word) && line.contains("prot")) {
            failures.push(format!("{triple}: `tab[0]` must be a symbolic {word} prot:\n{relocs}"));
        }
    }
    if let Some(cross) = Cross::glibc(
        "s390x-linux-gnu-",
        &["qemu-s390x-static", "qemu-s390x"],
        "/usr/s390x-linux-gnu",
        false,
        "skipping the s390x run: no toolchain, sysroot or qemu-s390x",
    ) {
        std::fs::create_dir_all(cross.path("lib")).unwrap();
        cross.write("l.c", &format!("{PROTECTED_IFUNC_LIB}\nvoid *tab[] = {{ (void *)prot }};\n"));
        cross.write(
            "m.c",
            "#include <stdio.h>\nint prot(void); extern void *tab[];\n\
             int main(void) { printf(\"%d %d\\n\", tab[0] == (void *)prot, prot()); return 0; }\n",
        );
        cross.cc(&["-O1", "-fPIC", "-shared", "-Wl,-soname,libl.so", "l.c", "-o", "lib/libl.so"]);
        cross.ok("gcc", Ld::Gnu, &["-O1", "-no-pie", "m.c", "-Llib", "-ll", "-o", "m"]);
        let (out, code) = cross.run_in("m", "lib", &[]);
        if code != Some(0) || !out.starts_with("1 3\n") {
            failures.push(format!("s390x: GNU-linked program with bald's library printed {out:?} ({code:?})"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
