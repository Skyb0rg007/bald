#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use std::path::Path;
use std::process::{Command, Output};

fn ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for cross ELF relocation tests");
        false
    }
}
fn link(image: &Path, objects: &[&Path], flags: &[&str]) -> Output {
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}
fn success(out: Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
#[test]
fn arm_narrow_absolute_fields_use_elf32_arithmetic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, big) in [("arm-linux-gnueabi", false), ("armeb-linux-gnueabi", true)] {
        let provider = clang_object(&t.path("provider.s"), ".globl value\n.set value,-2\n", &["-target", target]);
        let object = clang_object(
            &t.path("input.s"),
            ".text\n.globl _start\n_start: bx lr\n.data\n.globl field\nfield: .short value\n.byte value\n",
            &["-target", target],
        );
        let image = t.path("image");
        let flags = if big { &["--be8"][..] } else { &[][..] };
        success(link(&image, &[&object, &provider], flags));
        assert_eq!(
            read_at_va(&image, sym_addr(&image, "field"), 3),
            if big { [0xff, 0xfe, 0xfe] } else { [0xfe, 0xff, 0xfe] }
        );
        for value in [-129i64, 256] {
            let provider = clang_object(
                &t.path("provider.s"),
                &format!(".globl value\n.set value,{value}\n"),
                &["-target", target],
            );
            let out = link(&image, &[&object, &provider], flags);
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("out of range"));
        }
    }
}
#[test]
fn s390x_gotoff_requires_local_binding_and_imports_get_copies() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = &["-target", "s390x-linux-gnu"];
    let source = ".text\n.globl _start\n_start: br %r14\n.globl _GLOBAL_OFFSET_TABLE_\n.data\n.globl field\nfield: .reloc .,R_390_GOTOFF64,value+5\n.quad 0\n";
    let object = clang_object(&t.path("input.s"), source, target);
    let provider = clang_object(
        &t.path("provider.s"),
        ".data\n.globl value\n.type value,@object\n.size value,8\nvalue: .quad 42\n",
        target,
    );
    let library = t.path("libvalue.so");
    success(link(&library, &[&provider], &["-shared"]));
    let image = t.path("image");
    let out = link(&image, &[&object, &provider], &["-shared"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("R_390_GOTOFF64"));
    success(link(&image, &[&object, &library], &[]));
    let records = readelf_stdout(&["-rW"], &image);
    assert!(records.contains("R_390_COPY"), "{records}");
    let field = u64::from_be_bytes(read_at_va(&image, sym_addr(&image, "field"), 8).try_into().unwrap());
    assert_eq!(
        field,
        sym_addr(&image, "value").wrapping_add(5).wrapping_sub(sym_addr(&image, "_GLOBAL_OFFSET_TABLE_"))
    );
    let hidden = clang_object(&t.path("hidden.s"), ".hidden value\n", target);
    success(link(&image, &[&object, &provider, &hidden], &["-shared"]));
}
#[test]
fn ppc64_bounds_follow_the_actual_integer_field_in_both_byte_orders() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for target in ["powerpc64le-linux-gnu", "powerpc64-linux-gnu"] {
        for (kind, width) in [("R_PPC64_ADDR64", 8), ("R_PPC64_REL64", 8), ("R_PPC64_ADDR32", 4), ("R_PPC64_TOC", 8)] {
            for offset in [0, 1, 3] {
                for truncated in [false, true] {
                    let size = offset + width - usize::from(truncated);
                    let symbol = if kind == "R_PPC64_TOC" { "" } else { ",_start" };
                    let source = format!(
                        ".text\n.globl _start\n_start: .long 0\n.data\n.reloc .+{offset},{kind}{symbol}\n.fill {size},1,0\n"
                    );
                    let object = clang_object(&t.path("input.s"), &source, &["-target", target]);
                    let out = link(&t.path("image"), &[&object], &[]);
                    let error = String::from_utf8_lossy(&out.stderr);
                    assert_eq!(out.status.success(), !truncated, "{target}/{kind}/{offset}/{size}: {error}");
                    if truncated {
                        assert!(error.contains("out-of-bounds offset"), "{error}");
                        assert!(!error.contains("panicked"), "{error}");
                    }
                }
            }
        }
    }
}
#[test]
fn extreme_addends_wrap_instead_of_overflowing() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let max = i64::MAX as u64;
    for target in ["aarch64-linux-gnu", "aarch64_be-linux-gnu"] {
        let object = clang_object(
            &t.path("input.s"),
            ".text\n.globl _start\n_start: ret\n.data\n.globl field\nfield: \
             .quad _start + 0x7fffffffffffffff\n.quad foo + 1\n\
             .quad _start + 0x7fffffffffffffff - .\n",
            &["-target", target],
        );
        let image = t.path("image");
        success(link(&image, &[&object], &["--defsym=foo=0x7fffffffffffffff"]));
        let (start, field) = (sym_addr(&image, "_start"), sym_addr(&image, "field"));
        let bytes = read_at_va(&image, field, 24);
        let words: Vec<u64> = bytes
            .chunks(8)
            .map(|word| {
                let word = word.try_into().unwrap();
                if target.starts_with("aarch64_be") { u64::from_be_bytes(word) } else { u64::from_le_bytes(word) }
            })
            .collect();
        let prel = start.wrapping_add(max).wrapping_sub(field + 16);
        assert_eq!(words, [start.wrapping_add(max), max + 1, prel], "{target}");
    }
    let object = clang_object(
        &t.path("gotoff.s"),
        ".text\n.globl _start\n_start: ret\n.data\n.globl field\nfield: \
         .quad _start@GOTOFF + 0x7fffffffffffffff\n.quad _GLOBAL_OFFSET_TABLE_\n",
        &["-target", "x86_64-linux-gnu"],
    );
    let image = t.path("gotoff");
    success(link(&image, &[&object], &[]));
    // The second word holds the GOT base, which `.symtab` may omit.
    let bytes = read_at_va(&image, sym_addr(&image, "field"), 16);
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let value = sym_addr(&image, "_start").wrapping_add(max).wrapping_sub(word(8));
    assert_eq!(word(0), value);
}
#[test]
fn extreme_addends_wrap_on_riscv64_ppc64_and_s390x() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let max = i64::MAX as u64;
    for (target, big) in [
        ("riscv64-linux-gnu", false),
        ("powerpc64le-linux-gnu", false),
        ("powerpc64-linux-gnu", true),
        ("s390x-linux-gnu", true),
    ] {
        let object = clang_object(
            &t.path("input.s"),
            ".text\n.globl _start\n_start: nop\n.data\n.globl field\nfield: \
             .quad _start + 0x7fffffffffffffff\n.quad foo + 1\n\
             .quad _start + 0x7fffffffffffffff - .\n",
            &["-target", target],
        );
        let image = t.path("image");
        success(link(&image, &[&object], &["--defsym=foo=0x7fffffffffffffff"]));
        let (start, field) = (sym_addr(&image, "_start"), sym_addr(&image, "field"));
        let words: Vec<u64> = read_at_va(&image, field, 24)
            .chunks(8)
            .map(|word| {
                let word = word.try_into().unwrap();
                if big { u64::from_be_bytes(word) } else { u64::from_le_bytes(word) }
            })
            .collect();
        let prel = start.wrapping_add(max).wrapping_sub(field + 16);
        assert_eq!(words, [start.wrapping_add(max), max + 1, prel], "{target}");
    }
}
#[test]
fn ppc64_misaligned_instruction_fields_stay_in_bounds() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for target in ["powerpc64le-linux-gnu", "powerpc64-linux-gnu"] {
        // An 8-byte section: the field at the offset must fit as well as
        // the instruction it would belong to.
        for (kind, offset, fits) in [
            ("R_PPC64_ADDR16_LO", 6, true),
            ("R_PPC64_ADDR16_LO", 7, false),
            ("R_PPC64_ADDR16_HA", 7, false),
            ("R_PPC64_TPREL16_LO", 7, false),
            ("R_PPC64_ADDR14", 6, false),
            ("R_PPC64_ADDR24", 5, false),
        ] {
            let source = format!(
                ".text\n.globl _start\n_start: .long 0\n.data\nx: .long 0, 0\n.reloc x+{offset},{kind},_start\n"
            );
            let object = clang_object(&t.path("input.s"), &source, &["-target", target]);
            let out = link(&t.path("image"), &[&object], &[]);
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(!error.contains("panicked"), "{target}/{kind}: {error}");
            assert_eq!(out.status.success(), fits, "{target}/{kind}/{offset}: {error}");
            if !fits {
                assert!(error.contains("out-of-bounds offset"), "{error}");
            }
        }
    }
}
/// Link in ld.lld's dialect (through an `ld.lld` name) or GNU ld's.
fn link_as(t: &TestDir, lld: bool, image: &Path, objects: &[&Path], flags: &[&str]) -> Output {
    if !lld {
        return link(image, objects, flags);
    }
    let program = t.path("ld.lld");
    if !program.exists() {
        std::os::unix::fs::symlink(bald_executable(), &program).unwrap();
    }
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}
fn x86_64_object(t: &TestDir, name: &str, source: &str) -> std::path::PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}
/// (relocation, directive, S+A-P or S+A, GNU ld's bytes, lld's bytes)
type NarrowCase = (&'static str, &'static str, i64, Option<&'static [u8]>, Option<&'static [u8]>);
/// GNU ld's bitfield check takes -2^n..2^n-1 for R_X86_64_16/8/PC16 (and
/// wraps the field within it); lld takes the signed or unsigned range for
/// the absolute fields and the signed one for PC16.
#[test]
fn x86_64_narrow_fields_take_each_linkers_overflow_bounds() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let image = t.path("image");
    // (relocation, directive, S+A-P or S+A, GNU ld's bytes, lld's bytes)
    let cases: [NarrowCase; 9] = [
        ("R_X86_64_16", ".word", -0x8001, Some(&[0xff, 0x7f]), None),
        ("R_X86_64_16", ".word", -0x10000, Some(&[0, 0]), None),
        ("R_X86_64_16", ".word", -0x10001, None, None),
        ("R_X86_64_8", ".byte", -0x81, Some(&[0x7f]), None),
        ("R_X86_64_8", ".byte", -0x101, None, None),
        ("R_X86_64_PC16", ".word", -0x8001, Some(&[0xff, 0x7f]), None),
        ("R_X86_64_PC16", ".word", 0xffff, Some(&[0xff, 0xff]), None),
        ("R_X86_64_PC16", ".word", 0x1_0000, None, None),
        ("R_X86_64_PC16", ".word", -0x8000, Some(&[0, 0x80]), Some(&[0, 0x80])),
    ];
    for (relocation, directive, value, gnu, lld) in cases {
        // The field is the first byte of .data, placed at 0x500000.
        let place = if relocation.contains("PC") { 0x50_0000 } else { 0 };
        let object = x86_64_object(
            &t,
            "field.s",
            &format!(
                ".text\n.globl _start\n_start: ret\n.data\n.globl field\nfield: \
                 .reloc ., {relocation}, far\n{directive} 0\n\
                 .globl far\n.set far, {}\n",
                place + value
            ),
        );
        for (lld_mode, expected) in [(false, gnu), (true, lld)] {
            let out = link_as(&t, lld_mode, &image, &[&object], &["-Ttext=0x401000", "-Tdata=0x500000"]);
            let what = format!("{relocation} {value:#x} lld={lld_mode}");
            match expected {
                Some(bytes) => {
                    success(out);
                    assert_eq!(read_at_va(&image, 0x50_0000, bytes.len()), bytes, "{what}");
                }
                None => {
                    assert!(!out.status.success(), "{what} linked");
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    assert!(stderr.contains("out of range"), "{what}: {stderr}");
                }
            }
        }
    }
}
/// A shared library on the link line makes a PIE's default-visibility weak
/// reference the loader's to bind; one exporting protected data `dso_pd`.
fn x86_64_library(t: &TestDir) -> std::path::PathBuf {
    let object = x86_64_object(
        t,
        "lib.s",
        ".data\n.globl dso_pd\n.protected dso_pd\n.type dso_pd,@object\n\
         .size dso_pd,8\ndso_pd: .quad 1\n",
    );
    let library = t.path("libdef.so");
    success(link(&library, &[&object], &["-shared", "-soname", "libdef.so"]));
    library
}
/// A narrow absolute field cannot hold a weak reference the loader may bind
/// in a PIE (no dynamic record fills it): GNU ld and lld refuse, rather
/// than leave the instruction 0 while data words see the definition.
#[test]
fn x86_64_pie_narrow_absolute_fields_refuse_loader_bound_weak() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = x86_64_library(&t);
    let image = t.path("image");
    for relocation in ["movl $w, %eax", "movq $w, %rax", "movw $w, %ax", "movb $w, %al"] {
        let object = x86_64_object(
            &t,
            "weak.s",
            &format!(".text\n.globl _start\n_start: {relocation}\nret\n.data\n.quad w\n.weak w\n"),
        );
        for lld in [false, true] {
            let out = link_as(&t, lld, &image, &[&object, &library], &["-pie"]);
            assert!(!out.status.success(), "{relocation} lld={lld} linked");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("`w`"), "{relocation} lld={lld}: {stderr}");
        }
        // lld settles a weak reference the loader may not bind to zero.
        success(link_as(&t, true, &image, &[&object, &library], &["-pie", "-z", "nodynamic-undefined-weak"]));
    }
}
/// GNU ld gives an undefined weak reference size 0 in a PIE too: a dynamic
/// R_X86_64_SIZE64 naming it would have glibc's loader read a null symbol.
#[test]
fn x86_64_gnu_pie_size_of_undefined_weak_is_zero_in_place() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = x86_64_library(&t);
    let object = x86_64_object(
        &t,
        "size.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl field\n\
         field: .reloc ., R_X86_64_SIZE64, w+3\n.quad 0\n.weak w\n",
    );
    let image = t.path("image");
    success(link(&image, &[&object, &library], &["-pie"]));
    let relocations = readelf_stdout(&["-rW"], &image);
    assert!(!relocations.contains("R_X86_64_SIZE64"), "{relocations}");
    assert_eq!(read_at_va(&image, sym_addr(&image, "field"), 8), [3, 0, 0, 0, 0, 0, 0, 0]);
}
/// Under `-z notext`, lld writes an import's absolute word in `.text` as a
/// text relocation (as in a writable section) instead of a copy, which
/// protected library data refuses. GNU ld still makes the copy.
#[test]
fn x86_64_lld_notext_absolute_text_word_stays_dynamic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = x86_64_library(&t);
    let object = x86_64_object(&t, "text.s", ".text\n.globl _start\n_start: movabs $dso_pd, %rax\nret\n");
    let image = t.path("image");
    let flags = ["-no-pie", "-z", "notext"];
    success(link_as(&t, true, &image, &[&object, &library], &flags));
    let relocations = readelf_stdout(&["-rW"], &image);
    assert!(relocations.contains("R_X86_64_64") && relocations.contains("dso_pd"), "{relocations}");
    assert!(!relocations.contains("R_X86_64_COPY"), "{relocations}");
    let out = link_as(&t, false, &image, &[&object, &library], &flags);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("protected"));
    // ld.lld's default `-z text` keeps the copy and its refusal.
    assert!(!link_as(&t, true, &image, &[&object, &library], &["-no-pie"]).status.success());
}
fn cross_object(t: &TestDir, target: &str, name: &str, source: &str) -> std::path::PathBuf {
    clang_object(&t.path(name), source, &["-target", target])
}
/// A shared library for `target` exporting data `d` and protected data `pd`.
fn cross_library(t: &TestDir, target: &str) -> std::path::PathBuf {
    let object = cross_object(
        t,
        target,
        "lib.s",
        ".data\n.globl d\n.type d,%object\n.size d,8\nd: .quad 1\n\
         .globl pd\n.protected pd\n.type pd,%object\n.size pd,8\npd: .quad 2\n",
    );
    let library = t.path("libdef.so");
    success(link(&library, &[&object], &["-shared", "-soname", "libdef.so"]));
    library
}
/// The dynamic relocations of `image` whose line mentions `what`.
fn records(image: &Path, what: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image).lines().filter(|line| line.contains(what)).map(str::to_owned).collect()
}
/// A word naming this image's IFUNC with an addend is the canonical `.iplt`
/// stub's address plus it (a RELATIVE record), as in lld: an IRELATIVE
/// record would have the loader call resolver+A (Y29-1).
#[test]
fn x86_64_ifunc_word_with_addend_is_relative_to_its_stub() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = x86_64_object(
        &t,
        "ifunc.s",
        ".text\n.globl _start\n_start: ret\n.type f,@gnu_indirect_function\n\
         f: lea g(%rip), %rax\nret\ng: ret\n.data\n.globl word\nword: .quad f+8\n.quad f\n",
    );
    let image = t.path("image");
    // GNU ld rejects IFUNC addends; this is LLD's canonical-stub contract.
    for flags in [&["-pie"][..], &["-shared"][..], &["-pie", "-z", "pack-relative-relocs"][..]] {
        success(link_as(&t, true, &image, &[&object], flags));
        let word = sym_addr(&image, "word");
        let relocations = readelf_stdout(&["-rW"], &image);
        let at = |address: u64| {
            relocations.lines().find(|line| line.starts_with(&format!("{address:016x}"))).unwrap_or_default().to_owned()
        };
        // Both pointers name the canonical stub; its GOT slot alone calls
        // the resolver. This also keeps the addend away from IRELATIVE.
        assert!(!at(word).contains("IRELATIVE"), "{flags:?}:\n{relocations}");
        assert!(!at(word + 8).contains("IRELATIVE"), "{flags:?}:\n{relocations}");
        assert_eq!(records(&image, "R_X86_64_IRELATIVE").len(), 1);
        let pointers = le_words(&image, "word", 2);
        assert_eq!(pointers[0], pointers[1] + 8);
        if !flags.contains(&"pack-relative-relocs") {
            assert!(at(word).contains("R_X86_64_RELATIVE"), "{relocations}");
        }
    }
}
/// RISC-V: glibc adds a word's addend to a preemptible IFUNC's resolver,
/// so both drivers refuse the addend in a shared library.
#[test]
fn riscv_preemptible_ifunc_word_with_addend_is_refused() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let image = t.path("lib.so");
    for (target, word) in [("riscv64-linux-gnu", ".dword"), ("riscv32-linux-gnu", ".word")] {
        for addend in [-8, 0, 8] {
            let definition = ".text\n.globl f\n.type f,@gnu_indirect_function\nf: ret\n";
            let object = cross_object(&t, target, "ifunc.s", &format!("{definition}.data\n{word} f+({addend})\n"));
            for lld in [false, true] {
                let out = link_as(&t, lld, &image, &[&object], &["-shared"]);
                if addend == 0 {
                    success(out);
                } else {
                    assert!(!out.status.success(), "{target} lld={lld} accepted IFUNC+{addend}");
                    assert!(String::from_utf8_lossy(&out.stderr).contains("non-zero addend"));
                }
            }
        }
        let local = cross_object(
            &t,
            target,
            "local.s",
            &format!(".text\n.globl f\n.hidden f\n.type f,@gnu_indirect_function\nf: ret\n.data\n{word} f+8\n"),
        );
        for lld in [false, true] {
            success(link_as(&t, lld, &image, &[&local], &["-shared"]));
        }
        let provider = cross_object(
            &t,
            target,
            "provider.s",
            ".text\n.globl f\n.type f,@gnu_indirect_function\nf: ret\n\
             .globl g\n.type g,@function\ng: ret\n",
        );
        let library = t.path("provider.so");
        success(link_as(&t, false, &library, &[&provider], &["-shared"]));
        for addend in [-8, 0, 8] {
            let consumer = cross_object(&t, target, "consumer.s", &format!(".data\n{word} f+({addend})\n"));
            for lld in [false, true] {
                let out = link_as(&t, lld, &image, &[&consumer, &library], &["-shared"]);
                if addend == 0 {
                    success(out);
                } else {
                    assert!(!out.status.success(), "{target} lld={lld} accepted imported IFUNC+{addend}");
                    assert!(String::from_utf8_lossy(&out.stderr).contains("non-zero addend"));
                }
            }
        }
        let ordinary = cross_object(&t, target, "ordinary.s", &format!(".data\n{word} g+8\n"));
        for lld in [false, true] {
            success(link_as(&t, lld, &image, &[&ordinary, &library], &["-shared"]));
        }
    }
}
/// GNU ld's RISC-V position-dependent executable canonicalizes both ordinary
/// functions and IFUNCs in writable address words. Their addends apply to
/// PLT entries; ld.lld instead keeps both words symbolic (Y33-1).
#[test]
fn riscv64_gnu_nopie_word_naming_library_ifunc_uses_canonical_plt() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "riscv64-linux-gnu";
    let lib = cross_object(
        &t,
        target,
        "lib.s",
        ".text\n.globl i\n.type i,@gnu_indirect_function\ni: ret\n\
         .globl f\n.type f,@function\nf: ret\n",
    );
    let library = t.path("libdef.so");
    success(link(&library, &[&lib], &["--personality=gnu", "-shared", "-soname", "libdef.so"]));
    let object = cross_object(
        &t,
        target,
        "word.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl word\nword: .dword i+8\n.dword f+8\n",
    );
    let image = t.path("image");
    let check = |image: &Path, lld: bool| {
        let symbolic = records(image, "R_RISCV_64");
        if lld {
            assert_eq!(symbolic.len(), 2, "{symbolic:?}");
            for name in ["i", "f"] {
                assert!(symbolic.iter().any(|line| line.contains(&format!(" {name} + 8"))), "{symbolic:?}");
            }
        } else {
            assert!(symbolic.is_empty(), "{symbolic:?}");
            let slots = records(image, "R_RISCV_JUMP_SLOT");
            assert_eq!(slots.len(), 2, "{slots:?}");
            for name in ["i", "f"] {
                assert!(slots.iter().any(|line| line.contains(&format!(" {name} + 0"))), "{slots:?}");
            }
            let plt = section_range(image, ".plt");
            for word in le_words(image, "word", 2) {
                let entry = word.wrapping_sub(8);
                assert!(plt.contains(&entry), "{entry:#x} not in .plt {plt:x?}");
            }
        }
    };
    for lld in [false, true] {
        let personality = if lld { "--personality=lld" } else { "--personality=gnu" };
        success(link_as(&t, lld, &image, &[&object, &library], &["-no-pie", personality]));
        check(&image, lld);
        let reference = if lld {
            Some(bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld))
        } else {
            available("riscv64-linux-gnu-ld").then(|| std::path::PathBuf::from("riscv64-linux-gnu-ld"))
        };
        if let Some(reference) = reference {
            success(
                Command::new(reference)
                    .arg("-no-pie")
                    .args([&object, &library])
                    .arg("-o")
                    .arg(&image)
                    .output()
                    .unwrap(),
            );
            check(&image, lld);
        }
    }
}
/// SET32 writes a word modulo 2^32 in both personalities; LLD 23
/// incorrectly rejects unsigned values in the upper half (Y33-5).
#[test]
fn riscv64_set32_preserves_word_bits_in_both_personalities() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = cross_object(
        &t,
        "riscv64-linux-gnu",
        "set.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl word\n\
         word: .reloc word, R_RISCV_SET32, a+0x7fffffff\n.word 0\n\
         .reloc ., R_RISCV_SET32, a-0x80001234\n.word 0\n.globl a\n.set a, 0x1234\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&object], &["-static"]));
        assert_eq!(read_at_va(&image, sym_addr(&image, "word"), 8), [0x33, 0x12, 0, 0x80, 0, 0, 0, 0x80]);
    }
}
/// ld.lld's `-z notext` leaves a PIE's `.text` word naming an undefined
/// weak symbol to the loader, as a writable one is (Y29-2); GNU ld's x86-64
/// writes 0 with no record.
#[test]
fn x86_64_lld_notext_weak_text_word_stays_dynamic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = x86_64_library(&t);
    let object = x86_64_object(&t, "weak.s", ".text\n.globl _start\n_start: ret\nword: .quad w\n.weak w\n");
    let image = t.path("image");
    let flags = ["-pie", "-z", "notext"];
    success(link_as(&t, true, &image, &[&object, &library], &flags));
    assert_eq!(records(&image, "R_X86_64_64").len(), 1);
    success(link_as(&t, false, &image, &[&object, &library], &flags));
    assert!(records(&image, "R_X86_64_64").is_empty());
}
/// Narrow absolute fields against a symbol that does not move but that the
/// loader may bind, in a PIC output (Y29-3, Y28-2's sibling): lld refuses
/// any such symbol, GNU ld an undefined weak one for ABS16/ABS32 and
/// R_RISCV_32, and any global for MOVW_UABS_G*_NC/G3 and HI20.
#[test]
fn aarch64_riscv64_narrow_fields_refuse_loader_bound_symbols() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    // (target, field, output, GNU ld links, lld links)
    let cases = [
        ("aarch64-linux-gnu", ".word w", "-pie", false, false),
        ("aarch64-linux-gnu", ".hword w", "-pie", false, false),
        ("aarch64-linux-gnu", "movz x0, #:abs_g0:w", "-pie", true, false),
        ("aarch64-linux-gnu", "movk x0, #:abs_g0_nc:a", "-pie", false, true),
        ("aarch64-linux-gnu", ".word a", "-shared", true, false),
        ("aarch64-linux-gnu", ".word a", "-pie", true, true),
        ("riscv64-linux-gnu", ".word w", "-pie", false, false),
        ("riscv64-linux-gnu", "lui a0, %hi(a)", "-pie", false, true),
        ("riscv64-linux-gnu", ".word a", "-shared", true, false),
    ];
    let image = t.path("image");
    for (target, field, output, gnu, lld) in cases {
        let library = cross_library(&t, target);
        let object = cross_object(&t, target, "field.s", &format!(".text\n.globl _start\n_start: {field}\n.weak w\n"));
        // In another object, so the assembler leaves the field to the link.
        let absolute = cross_object(&t, target, "abs.s", ".globl a\n.set a, 0x1234\n");
        for (personality, links) in [(false, gnu), (true, lld)] {
            let objects = [&object, &absolute, &library];
            let out = link_as(&t, personality, &image, &objects.map(|p| p.as_path()), &[output]);
            let what = format!("{target} `{field}` {output} lld={personality}");
            assert_eq!(out.status.success(), links, "{what}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
}
/// Under `-z notext` an absolute word in `.text` naming an import or a
/// loader-bound weak symbol stays a symbolic text relocation, as GNU ld
/// does in a PIE and lld everywhere, not a copy or a link-time zero (Y29-4).
#[test]
fn aarch64_riscv64_notext_text_words_stay_symbolic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, word, record) in
        [("aarch64-linux-gnu", ".xword", "R_AARCH64_ABS64"), ("riscv64-linux-gnu", ".dword", "R_RISCV_64")]
    {
        let library = cross_library(&t, target);
        let object = cross_object(
            &t,
            target,
            "text.s",
            &format!(".text\n.globl _start\n_start: {word} pd\n{word} d\n{word} w\n.weak w\n"),
        );
        let image = t.path("image");
        for lld in [false, true] {
            let flags = ["-pie", "-z", "notext"];
            // GNU ld's AArch64 PIE still refuses a read-only word naming
            // protected data, as it would its copy (RG-4).
            let gnu_refuses = !lld && target.starts_with("aarch64");
            let out = link_as(&t, lld, &image, &[&object, &library], &flags);
            assert_eq!(out.status.success(), !gnu_refuses, "{target} lld={lld}");
            if gnu_refuses {
                let error = String::from_utf8_lossy(&out.stderr);
                assert!(error.contains("protected symbol `pd'"), "{error}");
                continue;
            }
            let symbolic = records(&image, record);
            assert_eq!(symbolic.len(), 3, "{target} lld={lld}: {symbolic:?}");
            assert!(records(&image, "COPY").is_empty(), "{target} lld={lld}");
        }
        // LLD keeps both strong pointers symbolic. GNU mode deliberately
        // differs from BFD: protected pd stays loader-bound, while ordinary d
        // still takes a copy. The unresolved weak word remains link-time zero.
        let flags = ["-no-pie", "-z", "notext"];
        success(link_as(&t, true, &image, &[&object, &library], &flags));
        assert_eq!(records(&image, record).len(), 2, "{target}");
        let out = link_as(&t, false, &image, &[&object, &library], &flags);
        assert_eq!(out.status.success(), target.starts_with("riscv64"), "{target}");
        if out.status.success() {
            assert!(out.stderr.is_empty(), "{out:?}");
            let symbolic = records(&image, record);
            assert_eq!(symbolic.len(), 1, "{symbolic:?}");
            assert_eq!(symbolic[0].split_whitespace().nth(4), Some("pd"), "{symbolic:?}");
            let copies = records(&image, "R_RISCV_COPY");
            assert_eq!(copies.len(), 1, "{copies:?}");
            assert_eq!(copies[0].split_whitespace().nth(4), Some("d"), "{copies:?}");
            let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
            assert!(
                symbols.lines().any(|line| {
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    fields.len() >= 8
                        && fields[7] == "pd"
                        && fields[6] == "UND"
                        && u64::from_str_radix(fields[1], 16) == Ok(0)
                }),
                "protected data must retain its library storage:\n{symbols}"
            );
            let words = read_at_va(&image, sym_addr(&image, "_start"), 24);
            assert_eq!(&words[..8], &[0; 8], "symbolic pd holds only its zero addend");
            assert_eq!(&words[8..16], &sym_addr(&image, "d").to_le_bytes());
            assert_eq!(&words[16..], &[0; 8], "undefined weak w remains zero");
            assert!(readelf_stdout(&["-dW"], &image).contains("TEXTREL"));
            // Without text relocations, copying protected pd is rejected;
            // BFD instead accepts it with a warning and splits its storage.
            let out = link_as(&t, false, &image, &[&object, &library], &["-no-pie", "-z", "text"]);
            assert!(!out.status.success(), "{out:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .contains("copy relocation against non-copyable protected symbol `pd'"),
                "{out:?}"
            );
            // Ordinary data still takes its original copy under -z text.
            let ordinary = cross_object(&t, target, "ordinary.s", &format!(".text\n.globl _start\n_start: {word} d\n"));
            success(link_as(&t, false, &image, &[&ordinary, &library], &["-no-pie", "-z", "text"]));
            assert!(records(&image, record).is_empty());
            let copies = records(&image, "R_RISCV_COPY");
            assert_eq!(copies.len(), 1, "{copies:?}");
            assert_eq!(copies[0].split_whitespace().nth(4), Some("d"), "{copies:?}");
            assert!(!readelf_stdout(&["-dW"], &image).contains("TEXTREL"));
        }
    }
}
/// GNU ld's AArch64 PIE under `-z notext`: a `.text` word naming library
/// data or a loader-bound weak symbol is a symbolic text relocation, while
/// one naming protected data or a protected function is refused (RG-4).
/// Writable words naming them link.
#[test]
fn aarch64_gnu_pie_text_word_naming_protected_import_is_refused() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "aarch64-linux-gnu";
    let library_object = cross_object(
        &t,
        target,
        "lib.s",
        ".data\n.globl d\n.type d,%object\n.size d,8\nd: .quad 1\n\
         .globl pd\n.protected pd\n.type pd,%object\n.size pd,8\npd: .quad 2\n\
         .text\n.globl pf\n.protected pf\n.type pf,%function\npf: ret\n",
    );
    let library = t.path("libpf.so");
    success(link(&library, &[&library_object], &["-shared"]));
    let image = t.path("image");
    for (word, links) in [("d", true), ("w", true), ("pd", false), ("pf", false)] {
        for section in [".text", ".data"] {
            let object = cross_object(
                &t,
                target,
                "word.s",
                &format!(".globl _start\n.text\n_start: ret\n{section}\n.xword {word}\n.weak w\n"),
            );
            let flags = ["-pie", "-z", "notext"];
            let links = links || section == ".data";
            let out = link_as(&t, false, &image, &[&object, &library], &flags);
            let what = format!("{word} in {section}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(out.status.success(), links, "{what}");
            if links {
                assert_eq!(records(&image, "R_AARCH64_ABS64").len(), 1, "{what}");
            }
            // lld writes the text relocation for each of them.
            success(link_as(&t, true, &image, &[&object, &library], &flags));
        }
    }
}
/// GNU ld under `-z notext -z nocopyreloc`: an executable's `.text` word
/// naming library data is a symbolic text relocation, not the copy the
/// option forbids (x86-64 and AArch64, PIE or not), and one naming
/// protected data is still refused (Y32-1). lld agrees but for the latter.
#[test]
fn gnu_nocopyreloc_text_word_naming_library_data_stays_symbolic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, word, record) in
        [("x86_64-linux-gnu", ".quad", "R_X86_64_64"), ("aarch64-linux-gnu", ".xword", "R_AARCH64_ABS64")]
    {
        let library = cross_library(&t, target);
        let image = t.path("image");
        for output in ["-no-pie", "-pie"] {
            let flags = [output, "-z", "notext", "-z", "nocopyreloc"];
            for (symbol, gnu_links) in [("d", true), ("pd", false)] {
                let object = cross_object(
                    &t,
                    target,
                    "text.s",
                    &format!(".text\n.globl _start\n_start: ret\n{word} {symbol}\n"),
                );
                for lld in [false, true] {
                    let out = link_as(&t, lld, &image, &[&object, &library], &flags);
                    let what =
                        format!("{target} {output} {symbol} lld={lld}: {}", String::from_utf8_lossy(&out.stderr));
                    assert_eq!(out.status.success(), gnu_links || lld, "{what}");
                    if out.status.success() {
                        assert_eq!(records(&image, record).len(), 1, "{what}");
                        assert!(records(&image, "COPY").is_empty(), "{what}");
                    }
                }
            }
        }
    }
}
/// `-z text` (ld.lld's default) refuses a PIE's `.text` word naming an
/// undefined weak symbol the loader may bind, which `-z notext` makes a
/// text relocation, rather than settle it to 0 (Y32-2): lld on x86-64
/// (R_X86_64_64 and SIZE) and both linkers on AArch64. GNU ld's x86-64
/// writes 0, as bald run as ld does.
#[test]
fn ztext_refuses_loader_bound_weak_text_word() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    // (target, word, GNU ld links under -z text, GNU ld links by default)
    let cases = [
        ("x86_64-linux-gnu", ".quad w", true, true),
        ("x86_64-linux-gnu", ".reloc ., R_X86_64_SIZE64, w\n.quad 0", true, true),
        ("x86_64-linux-gnu", ".reloc ., R_X86_64_SIZE32, w\n.long 0", true, true),
        ("aarch64-linux-gnu", ".xword w", false, true),
    ];
    let image = t.path("image");
    for (target, word, gnu_text, gnu_default) in cases {
        let library = cross_library(&t, target);
        let object =
            cross_object(&t, target, "weak.s", &format!(".text\n.globl _start\n_start: ret\n{word}\n.weak w\n"));
        for (flags, gnu) in [(&["-pie", "-z", "text"][..], gnu_text), (&["-pie"], gnu_default)] {
            for (lld, links) in [(false, gnu), (true, false)] {
                let out = link_as(&t, lld, &image, &[&object, &library], flags);
                let error = String::from_utf8_lossy(&out.stderr);
                let what = format!("{target} `{word}` {flags:?} lld={lld}: {error}");
                assert_eq!(out.status.success(), links, "{what}");
                if !links {
                    assert!(error.contains("read-only section"), "{what}");
                }
            }
        }
        // `-z notext`: a text relocation in both, but GNU ld's x86-64 zero.
        let flags = ["-pie", "-z", "notext"];
        success(link_as(&t, true, &image, &[&object, &library], &flags));
    }
}
/// ld.lld under `-z text`: an executable's read-only SIZE naming library
/// data takes a copy and the size at link time, as LLD does, rather than a
/// SIZE text relocation (Y32-3). GNU ld refuses it.
#[test]
fn x86_64_lld_ztext_size_of_library_data_takes_a_copy() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = cross_library(&t, "x86_64-linux-gnu");
    let object = x86_64_object(
        &t,
        "size.s",
        ".text\n.globl _start\n_start: ret\n.globl field\n\
         field: .reloc ., R_X86_64_SIZE64, d+3\n.quad 0\n\
         .reloc ., R_X86_64_SIZE32, d\n.long 0\n",
    );
    let image = t.path("image");
    for output in ["-no-pie", "-pie"] {
        let flags = [output, "-z", "text"];
        success(link_as(&t, true, &image, &[&object, &library], &flags));
        assert_eq!(records(&image, "R_X86_64_COPY").len(), 1, "{output}");
        assert!(records(&image, "R_X86_64_SIZE").is_empty(), "{output}");
        assert_eq!(
            read_at_va(&image, sym_addr(&image, "field"), 12),
            [11, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0],
            "{output}"
        );
        assert!(!link_as(&t, false, &image, &[&object, &library], &flags).status.success());
    }
    // `-z notext`: a SIZE text relocation each.
    let flags = ["-no-pie", "-z", "notext"];
    success(link_as(&t, true, &image, &[&object, &library], &flags));
    assert_eq!(records(&image, "R_X86_64_SIZE").len(), 2);
}
/// A SET_ULEB128/SUB_ULEB128 difference the reserved bytes cannot hold, or
/// a negative one, is refused, as GNU ld and lld refuse it (Y29-5).
#[test]
fn riscv64_uleb128_difference_must_fit_its_bytes() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let image = t.path("image");
    for (set, sub, fits) in
        [("a+0xfffffff", "a", true), ("a+0x10000000", "a", false), ("a", "b", false), ("b", "a", true)]
    {
        let object = cross_object(
            &t,
            "riscv64-linux-gnu",
            "uleb.s",
            &format!(
                ".text\n.globl _start\n_start: ret\n.data\n.globl a\na:\n\
                 .reloc a, R_RISCV_SET_ULEB128, {set}\n.reloc a, R_RISCV_SUB_ULEB128, {sub}\n\
                 .byte 0x80, 0x80, 0x80, 0x00\nb:\n"
            ),
        );
        let out = link(&image, &[&object], &["-static"]);
        assert_eq!(out.status.success(), fits, "{set} - {sub}");
        if fits {
            let field = read_at_va(&image, sym_addr(&image, "a"), 4);
            let value = field.iter().enumerate().fold(0u64, |v, (i, b)| v | u64::from(b & 0x7f) << (7 * i));
            assert_eq!(value, if sub == "a" && set != "b" { 0xfffffff } else { 4 });
        } else {
            assert!(String::from_utf8_lossy(&out.stderr).contains("out of range"));
        }
    }
}
/// A label difference naming an import has no dynamic form: GNU ld refuses
/// it ("unresolvable"), lld computes it from a stand-in address (Y29-6).
#[test]
fn riscv64_label_difference_against_import_is_unresolvable() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = cross_library(&t, "riscv64-linux-gnu");
    let object = cross_object(
        &t,
        "riscv64-linux-gnu",
        "diff.s",
        ".text\n.globl _start\n_start: ret\n.data\nx: .reloc x, R_RISCV_ADD64, d\n\
         .reloc x, R_RISCV_SUB64, x\n.dword 0\n",
    );
    let image = t.path("image");
    // ld.lld refuses it too, where LLD 23 writes a meaningless value (Y33-2).
    for lld in [false, true] {
        let out = link_as(&t, lld, &image, &[&object, &library], &["-pie"]);
        assert!(!out.status.success(), "lld={lld}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("unresolvable R_RISCV_ADD64"));
    }
    // So is one naming a shared library's preemptible IFUNC, in both modes.
    let ifunc = cross_object(
        &t,
        "riscv64-linux-gnu",
        "ifunc.s",
        ".text\n.globl f\n.type f,@gnu_indirect_function\nf: ret\n.data\n\
         x: .reloc x, R_RISCV_ADD32, f\n.reloc x, R_RISCV_SUB32, x\n.word 0\n",
    );
    for lld in [false, true] {
        let out = link_as(&t, lld, &t.path("lib.so"), &[&ifunc], &["-shared"]);
        assert!(!out.status.success(), "lld={lld}");
    }
    success(link_as(&t, true, &t.path("lib.so"), &[&ifunc], &["-shared", "-Bsymbolic"]));
    // A weak name nothing defines is no import: its field is 0, as in GNU ld.
    let weak =
        cross_object(&t, "riscv64-linux-gnu", "weak.s", ".data\nx: .reloc x, R_RISCV_SET32, w\n.word 0\n.weak w\n");
    success(link_as(&t, false, &image, &[&weak], &["-shared"]));
}
/// A RISC-V position-dependent executable's writable word naming an
/// undefined weak symbol is the link-time value, addend and all, with no
/// record: glibc's loader would leave a symbolic one 0 (Y29-7).
#[test]
fn riscv64_nopie_weak_word_keeps_its_addend() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = cross_library(&t, "riscv64-linux-gnu");
    let object = cross_object(
        &t,
        "riscv64-linux-gnu",
        "weak.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl word\nword: .dword w+8\n.weak w\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&object, &library], &["-no-pie"]));
        assert!(records(&image, "R_RISCV_64").is_empty(), "lld={lld}");
        assert_eq!(read_at_va(&image, sym_addr(&image, "word"), 8), [8, 0, 0, 0, 0, 0, 0, 0]);
    }
}
/// GNU ld applies R_RISCV_TLS_DTPREL64 in allocated data as the offset in
/// this module's block less 0x800; lld refuses it (Y29-8).
#[test]
fn riscv64_dtprel_in_allocated_data_is_gnu_only() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = cross_object(
        &t,
        "riscv64-linux-gnu",
        "dtprel.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl word\n\
         word: .reloc ., R_RISCV_TLS_DTPREL64, x+8\n.dword 0\n\
         .section .tdata,\"awT\",@progbits\n.dword 0\nx: .dword 1\n",
    );
    let image = t.path("image");
    success(link_as(&t, false, &image, &[&object], &["-static"]));
    let value = (8u64 + 8).wrapping_sub(0x800).to_le_bytes();
    assert_eq!(read_at_va(&image, sym_addr(&image, "word"), 8), value);
    assert!(!link_as(&t, true, &image, &[&object], &["-static"]).status.success());
}
/// The words of `image`'s symbol `name`, little-endian.
fn le_words(image: &Path, name: &str, count: usize) -> Vec<u64> {
    read_at_va(image, sym_addr(image, name), count * 8)
        .chunks(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
        .collect()
}
/// LoongArch's TLS_DTPREL32/64 in allocated data: this module's offset at
/// link time in both personalities, and in a shared library a record of
/// the same type for a preemptible variable, which only GNU ld writes
/// (Y30-16).
#[test]
fn loongarch64_dtprel_in_allocated_data() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "loongarch64-linux-gnu";
    let object = cross_object(
        &t,
        target,
        "dtprel.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl word\n\
         word: .reloc ., R_LARCH_TLS_DTPREL64, x+8\n.dword 0\n\
         .reloc ., R_LARCH_TLS_DTPREL32, x\n.word 0\n\
         .section .tdata,\"awT\",@progbits\n.dword 0\nx: .dword 1\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&object], &["-static"]));
        let bytes = read_at_va(&image, sym_addr(&image, "word"), 12);
        assert_eq!(bytes, [16, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0], "lld={lld}");
    }
    let global = cross_object(
        &t,
        target,
        "global.s",
        ".data\n.reloc ., R_LARCH_TLS_DTPREL64, x\n.dword 0\n\
         .section .tdata,\"awT\",@progbits\n.globl x\nx: .dword 1\n",
    );
    success(link_as(&t, false, &image, &[&global], &["-shared"]));
    assert_eq!(records(&image, "R_LARCH_TLS_DTPREL64").len(), 1);
    assert!(!link_as(&t, true, &image, &[&global], &["-shared"]).status.success());
}
/// LoongArch's narrow absolute fields against a symbol the loader may bind:
/// R_LARCH_32 against an undefined weak symbol, `la.abs` against any
/// global that does not move (GNU ld), anything preemptible (lld) (Y30-17).
#[test]
fn loongarch64_narrow_fields_refuse_loader_bound_symbols() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "loongarch64-linux-gnu";
    // (field, output, GNU ld links, lld links)
    let cases = [
        (".word w", "-pie", false, false),
        (".word a", "-shared", true, false),
        (".word a", "-pie", true, true),
        ("lu12i.w $a0, %abs_hi20(a)", "-shared", false, false),
        ("lu12i.w $a0, %abs_hi20(a)", "-pie", false, true),
    ];
    let image = t.path("image");
    let absolute = cross_object(&t, target, "abs.s", ".globl a\n.set a, 0x1234\n");
    let library = cross_library(&t, target);
    for (field, output, gnu, lld) in cases {
        let object = cross_object(&t, target, "field.s", &format!(".text\n.globl _start\n_start: {field}\n.weak w\n"));
        for (personality, links) in [(false, gnu), (true, lld)] {
            let objects = [object.as_path(), absolute.as_path(), library.as_path()];
            let out = link_as(&t, personality, &image, &objects, &[output]);
            assert_eq!(
                out.status.success(),
                links,
                "`{field}` {output} lld={personality}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
/// LoongArch under `-z notext`: an executable's R_LARCH_64 word in `.text`
/// naming a shared library's symbol stays a symbolic text relocation in
/// both personalities, even position-dependent (Y30-18); a writable word
/// naming an undefined weak symbol there keeps its addend at link time
/// (Y30-21).
#[test]
fn loongarch64_notext_and_nopie_weak_words() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "loongarch64-linux-gnu";
    let library = cross_library(&t, target);
    let object = cross_object(
        &t,
        target,
        "text.s",
        ".text\n.globl _start\n_start: .dword pd\n.dword d\n\
         .data\n.globl word\nword: .dword w+8\n.weak w\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        for output in ["-no-pie", "-pie"] {
            let flags = [output, "-z", "notext"];
            success(link_as(&t, lld, &image, &[&object, &library], &flags));
            // A PIE's weak data word is one more.
            let symbolic = records(&image, "R_LARCH_64");
            let count = if output == "-pie" { 3 } else { 2 };
            assert_eq!(symbolic.len(), count, "{output} lld={lld}: {symbolic:?}");
            assert!(records(&image, "COPY").is_empty(), "{output} lld={lld}");
        }
        success(link_as(&t, lld, &image, &[&object, &library], &["-no-pie", "-z", "notext"]));
        assert_eq!(le_words(&image, "word", 1), [8], "lld={lld}");
    }
}
/// GNU ld measures a shared library's ADD/SUB label difference naming its
/// own preemptible IFUNC to the IFUNC's PLT entry (Y30-19).
#[test]
fn loongarch64_gnu_label_difference_to_preemptible_ifunc_uses_its_plt() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = cross_object(
        &t,
        "loongarch64-linux-gnu",
        "ifunc.s",
        ".text\n.globl f\n.type f, @gnu_indirect_function\nf: ret\n\
         .data\n.globl word\nword: .reloc word, R_LARCH_ADD64, f\n\
         .reloc word, R_LARCH_SUB64, word\n.dword 0\n",
    );
    let image = t.path("lib.so");
    // ld.lld mode too, where LLD 23 uses a stand-in address (Y33-2).
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&object], &["-shared"]));
        assert_eq!(records(&image, "R_LARCH_JUMP_SLOT").len(), 1);
        let target = sym_addr(&image, "word").wrapping_add(le_words(&image, "word", 1)[0]);
        let plt = section_range(&image, ".plt");
        assert!(plt.contains(&target), "lld={lld}: {target:#x} not in .plt {plt:x?}");
    }
}
/// A LoongArch label difference naming a shared library's symbol has no
/// address to measure from: both modes refuse it, where GNU ld 2.44 and LLD
/// 23 write a meaningless value (Y33-2). An undefined weak one is 0.
#[test]
fn loongarch64_label_difference_against_import_is_unresolvable() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "loongarch64-linux-gnu";
    let library = cross_library(&t, target);
    let object = cross_object(
        &t,
        target,
        "diff.s",
        ".text\n.globl _start\n_start: ret\n.data\nx: .reloc x, R_LARCH_ADD64, d\n\
         .reloc x, R_LARCH_SUB64, x\n.dword 0\n",
    );
    let weak = cross_object(
        &t,
        target,
        "weak.s",
        ".data\ny: .reloc y, R_LARCH_ADD32, w\n.reloc y, R_LARCH_SUB32, y\n.word 0\n.weak w\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        for output in ["-pie", "-shared"] {
            let out = link_as(&t, lld, &image, &[&object, &library], &[output]);
            assert!(!out.status.success(), "lld={lld} {output}");
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(error.contains("unresolvable R_LARCH_ADD64"), "{error}");
        }
        success(link_as(&t, lld, &t.path("lib.so"), &[&weak], &["-shared"]));
    }
}
/// The address range of `image`'s section `name`.
fn section_range(image: &Path, name: &str) -> std::ops::Range<u64> {
    readelf_stdout(&["-SW"], image)
        .lines()
        .find(|line| line.contains(&format!(" {name} ")))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let at = fields.iter().position(|f| *f == name).unwrap();
            let start = u64::from_str_radix(fields[at + 2], 16).unwrap();
            start..start + u64::from_str_radix(fields[at + 4], 16).unwrap()
        })
        .unwrap()
}
/// lld's one-instruction TLS descriptor address (`pcaddi`,
/// R_LARCH_TLS_DESC_PCREL20_S2): kept in a shared library, rewritten to
/// local-exec in an executable; GNU ld 2.44 cannot link it (Y30-20).
#[test]
fn loongarch64_lld_tls_descriptor_pcaddi() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = cross_object(
        &t,
        "loongarch64-linux-gnu",
        "desc.s",
        ".text\n.globl _start\n_start:\n.reloc ., R_LARCH_TLS_DESC_PCREL20_S2, x\n\
         pcaddi $a0, 0\n.reloc ., R_LARCH_TLS_DESC_LD, x\nld.d $ra, $a0, 0\n\
         .reloc ., R_LARCH_TLS_DESC_CALL, x\njirl $ra, $ra, 0\n\
         .section .tdata,\"awT\",@progbits\n.dword 0\n.globl x\nx: .dword 1\n",
    );
    let image = t.path("image");
    success(link_as(&t, true, &image, &[&object], &["-static"]));
    let words: Vec<u32> = read_at_va(&image, sym_addr(&image, "_start"), 12)
        .chunks(4)
        .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
        .collect();
    // nop; lu12i.w $a0, 0; ori $a0, $zero, 8
    assert_eq!(words, [0x0340_0000, 0x1400_0004, 0x0380_2004]);
    success(link_as(&t, true, &image, &[&object], &["-shared"]));
    assert_eq!(records(&image, "R_LARCH_TLS_DESC").len(), 1);
    let pcaddi = read_at_va(&image, sym_addr(&image, "_start"), 4);
    assert_eq!(u32::from_le_bytes(pcaddi.try_into().unwrap()) >> 25, 0x0c);
    assert!(!link_as(&t, false, &image, &[&object], &["-static"]).status.success());
}
/// GNU ld's dynamic R_PPC64_TPREL64: a shared library's word names its
/// variable, or for its own non-preemptible one has no symbol and the
/// offset in the TLS segment as addend; an executable's names a library's
/// variable (Y30-12). An executable's DTPREL64 word naming a library's
/// variable takes a record too (Y30-14). lld knows neither.
#[test]
fn ppc64_gnu_thread_local_words_take_loader_records() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "powerpc64le-linux-gnu";
    let library = cross_object(
        &t,
        target,
        "lib.s",
        ".abiversion 2\n.section .tdata,\"awT\",@progbits\n.quad 0\ntl: .quad 1\n\
         .globl th\n.hidden th\nth: .quad 2\n.globl tg\ntg: .quad 3\n\
         .data\n.quad tl@tprel+8\n.quad th@tprel\n.quad tg@tprel+8\n",
    );
    let shared = t.path("libtls.so");
    success(link_as(&t, false, &shared, &[&library], &["-shared"]));
    let tprel = records(&shared, "R_PPC64_TPREL64");
    assert_eq!(tprel.len(), 3, "{tprel:?}");
    assert_eq!(tprel.iter().filter(|r| r.trim_end().ends_with(" 10")).count(), 2, "{tprel:?}");
    assert!(tprel.iter().any(|r| r.contains("tg + 8")), "{tprel:?}");
    assert!(!link_as(&t, true, &t.path("lld.so"), &[&library], &["-shared"]).status.success());
    let exe = cross_object(
        &t,
        target,
        "exe.s",
        ".abiversion 2\n.globl _start\n_start: blr\n.data\n.quad tg@tprel\n.quad tg@dtprel\n",
    );
    let image = t.path("image");
    success(link_as(&t, false, &image, &[&exe, &shared], &["-no-pie"]));
    assert_eq!(records(&image, "R_PPC64_TPREL64").len(), 1);
    assert_eq!(records(&image, "R_PPC64_DTPREL64").len(), 1);
}
/// ld.lld refuses a DTPREL64 word naming another module's thread-local,
/// where LLD 23 writes a stand-in value; GNU ld leaves it to a record
/// (Y33-2).
#[test]
fn ppc64_lld_dtprel64_against_imported_thread_local_is_refused() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "powerpc64le-linux-gnu";
    let library =
        cross_object(&t, target, "lib.s", ".abiversion 2\n.section .tdata,\"awT\",@progbits\n.globl tg\ntg: .quad 3\n");
    let shared = t.path("libtls.so");
    success(link_as(&t, false, &shared, &[&library], &["-shared"]));
    let exe = cross_object(&t, target, "exe.s", ".abiversion 2\n.globl _start\n_start: blr\n.data\n.quad tg@dtprel\n");
    let image = t.path("image");
    success(link_as(&t, false, &image, &[&exe, &shared], &["-no-pie"]));
    assert_eq!(records(&image, "R_PPC64_DTPREL64").len(), 1);
    for output in ["-no-pie", "-pie", "-shared"] {
        let out = link_as(&t, true, &image, &[&exe, &shared], &[output]);
        assert!(!out.status.success(), "{output}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("R_PPC64_DTPREL64 against `tg`"));
    }
    // The library's own thread-local is fine in both modes.
    success(link_as(&t, true, &t.path("own.so"), &[&library], &["-shared"]));
}
/// GNU ld 2.44's ppc64 position-dependent executable gives a writable
/// narrow or PC-relative field naming a weak reference the loader may bind
/// a record of its own type, as it does a pointer, so a definition the
/// loader finds is seen; ld.lld mode writes the link-time value (Y33-4).
#[test]
fn ppc64_gnu_nopie_weak_fields_take_loader_records() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "powerpc64le-linux-gnu";
    let lib = cross_object(&t, target, "lib.s", ".abiversion 2\n.data\n.globl d\nd: .quad 1\n");
    let library = t.path("libdef.so");
    success(link(&library, &[&lib], &["-shared", "-soname", "libdef.so"]));
    let object = cross_object(
        &t,
        target,
        "weak.s",
        ".abiversion 2\n.globl _start\n_start: blr\n.data\n.weak w\n\
         .globl a32,a16,r64,r32,unaligned,aligned\n\
         a32: .reloc ., R_PPC64_ADDR32, w+8\n.long 0\na16: .reloc ., R_PPC64_ADDR16, w\n.short 0\n\
         .balign 8\nr64: .reloc ., R_PPC64_REL64, w+8\n.quad 0\nr32: .reloc ., R_PPC64_REL32, w\n.long 0\n\
         unaligned: .reloc ., R_PPC64_ADDR64, w\n.quad 0\n\
         .balign 8\naligned: .reloc ., R_PPC64_ADDR64, w\n.quad 0\n",
    );
    let fields = [
        ("a32", "R_PPC64_ADDR32", 4, 8u64, false),
        ("a16", "R_PPC64_ADDR16", 2, 0, false),
        ("r64", "R_PPC64_REL64", 8, 8, true),
        ("r32", "R_PPC64_REL32", 4, 0, true),
        // The input ADDR64 at .data+20 is unaligned, so GNU converts its
        // loader record to UADDR64. An aligned word keeps ADDR64.
        ("unaligned", "R_PPC64_UADDR64", 8, 0, false),
        ("aligned", "R_PPC64_ADDR64", 8, 0, false),
    ];
    let verify = |image: &Path, dynamic: bool| {
        let relocations = readelf_stdout(&["-rW"], image);
        assert_eq!(
            relocations.lines().filter(|line| line.contains("R_PPC64_")).count(),
            if dynamic { fields.len() } else { 0 },
            "{relocations}"
        );
        for (name, kind, width, addend, relative) in fields {
            let address = sym_addr(image, name);
            if dynamic {
                assert!(
                    relocations.lines().any(|line| {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        fields.len() == 7
                            && u64::from_str_radix(fields[0], 16) == Ok(address)
                            && fields[2] == kind
                            && fields[4] == "w"
                            && u64::from_str_radix(fields[6], 16) == Ok(addend)
                    }),
                    "{name}: {relocations}"
                );
            } else {
                let value = if relative { addend.wrapping_sub(address) } else { addend };
                assert_eq!(read_at_va(image, address, width), value.to_le_bytes()[..width], "{name}");
            }
        }
    };
    let image = t.path("image");
    for flags in [&[][..], &["-z", "dynamic-undefined-weak"], &["-z", "nodynamic-undefined-weak"]] {
        let dynamic = flags.last() != Some(&"nodynamic-undefined-weak");
        let mut options = vec!["-no-pie"];
        options.extend_from_slice(flags);
        success(link_as(&t, false, &image, &[&object, &library], &options));
        verify(&image, dynamic);
        if available("powerpc64le-linux-gnu-ld") {
            let reference = t.path("reference");
            success(
                Command::new("powerpc64le-linux-gnu-ld")
                    .args(&options)
                    .args([&object, &library])
                    .arg("-o")
                    .arg(&reference)
                    .output()
                    .unwrap(),
            );
            verify(&reference, dynamic);
        }
    }
    success(link_as(&t, true, &image, &[&object, &library], &["-no-pie"]));
    verify(&image, false);
    let reference = t.path("lld-reference");
    success(
        bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld)
            .arg("-no-pie")
            .args([&object, &library])
            .arg("-o")
            .arg(&reference)
            .output()
            .unwrap(),
    );
    verify(&reference, false);
}
/// In ld.lld mode a narrow absolute ppc64 field cannot name a symbol the
/// loader may bind (lld refuses); GNU ld links it (Y30-13).
#[test]
fn ppc64_lld_narrow_fields_refuse_loader_bound_symbols() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "powerpc64le-linux-gnu";
    let absolute = cross_object(&t, target, "abs.s", ".globl a\n.set a, 0x1234\n");
    let library = cross_library(&t, target);
    let image = t.path("image");
    for (field, output) in [(".long w", "-pie"), (".long a", "-shared"), ("lis 3, a@highest", "-shared")] {
        let object = cross_object(
            &t,
            target,
            "field.s",
            &format!(".abiversion 2\n.text\n.globl _start\n_start: {field}\n.weak w\n"),
        );
        let objects = [object.as_path(), absolute.as_path(), library.as_path()];
        success(link_as(&t, false, &image, &objects, &[output]));
        assert!(!link_as(&t, true, &image, &objects, &[output]).status.success(), "`{field}` {output}");
    }
}
/// A shared library's conditional branch to a preemptible function it
/// defines goes through the function's PLT stub; to one another object
/// defines it is refused, as no `nop` follows to restore r2 (Y30-15).
#[test]
fn ppc64_conditional_branch_to_preemptible_function_uses_its_plt() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let target = "powerpc64le-linux-gnu";
    let caller = ".abiversion 2\n.text\n.globl f\n.type f, @function\nf: cmpd 3, 3\nbeq 0, g\nblr\n";
    let callee = ".globl g\n.type g, @function\ng: li 3, 42\nblr\n";
    let same = cross_object(&t, target, "same.s", &format!("{caller}{callee}"));
    let image = t.path("lib.so");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&same], &["-shared"]));
        assert_eq!(records(&image, "R_PPC64_JMP_SLOT").len(), 1, "lld={lld}");
        let insn = read_at_va(&image, sym_addr(&image, "f") + 4, 4);
        let insn = u32::from_le_bytes(insn.try_into().unwrap());
        let disp = (insn & 0xfffc) as i16 as i64;
        assert_ne!(
            (sym_addr(&image, "f") + 4).wrapping_add_signed(disp),
            sym_addr(&image, "g"),
            "lld={lld}: the branch bypasses the PLT"
        );
    }
    let split = cross_object(&t, target, "caller.s", caller);
    let other = cross_object(&t, target, "callee.s", &format!(".abiversion 2\n.text\n{callee}"));
    for lld in [false, true] {
        let out = link_as(&t, lld, &image, &[&split, &other], &["-shared"]);
        assert!(!out.status.success(), "lld={lld}");
    }
}
