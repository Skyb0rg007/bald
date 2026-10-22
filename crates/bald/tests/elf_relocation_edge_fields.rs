#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{
    available, clang_object, read_at_va, readelf_stdout, sym_addr,
};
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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn arm_narrow_absolute_fields_use_elf32_arithmetic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, big) in [("arm-linux-gnueabi", false), ("armeb-linux-gnueabi", true)] {
        let provider = clang_object(
            &t.path("provider.s"),
            ".globl value\n.set value,-2\n",
            &["-target", target],
        );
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
            if big {
                [0xff, 0xfe, 0xfe]
            } else {
                [0xfe, 0xff, 0xfe]
            }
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
    let field = u64::from_be_bytes(
        read_at_va(&image, sym_addr(&image, "field"), 8)
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        field,
        sym_addr(&image, "value")
            .wrapping_add(5)
            .wrapping_sub(sym_addr(&image, "_GLOBAL_OFFSET_TABLE_"))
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
        for (kind, width) in [
            ("R_PPC64_ADDR64", 8),
            ("R_PPC64_REL64", 8),
            ("R_PPC64_ADDR32", 4),
            ("R_PPC64_TOC", 8),
        ] {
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
                    assert_eq!(
                        out.status.success(),
                        !truncated,
                        "{target}/{kind}/{offset}/{size}: {error}"
                    );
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
        success(link(
            &image,
            &[&object],
            &["--defsym=foo=0x7fffffffffffffff"],
        ));
        let (start, field) = (sym_addr(&image, "_start"), sym_addr(&image, "field"));
        let bytes = read_at_va(&image, field, 24);
        let words: Vec<u64> = bytes
            .chunks(8)
            .map(|word| {
                let word = word.try_into().unwrap();
                if target.starts_with("aarch64_be") {
                    u64::from_be_bytes(word)
                } else {
                    u64::from_le_bytes(word)
                }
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
    let value = sym_addr(&image, "_start")
        .wrapping_add(max)
        .wrapping_sub(word(8));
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
        success(link(
            &image,
            &[&object],
            &["--defsym=foo=0x7fffffffffffffff"],
        ));
        let (start, field) = (sym_addr(&image, "_start"), sym_addr(&image, "field"));
        let words: Vec<u64> = read_at_va(&image, field, 24)
            .chunks(8)
            .map(|word| {
                let word = word.try_into().unwrap();
                if big {
                    u64::from_be_bytes(word)
                } else {
                    u64::from_le_bytes(word)
                }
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
            assert_eq!(
                out.status.success(),
                fits,
                "{target}/{kind}/{offset}: {error}"
            );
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
type NarrowCase = (
    &'static str,
    &'static str,
    i64,
    Option<&'static [u8]>,
    Option<&'static [u8]>,
);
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
        (
            "R_X86_64_PC16",
            ".word",
            -0x8000,
            Some(&[0, 0x80]),
            Some(&[0, 0x80]),
        ),
    ];
    for (relocation, directive, value, gnu, lld) in cases {
        // The field is the first byte of .data, placed at 0x500000.
        let place = if relocation.contains("PC") {
            0x50_0000
        } else {
            0
        };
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
            let out = link_as(
                &t,
                lld_mode,
                &image,
                &[&object],
                &["-Ttext=0x401000", "-Tdata=0x500000"],
            );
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
    success(link(
        &library,
        &[&object],
        &["-shared", "-soname", "libdef.so"],
    ));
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
    for relocation in [
        "movl $w, %eax",
        "movq $w, %rax",
        "movw $w, %ax",
        "movb $w, %al",
    ] {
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
        success(link_as(
            &t,
            true,
            &image,
            &[&object, &library],
            &["-pie", "-z", "nodynamic-undefined-weak"],
        ));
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
    assert_eq!(
        read_at_va(&image, sym_addr(&image, "field"), 8),
        [3, 0, 0, 0, 0, 0, 0, 0]
    );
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
    let object = x86_64_object(
        &t,
        "text.s",
        ".text\n.globl _start\n_start: movabs $dso_pd, %rax\nret\n",
    );
    let image = t.path("image");
    let flags = ["-no-pie", "-z", "notext"];
    success(link_as(&t, true, &image, &[&object, &library], &flags));
    let relocations = readelf_stdout(&["-rW"], &image);
    assert!(
        relocations.contains("R_X86_64_64") && relocations.contains("dso_pd"),
        "{relocations}"
    );
    assert!(!relocations.contains("R_X86_64_COPY"), "{relocations}");
    let out = link_as(&t, false, &image, &[&object, &library], &flags);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("protected"));
    // ld.lld's default `-z text` keeps the copy and its refusal.
    assert!(
        !link_as(&t, true, &image, &[&object, &library], &["-no-pie"])
            .status
            .success()
    );
}
