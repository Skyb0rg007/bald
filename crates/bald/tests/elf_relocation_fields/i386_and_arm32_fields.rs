#![cfg(target_os = "linux")]
//! i386 and 32-bit ARM relocation fields the relocation grid found wrong
//! (Y30): each checked against what GNU ld 2.44 and LLD 23 do. The i386
//! programs run natively or through the configured i386 runner against real 32-bit glibc.
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_base::{bald_executable, i386};
use bald_test_support_elf::elf_metadata::section_address;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn libc32() -> PathBuf {
    std::env::var_os("BALD_TEST_I386_LIBC")
        .map_or_else(|| PathBuf::from("/usr/lib/i386-linux-gnu/libc.so.6"), PathBuf::from)
}

/// Select GNU or LLD explicitly, independent of the default or inherited environment.
fn link_as(t: &TestDir, lld: bool, image: &Path, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld {
        let program = t.path("ld.lld");
        if !program.exists() {
            std::os::unix::fs::symlink(bald_executable(), &program).unwrap();
        }
        program
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .arg(if lld { "--personality=lld" } else { "--personality=gnu" })
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(inputs)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}
fn success(out: Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
fn refused(out: Output, what: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "linked; expected a refusal ({what})");
    assert!(stderr.contains(what), "{stderr}");
}
/// The dynamic relocations of `image` whose line mentions `what`.
fn records(image: &Path, what: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image).lines().filter(|line| line.contains(what)).map(str::to_owned).collect()
}

/// Can this host assemble, link against and run 32-bit glibc programs?
fn i386_ready() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let ok = libc32().exists() && i386::loader().exists() && {
            let t = TestDir::new();
            let src = t.path("probe.s");
            std::fs::write(&src, ".globl _start\n_start: mov $1, %eax\nxor %ebx, %ebx\nint $0x80\n").unwrap();
            let obj = t.path("probe.o");
            let image = t.path("probe");
            Command::new("cc").args(["-m32", "-c", "-o"]).arg(&obj).arg(&src).output().is_ok_and(|o| o.status.success())
                && link_as(&t, false, &image, &[&obj], &["-m", "elf_i386"]).status.success()
                && i386::run(&image).is_ok_and(|o| o.status.success())
        };
        if !ok {
            eprintln!("skipping: 32-bit x86 toolchain and glibc required");
        }
        ok
    })
}
/// Assemble i386 `source` with `cc -m32` (GNU as: `@SIZE`, `@dtpoff`).
fn i386_object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    let out = Command::new("cc").args(["-m32", "-c", "-o"]).arg(&obj).arg(&src).output().unwrap();
    success(out);
    obj
}
/// A bald-linked i386 shared library from `source`.
fn i386_library(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let object = i386_object(t, &format!("{name}.s"), source);
    let library = t.path(&format!("{name}.so"));
    success(link_as(t, false, &library, &[&object], &["-m", "elf_i386", "-shared", "-soname", &format!("{name}.so")]));
    library
}
/// Link a dynamic i386 program from `inputs` (glibc last) and return its
/// exit status.
fn i386_run(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> i32 {
    let image = t.path(if lld { "prog.lld" } else { "prog.ld" });
    let libc = libc32();
    let loader = i386::loader();
    let mut all = inputs.to_vec();
    all.push(&libc);
    let mut args = vec!["-m", "elf_i386", "-dynamic-linker", loader.to_str().unwrap(), "-rpath"];
    let dir = t.path("");
    args.push(dir.to_str().unwrap());
    args.extend_from_slice(flags);
    success(link_as(t, lld, &image, &all, &args));
    let out = i386::run(&image).unwrap();
    out.status.code().unwrap_or(-1)
}

/// An executable's R_386_SIZE32 of an undefined weak symbol is 0 with no
/// dynamic record, as GNU ld writes it: glibc would apply a record through
/// the null symbol and crash (Y30-1).
#[test]
fn i386_size32_of_undefined_weak_is_zero_in_executables() {
    if !i386_ready() {
        return;
    }
    let t = TestDir::new();
    let object = i386_object(
        &t,
        "size.s",
        ".globl _start\n_start: mov sz, %ebx\nmov $1, %eax\nint $0x80\n\
         .data\nsz: .long w@SIZE\n.weak w\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for lld in [false, true] {
        for flags in [&["-no-pie"][..], &["-pie", "-z", "notext"][..]] {
            assert_eq!(i386_run(&t, lld, &[&object], flags), 0, "{flags:?}");
            let image = t.path(if lld { "prog.lld" } else { "prog.ld" });
            assert!(records(&image, "R_386_SIZE32").is_empty(), "{flags:?}");
        }
    }
}

/// R_386_PC16 is refused outside -0x10000..0xffff, as GNU ld and lld refuse
/// it, rather than wrapped (Y30-2).
#[test]
fn i386_pc16_out_of_range_is_refused() {
    if !i386_ready() {
        return;
    }
    let t = TestDir::new();
    let object = i386_object(
        &t,
        "pc16.s",
        ".globl _start\n_start: ret\n.word abs_sym - .\n\
         .globl abs_sym\nabs_sym = 0x1234\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        let out = link_as(&t, lld, &image, &[&object], &["-m", "elf_i386", "-static"]);
        refused(out, "out of range for R_386_PC16");
    }
}

/// A PIC image's word naming its own IFUNC with an addend is the `.iplt`
/// stub's address plus it (R_386_RELATIVE), as with lld; R_386_IRELATIVE
/// would have the loader call resolver+A (Y30-3, Y29-1's i386 form).
/// A zero addend uses that stub with lld, and invokes the resolver with GNU ld.
#[test]
fn i386_ifunc_word_with_addend_is_relative_to_its_stub() {
    if !i386_ready() {
        return;
    }
    let t = TestDir::new();
    let object = i386_object(
        &t,
        "ifunc.s",
        ".globl _start\n_start: call 1f\n1: pop %ebx\n\
         addl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx\n\
         mov word@GOTOFF(%ebx), %eax\nsub $8, %eax\ncall *%eax\n\
         mov %eax, %ebx\nmov $1, %eax\nint $0x80\n\
         .type f, @gnu_indirect_function\nresolver:\nf: call 2f\n2: pop %eax\n\
         lea f_impl-2b(%eax), %eax\nret\n.balign 4\nf_impl: mov $42, %eax\nret\n\
         .data\n.globl word\nword: .long f+8\n.long f\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    for lld in [false, true] {
        assert_eq!(i386_run(&t, lld, &[&object], &["-pie", "-z", "notext"]), 42);
        let image = t.path(if lld { "prog.lld" } else { "prog.ld" });
        let word = sym_addr(&image, "word");
        let at = |address: u64| {
            records(&image, "R_386_")
                .into_iter()
                .find(|line| line.starts_with(&format!("{address:08x}")))
                .unwrap_or_default()
        };
        let stub = section_address(&image, ".iplt");
        let resolver = sym_addr(&image, "resolver");
        let value = |address| u32::from_le_bytes(read_at_va(&image, address, 4).try_into().unwrap()) as u64;
        assert!(at(word).contains("R_386_RELATIVE"), "{}", at(word));
        assert_eq!(value(word), stub + 8, "lld={lld}: IFUNC stub plus addend");
        let kind = if lld { "R_386_RELATIVE" } else { "R_386_IRELATIVE" };
        assert!(at(word + 4).contains(kind), "{}", at(word + 4));
        assert_eq!(value(word + 4), if lld { stub } else { resolver }, "lld={lld}: zero-addend IFUNC word");
        // The stub jumps through a distinct GOT slot, whose IRELATIVE invokes f's resolver.
        assert_eq!(read_at_va(&image, stub, 2), [0xff, 0xa3]);
        let displacement = i32::from_le_bytes(read_at_va(&image, stub + 2, 4).try_into().unwrap()) as i64;
        let slot = sym_addr(&image, "_GLOBAL_OFFSET_TABLE_").checked_add_signed(displacement).unwrap();
        assert!(at(slot).contains("R_386_IRELATIVE"), "{}", at(slot));
        assert_eq!(value(slot), resolver, "lld={lld}: stub's IFUNC resolver addend");
    }
}

/// An executable's R_386_PC32 the loader fills (a dynamic R_386_PC32), as
/// with GNU ld and lld: one naming an undefined weak symbol in a PIE
/// (Y30-4), one naming a library's protected variable in writable data
/// (Y30-5), and in ld.lld mode under `-z notext` a read-only word naming a
/// library's protected function (Y30-7). The place holds the addend, 0
/// included, for the loader to add S - P to (as `-z nocopyreloc` needs too).
#[test]
fn i386_executable_pc32_words_the_loader_fills() {
    if !i386_ready() {
        return;
    }
    let t = TestDir::new();
    let library = i386_library(
        &t,
        "libv",
        ".data\n.globl v\n.protected v\n.type v,@object\n.size v,4\nv: .long 42\n\
         .globl d\n.type d,@object\n.size d,4\nd: .long 42\n\
         .text\n.globl f\n.protected f\n.type f,@function\nf: mov $42, %eax\nret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    // Exit with the word `word - .` names, dereferenced (`read`) or called.
    let program = |name: &str, symbol: &str, section: &str| {
        i386_object(
            &t,
            name,
            &format!(
                ".globl _start\n_start: call 1f\n1: pop %ecx\nlea word-1b(%ecx), %ecx\n\
                 mov (%ecx), %eax\nadd %ecx, %eax\nmov (%eax), %ebx\nmov $1, %eax\nint $0x80\n\
                 {section}\nword: .long {symbol} - .\n.weak w\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
        )
    };
    let weak = i386_object(
        &t,
        "weak.s",
        ".globl _start\n_start: call 1f\n1: pop %ecx\nlea word-1b(%ecx), %ecx\n\
         mov (%ecx), %ebx\nadd %ecx, %ebx\nmov $1, %eax\nint $0x80\n\
         .data\nword: .long w - .\n.weak w\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let protected = program("protected.s", "v", ".data");
    let nocopy = program("nocopy.s", "d", ".data");
    for lld in [false, true] {
        assert_eq!(i386_run(&t, lld, &[&weak], &["-pie"]), 0, "weak lld={lld}");
        for output in ["-no-pie", "-pie"] {
            let what = format!("{output} lld={lld}");
            assert_eq!(i386_run(&t, lld, &[&protected, &library], &[output]), 42, "protected {what}");
            let image = t.path(if lld { "prog.lld" } else { "prog.ld" });
            assert_eq!(records(&image, "R_386_PC32").len(), 1, "{what}");
        }
    }
    for output in ["-no-pie", "-pie"] {
        let flags = [output, "-z", "nocopyreloc"];
        assert_eq!(i386_run(&t, false, &[&nocopy, &library], &flags), 42);
    }
    // ld.lld's -z notext: a text word naming a protected function.
    let text = i386_object(
        &t,
        "text.s",
        ".globl _start\n_start: call *word\nmov %eax, %ebx\nmov $1, %eax\nint $0x80\n\
         word: .long f\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let flags = ["-no-pie", "-z", "notext"];
    assert_eq!(i386_run(&t, true, &[&text, &library], &flags), 42);
    let image = t.path("prog.lld");
    assert_eq!(records(&image, "R_386_32").len(), 1);
}

#[test]
fn i386_pie_non_pic_import_calls_stay_symbolic() {
    let t = TestDir::new();
    let library = i386_library(&t, "calls", ".text\n.globl f\n.type f,@function\nf: mov $42,%eax\nret\n");
    let object = i386_object(&t, "call.s", ".globl _start\n_start: call f\nmov %eax,%ebx\nmov $1,%eax\nint $0x80\n");
    let image = t.path("image");
    for lld in [false, true] {
        for text in ["notext", "text"] {
            let out = link_as(&t, lld, &image, &[&object, &library], &["-m", "elf_i386", "-pie", "-z", text]);
            if text == "text" {
                assert!(!out.status.success());
            } else {
                success(out);
                assert_eq!(records(&image, "R_386_PC32").len(), 1);
                assert!(readelf_stdout(&["-dW"], &image).contains("TEXTREL"));
                if i386_ready() {
                    assert_eq!(i386_run(&t, lld, &[&object, &library], &["-pie", "-z", text]), 42);
                }
            }
        }
        for relocation in ["R_386_PC16", "R_386_PC8", "R_386_GOTOFF"] {
            let narrow = i386_object(&t, "narrow.s", &format!(".text\n.reloc ., {relocation}, f\n.long 0\n"));
            assert!(
                !link_as(&t, lld, &image, &[&object, &narrow, &library], &["-m", "elf_i386", "-pie", "-z", "notext"])
                    .status
                    .success()
            );
        }
    }
    success(link_as(&t, false, &image, &[&object, &library], &["-m", "elf_i386", "-pie"]));
}

/// R_386_TLS_LDO_32 against another module's thread-local has no value: GNU
/// ld refuses it ("unresolvable"), and so does bald (Y30-6).
#[test]
fn i386_ldo32_against_imported_thread_local_is_refused() {
    if !i386_ready() {
        return;
    }
    let t = TestDir::new();
    let library = i386_library(
        &t,
        "libt",
        ".section .tdata,\"awT\",@progbits\n.globl t\n.type t,@tls_object\n.size t,4\n\
         t: .long 42\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let object = i386_object(
        &t,
        "ldo.s",
        ".globl _start\n_start: ret\n.data\noff: .long t@dtpoff\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        let loader = i386::loader();
        let flags = ["-m", "elf_i386", "-dynamic-linker", loader.to_str().unwrap()];
        let out = link_as(&t, lld, &image, &[&object, &library], &flags);
        refused(out, "unresolvable R_386_TLS_LDO_32");
    }
}

const ARM: &str = "armv7a-linux-gnueabihf";
fn arm_ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for ARM relocation tests");
        false
    }
}
fn arm_object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", ARM])
}
/// An ARM shared library exporting data `d`, protected data `pd`, a
/// function `f`, protected function `pf` and thread-local `t`.
fn arm_library(t: &TestDir) -> PathBuf {
    let object = arm_object(
        t,
        "lib.s",
        ".data\n.globl d\n.type d,%object\n.size d,4\nd: .long 1\n\
         .globl pd\n.protected pd\n.type pd,%object\n.size pd,4\npd: .long 2\n\
         .text\n.globl f\n.type f,%function\nf: bx lr\n\
         .globl pf\n.protected pf\n.type pf,%function\npf: bx lr\n\
         .section .tdata,\"awT\",%progbits\n.globl t\n.type t,%object\n.size t,4\nt: .long 3\n",
    );
    let library = t.path("libdef.so");
    success(link_as(t, false, &library, &[&object], &["-shared", "-soname", "libdef.so"]));
    library
}

/// Under `-z notext` an ARM executable's read-only ABS32 (or TARGET1) word naming
/// an import stays a symbolic text relocation, as with GNU ld and lld: no
/// canonical PLT entry or copy, so a protected import works (Y30-8). GNU
/// mode's position-dependent executable keeps GNU ld's copy for default
/// data.
#[test]
fn arm_notext_text_words_stay_symbolic() {
    if !arm_ready() {
        return;
    }
    let t = TestDir::new();
    let library = arm_library(&t);
    let object =
        arm_object(&t, "text.s", ".text\n.globl _start\n_start: bx lr\n.long pd\n.long d\n.long pf\n.long f\n");
    let image = t.path("image");
    for (lld, output) in [(false, "-pie"), (true, "-pie"), (true, "-no-pie")] {
        let flags = [output, "-z", "notext"];
        success(link_as(&t, lld, &image, &[&object, &library], &flags));
        let symbolic = records(&image, "R_ARM_ABS32");
        assert_eq!(symbolic.len(), 4, "lld={lld} {output}: {symbolic:?}");
        assert!(records(&image, "COPY").is_empty(), "lld={lld} {output}");
    }
    // BFD copies protected pd and canonicalizes protected pf here. Bald
    // preserves their library identity under -z notext; ordinary d/f retain
    // their copy/canonical entry, independently of the protected policy.
    let out = link_as(&t, false, &image, &[&object, &library], &["-no-pie", "-z", "notext"]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let symbolic = records(&image, "R_ARM_ABS32");
    let mut names: Vec<&str> = symbolic.iter().map(|line| line.split_whitespace().nth(4).unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["pd", "pf"], "{symbolic:?}");
    for (record, symbol) in [("R_ARM_COPY", "d"), ("R_ARM_JUMP_SLOT", "f")] {
        let rows = records(&image, record);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].split_whitespace().nth(4), Some(symbol), "{rows:?}");
    }
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
    for name in ["pd", "pf"] {
        assert!(
            symbols.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() >= 8
                    && fields[7] == name
                    && fields[6] == "UND"
                    && u64::from_str_radix(fields[1], 16) == Ok(0)
            }),
            "protected {name} must retain its library address:\n{symbols}"
        );
    }
    let words = read_at_va(&image, sym_addr(&image, "_start") + 4, 16);
    assert_eq!(&words[..4], &[0; 4], "symbolic pd holds only its zero addend");
    assert_eq!(&words[4..8], &(sym_addr(&image, "d") as u32).to_le_bytes());
    assert_eq!(&words[8..12], &[0; 4], "symbolic pf holds only its zero addend");
    assert!(readelf_stdout(&["-dW"], &image).contains("TEXTREL"));
    let out = link_as(&t, false, &image, &[&object, &library], &["-no-pie", "-z", "text"]);
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("copy relocation against non-copyable protected symbol `pd'")
            || stderr.contains("cannot preempt symbol `pf'"),
        "{out:?}"
    );
    // Removing protected imports preserves the original strict-text control.
    let ordinary = arm_object(&t, "ordinary.s", ".text\n.globl _start\n_start: bx lr\n.long d\n.long f\n");
    success(link_as(&t, false, &image, &[&ordinary, &library], &["-no-pie", "-z", "text"]));
    assert!(records(&image, "R_ARM_ABS32").is_empty());
    for (record, symbol) in [("R_ARM_COPY", "d"), ("R_ARM_JUMP_SLOT", "f")] {
        let rows = records(&image, record);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].split_whitespace().nth(4), Some(symbol), "{rows:?}");
    }
    assert!(!readelf_stdout(&["-dW"], &image).contains("TEXTREL"));
}

/// R_ARM_TLS_LDO32 against another module's thread-local is refused, as by
/// GNU ld ("unresolvable") and lld (Y30-9).
#[test]
fn arm_ldo32_against_imported_thread_local_is_refused() {
    if !arm_ready() {
        return;
    }
    let t = TestDir::new();
    let library = arm_library(&t);
    let object =
        arm_object(&t, "ldo.s", ".text\n.globl _start\n_start: bx lr\n.long t(tlsldo)\n.type t, %tls_object\n");
    let image = t.path("image");
    for lld in [false, true] {
        let out = link_as(&t, lld, &image, &[&object, &library], &["-pie"]);
        refused(out, "unresolvable R_ARM_TLS_LDO32");
    }
}

/// ld.lld refuses R_ARM_TLS_LDO32 against a shared library's preemptible
/// thread-local, as LLD 23 does; GNU ld binds it to the library's own block
/// (Y33-5).
#[test]
fn arm_lld_ldo32_against_preemptible_thread_local_is_refused() {
    if !arm_ready() {
        return;
    }
    let t = TestDir::new();
    let object = arm_object(
        &t,
        "ldo.s",
        ".text\n.long g(tlsldo)\n.long h(tlsldo)\n\
         .section .tdata,\"awT\",%progbits\n.globl g\n.type g,%object\ng: .long 1\n\
         .globl h\n.hidden h\n.type h,%object\nh: .long 2\n",
    );
    let library = t.path("lib.so");
    success(link_as(&t, false, &library, &[&object], &["-shared"]));
    let out = link_as(&t, true, &library, &[&object], &["-shared"]);
    refused(out, "R_ARM_TLS_LDO32 against `g`");
    // Bound locally, the offset is the library's own again.
    success(link_as(&t, true, &library, &[&object], &["-shared", "-Bsymbolic"]));
}

/// Absolute MOVW/MOVT (ARM and Thumb) in a PIC output against a global the
/// loader may bind are refused, as by GNU ld (which refuses any global) and
/// lld (Y30-10, Y29-3's sibling).
#[test]
fn arm_movw_refuses_loader_bound_symbols() {
    if !arm_ready() {
        return;
    }
    let t = TestDir::new();
    let library = arm_library(&t);
    // In another object, so the assembler leaves the field to the link.
    let absolute = arm_object(&t, "abs.s", ".globl a\n.set a, 0x1234\n");
    // (instructions, symbol, output, GNU ld links, lld links)
    let cases = [
        ("movw r0, #:lower16:w", "-pie", false, false),
        ("movt r0, #:upper16:w", "-pie", false, false),
        (".thumb\nmovw r0, #:lower16:w", "-pie", false, false),
        ("movw r0, #:lower16:a", "-shared", false, false),
        ("movw r0, #:lower16:a", "-pie", false, true),
    ];
    let image = t.path("image");
    for (code, output, gnu, lld) in cases {
        let object = arm_object(&t, "movw.s", &format!(".text\n.globl _start\n_start: {code}\nbx lr\n.weak w\n"));
        for (personality, links) in [(false, gnu), (true, lld)] {
            let out = link_as(&t, personality, &image, &[&object, &absolute, &library], &[output]);
            assert_eq!(
                out.status.success(),
                links,
                "`{code}` {output} lld={personality}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// A Thumb BL to a local IFUNC lands on its ARM-state `.iplt` stub, so it
/// becomes BLX, as in GNU ld and lld (Y30-11).
#[test]
fn arm_thumb_call_to_local_ifunc_becomes_blx() {
    if !arm_ready() {
        return;
    }
    let t = TestDir::new();
    let object = arm_object(
        &t,
        "ifunc.s",
        ".syntax unified\n.globl _start\n.thumb\n.thumb_func\n_start: bl f\nbx lr\n\
         .arm\n.type f, %gnu_indirect_function\nf: adr r0, g\nbx lr\ng: bx lr\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        for output in [&["-static"][..], &["-pie"][..]] {
            success(link_as(&t, lld, &image, &[&object], output));
            let call = read_at_va(&image, sym_addr(&image, "_start") & !1, 4);
            // The second halfword of a Thumb BL has bit 12 set; BLX clears it.
            let second = u16::from_le_bytes([call[2], call[3]]);
            assert_eq!(second & 0xd000, 0xc000, "lld={lld} {output:?}: {call:02x?}");
        }
    }
}
