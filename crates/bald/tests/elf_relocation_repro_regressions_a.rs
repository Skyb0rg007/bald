#![cfg(target_os = "linux")]
//! i386, LoongArch and 32-bit PowerPC relocation fields the relocation
//! grid once got wrong, in the exact situations no other test pins: each
//! checked against what GNU ld 2.44 and LLD 23 do.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for cross ELF relocation tests");
        false
    }
}
/// Link in ld.lld's dialect (through an `ld.lld` name) or GNU ld's, selected
/// explicitly rather than inherited from the environment.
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
fn object(t: &TestDir, target: &str, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", target])
}
/// A GNU-mode shared library named `name` built from `source`.
fn library(t: &TestDir, target: &str, name: &str, source: &str) -> PathBuf {
    let input = object(t, target, &format!("{name}.s"), source);
    let library = t.path(&format!("{name}.so"));
    success(link_as(t, false, &library, &[&input], &["-shared", "-soname", &format!("{name}.so")]));
    library
}
/// The dynamic relocations of `image` whose line mentions `what`.
fn records(image: &Path, what: &str) -> Vec<String> {
    readelf_stdout(&["-rW"], image).lines().filter(|line| line.contains(what)).map(str::to_owned).collect()
}
/// A record's offset and symbol name (`readelf -rW` columns 1 and 5).
fn place_and_symbol(record: &str) -> (u64, &str) {
    let fields: Vec<&str> = record.split_whitespace().collect();
    (u64::from_str_radix(fields[0], 16).unwrap(), fields[4])
}

/// i386 R_386_PC16 against an undefined weak symbol (value 0) from code at
/// 0x8048000 is far outside -0x10000..0xffff: GNU ld ("relocation truncated
/// to fit") and LLD ("out of range") refuse it rather than wrap the field.
#[test]
fn i386_pc16_against_undefined_weak_out_of_range_is_refused() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let input = object(&t, "i386-linux-gnu", "pc16.s", ".globl _start\n_start: ret\n.word w - .\n.weak w\n");
    let image = t.path("image");
    for lld in [false, true] {
        refused(link_as(&t, lld, &image, &[&input], &["-m", "elf_i386", "-static"]), "out of range for R_386_PC16");
    }
}

const LOONGARCH: &str = "loongarch64-linux-gnu";

/// A LoongArch position-dependent dynamic executable's writable `.dword
/// w+8`, `w` undefined weak, is 8 at link time with no record, as GNU ld and
/// LLD write it: glibc's loader would write 0 for a symbolic R_LARCH_64
/// whose symbol stays unbound, dropping the addend (without `-z notext`).
#[test]
fn loongarch64_nopie_weak_data_word_keeps_its_addend_without_a_record() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library = library(&t, LOONGARCH, "libf", ".text\n.globl f\n.type f,@function\nf: ret\n");
    let input = object(
        &t,
        LOONGARCH,
        "weak.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl word\nword: .dword w+8\n.weak w\n",
    );
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&input, &library], &["-no-pie"]));
        assert!(readelf_stdout(&["-dW"], &image).contains("NEEDED"), "lld={lld}: not a dynamic executable");
        assert!(records(&image, "R_LARCH_64").is_empty(), "lld={lld}");
        assert_eq!(read_at_va(&image, sym_addr(&image, "word"), 8), 8u64.to_le_bytes(), "lld={lld}");
    }
}

/// Under `-z notext` a LoongArch position-dependent executable's `.text`
/// word naming a shared library's protected function is a symbolic
/// R_LARCH_64 text relocation, as GNU ld and LLD write it, not a canonical
/// PLT entry, which the protected function would refuse.
#[test]
fn loongarch64_notext_text_word_naming_protected_library_function_stays_symbolic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library =
        library(&t, LOONGARCH, "libpf", ".text\n.globl pf\n.protected pf\n.type pf,@function\npf: li.w $a0, 42\nret\n");
    let input =
        object(&t, LOONGARCH, "text.s", ".text\n.globl _start\n_start: ret\n.balign 8\n.globl word\nword: .dword pf\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&input, &library], &["-no-pie", "-z", "notext"]));
        let symbolic = records(&image, "R_LARCH_64");
        assert_eq!(symbolic.len(), 1, "lld={lld}: {symbolic:?}");
        assert_eq!(place_and_symbol(&symbolic[0]), (sym_addr(&image, "word"), "pf"), "lld={lld}");
        assert!(records(&image, "JUMP_SLOT").is_empty(), "lld={lld}: canonical PLT entry");
        assert!(readelf_stdout(&["-dW"], &image).contains("TEXTREL"), "lld={lld}");
    }
}

const PPC32: &str = "powerpc-linux-gnu";

/// Under `-z notext` a ppc32 position-dependent executable's `.text`
/// R_PPC_ADDR32 word naming a shared library's protected variable is a
/// symbolic text relocation, as GNU ld and LLD write it, not a copy (which
/// the protected variable would refuse).
#[test]
fn ppc32_notext_text_word_naming_protected_library_data_stays_symbolic() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library =
        library(&t, PPC32, "libpd", ".data\n.globl pd\n.protected pd\n.type pd,@object\n.size pd,4\npd: .long 7\n");
    let input = object(&t, PPC32, "text.s", ".text\n.globl _start\n_start: blr\n.globl word\nword: .long pd\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&input, &library], &["-no-pie", "-z", "notext"]));
        let word = sym_addr(&image, "word");
        let symbolic = records(&image, "R_PPC_ADDR32");
        assert_eq!(symbolic.len(), 1, "lld={lld}: one record for the word: {symbolic:?}");
        assert_eq!(place_and_symbol(&symbolic[0]), (word, "pd"), "lld={lld}: {symbolic:?}");
        assert!(records(&image, "COPY").is_empty(), "lld={lld}");
        assert_eq!(read_at_va(&image, word, 4), [0; 4], "lld={lld}: the place holds the zero addend");
        assert!(readelf_stdout(&["-dW"], &image).contains("TEXTREL"), "lld={lld}");
    }
}

/// A ppc32 position-dependent executable's writable R_PPC_ADDR32 word naming
/// a shared library's protected variable gets exactly one symbolic record,
/// as GNU ld and LLD write it.
#[test]
fn ppc32_data_word_naming_protected_library_data_takes_one_record() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let library =
        library(&t, PPC32, "libpd", ".data\n.globl pd\n.protected pd\n.type pd,@object\n.size pd,4\npd: .long 7\n");
    let input = object(&t, PPC32, "data.s", ".text\n.globl _start\n_start: blr\n.data\n.globl word\nword: .long pd\n");
    let image = t.path("image");
    for lld in [false, true] {
        success(link_as(&t, lld, &image, &[&input, &library], &["-no-pie"]));
        let symbolic = records(&image, "R_PPC_ADDR32");
        assert_eq!(symbolic.len(), 1, "lld={lld}: one record for the word: {symbolic:?}");
        assert_eq!(place_and_symbol(&symbolic[0]), (sym_addr(&image, "word"), "pd"), "lld={lld}");
    }
}

/// A ppc32 shared library exporting preemptible thread-local `t`, 4 bytes
/// into its block, and an object whose words `tw` and `dw` hold `t`'s
/// R_PPC_TPREL32 and R_PPC_DTPREL32 (clang writes `t@tprel` in data as
/// ADDR32, so the relocations are named outright).
fn ppc32_thread_locals(t: &TestDir, words: &str) -> (PathBuf, PathBuf) {
    let tls = ".section .tdata,\"awT\",@progbits\n.globl t\n.type t,@object\n.size t,8\n.long 1\nt: .long 7\n";
    let definition = object(t, PPC32, "tls.s", tls);
    let user = object(t, PPC32, "words.s", &format!(".type t,@tls_object\n.data\n{words}"));
    (definition, user)
}

/// GNU ld 2.44 gives an R_PPC_TPREL32 word with no link-time value a
/// dynamic R_PPC_TPREL32: a shared library's word naming its own
/// preemptible thread-local, and an executable's naming one a shared
/// library defines. LLD 23 does not know the relocation, and ld.lld mode
/// refuses it.
#[test]
fn ppc32_gnu_tprel32_words_take_loader_records() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let (definition, user) = ppc32_thread_locals(&t, ".globl tw\ntw: .reloc ., R_PPC_TPREL32, t\n.long 0\n");
    let start = object(&t, PPC32, "start.s", ".globl _start\n_start: blr\n");
    let shared = t.path("own.so");
    success(link_as(&t, false, &shared, &[&user, &definition], &["-shared"]));
    let library = t.path("libt.so");
    success(link_as(&t, false, &library, &[&definition], &["-shared", "-soname", "libt.so"]));
    let image = t.path("image");
    success(link_as(&t, false, &image, &[&start, &user, &library], &["-no-pie"]));
    for output in [&shared, &image] {
        let tprel = records(output, "R_PPC_TPREL32");
        assert_eq!(tprel.len(), 1, "{}: {tprel:?}", output.display());
        assert_eq!(place_and_symbol(&tprel[0]), (sym_addr(output, "tw"), "t"), "{}", output.display());
    }
    refused(link_as(&t, true, &shared, &[&user, &definition], &["-shared"]), "R_PPC_TPREL32");
    refused(link_as(&t, true, &image, &[&start, &user, &library], &["-no-pie"]), "R_PPC_TPREL32");
}

/// GNU ld 2.44 gives an R_PPC_DTPREL32 word naming a thread-local another
/// module may define a dynamic R_PPC_DTPREL32: a shared library's naming
/// its own preemptible variable, and an executable's naming a shared
/// library's. LLD 23 binds the former to the library's own block (the
/// offset less 0x8000) and ld.lld mode refuses the latter ("unresolvable").
#[test]
fn ppc32_gnu_dtprel32_words_naming_preemptible_thread_locals_take_loader_records() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let (definition, user) = ppc32_thread_locals(&t, ".globl dw\ndw: .reloc ., R_PPC_DTPREL32, t\n.long 0\n");
    let start = object(&t, PPC32, "start.s", ".globl _start\n_start: blr\n");
    let shared = t.path("own.so");
    success(link_as(&t, false, &shared, &[&user, &definition], &["-shared"]));
    let library = t.path("libt.so");
    success(link_as(&t, false, &library, &[&definition], &["-shared", "-soname", "libt.so"]));
    let image = t.path("image");
    success(link_as(&t, false, &image, &[&start, &user, &library], &["-no-pie"]));
    for output in [&shared, &image] {
        let dtprel = records(output, "R_PPC_DTPREL32");
        assert_eq!(dtprel.len(), 1, "{}: {dtprel:?}", output.display());
        assert_eq!(place_and_symbol(&dtprel[0]), (sym_addr(output, "dw"), "t"), "{}", output.display());
    }
    success(link_as(&t, true, &shared, &[&user, &definition], &["-shared"]));
    assert!(records(&shared, "R_PPC_DTPREL32").is_empty());
    assert_eq!(read_at_va(&shared, sym_addr(&shared, "dw"), 4), 4u32.wrapping_sub(0x8000).to_be_bytes());
    refused(link_as(&t, true, &image, &[&start, &user, &library], &["-no-pie"]), "unresolvable R_PPC_DTPREL32");
}

/// In ld.lld mode a ppc32 `lis`/`addi` address (R_PPC_ADDR16_HA/LO) cannot
/// name a symbol the loader may bind, even under `-z notext`: an undefined
/// weak symbol in a PIE, or a preemptible absolute symbol in a shared
/// library. LLD 23 refuses both ("cannot be used against symbol"); GNU ld
/// links both, and so does GNU mode.
#[test]
fn ppc32_lld_address_halves_refuse_loader_bound_symbols() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    // A shared library on the link line makes the PIE's weak reference the
    // loader's to bind.
    let library = library(&t, PPC32, "libf", ".text\n.globl f\n.type f,@function\nf: blr\n");
    let weak = object(&t, PPC32, "weak.s", ".globl _start\n_start: lis 3, w@ha\naddi 3, 3, w@l\nblr\n.weak w\n");
    let code = object(&t, PPC32, "code.s", ".text\n.globl g\ng: lis 3, a@ha\naddi 3, 3, a@l\nblr\n");
    // In another object, so the assembler leaves the fields to the link.
    let absolute = object(&t, PPC32, "abs.s", ".globl a\n.set a, 0x1234\n");
    let image = t.path("image");
    let cases: [(&[&Path], &str, &str); 2] =
        [(&[&weak, &library], "-pie", "`w`"), (&[&code, &absolute], "-shared", "`a`")];
    for (inputs, output, symbol) in cases {
        let flags = [output, "-z", "notext"];
        success(link_as(&t, false, &image, inputs, &flags));
        refused(link_as(&t, true, &image, inputs, &flags), &format!("R_PPC_ADDR16_HA against {symbol}"));
    }
}
