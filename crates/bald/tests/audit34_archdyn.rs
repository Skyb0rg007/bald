#![cfg(target_os = "linux")]
//! Round-34 audit of dynamic-linking structures on the non-x86 ELF targets
//! (ARM, AArch64, RISC-V, ppc32, ppc64, s390x, SPARC64, LoongArch), checked
//! against GNU ld 2.42 cross linkers and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-archdyn-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Symbol-table rows (`-s` for `.symtab`, `--dyn-syms`) as whitespace fields.
fn symbol_rows(image: &Path, table: &str) -> Vec<Vec<String>> {
    readelf(&[table, "-W"], image)
        .lines()
        .map(|line| line.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .filter(|f| f.len() >= 8 && f[0].strip_suffix(':').is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())))
        .collect()
}

fn static_symbol(image: &Path, name: &str) -> Option<Vec<String>> {
    symbol_rows(image, "-s").into_iter().find(|f| f.last().is_some_and(|n| n == name))
}

fn dynamic_symbol_line(image: &Path, name: &str) -> String {
    readelf(&["--dyn-syms", "-W"], image)
        .lines()
        .find(|line| line.split_whitespace().last().is_some_and(|n| n == name || n.starts_with(&format!("{name}@"))))
        .unwrap_or_else(|| panic!("no dynamic symbol {name} in {}", image.display()))
        .to_owned()
}

fn dynamic_symbol_value(image: &Path, name: &str) -> u64 {
    let line = dynamic_symbol_line(image, name);
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

/// `(type, symbol)` for every dynamic relocation.
fn dynamic_relocations(image: &Path) -> Vec<(String, String)> {
    readelf(&["-r", "-W"], image)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 3 && f[2].starts_with("R_") && u64::from_str_radix(f[0], 16).is_ok())
                .then(|| (f[2].to_owned(), f.get(4).map_or(String::new(), |s| (*s).to_owned())))
        })
        .collect()
}

/// Severity: wrong-output (symbol table, low).
///
/// GNU ld 2.42 (`_bfd_elf_link_create_dynamic_sections`, every target) and
/// LLD 23 (`ElfSym`/`addOptionalRegular` with `_DYNAMIC` always added when
/// `.dynamic` exists) define `_DYNAMIC` in every dynamic output and write it
/// to `.symtab` as a local symbol (GNU: LOCAL OBJECT; LLD: LOCAL HIDDEN) at
/// the start of `.dynamic`, whether or not an input references it. bald
/// defines `_DYNAMIC` only for inputs that name it, so a plain `-shared` /
/// `-pie` / dynamic executable has none. Repro: `ld -shared f.o`
/// (x86-64, ARM, s390x, ppc64, LoongArch, ... both personalities) and
/// `readelf -s` shows no `_DYNAMIC`.
/// Offending code: `bald-elf-reserved-symbols/src/lib.rs` (`_DYNAMIC` is a
/// reference-driven reserved symbol, `defines_image`).
#[test]
fn dynamic_outputs_list_dynamic_in_the_symbol_table() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("dynamic-symbol");
    for (triple, tag) in [("x86_64-linux-gnu", "x86"), ("armv7a-linux-gnueabihf", "arm")] {
        assemble(&dir, triple, tag, ".text\n.globl f\nf:\n nop\n");
        for flavor in ["ld", "ld.lld"] {
            let out = format!("{tag}-{flavor}.so");
            linked(&dir, flavor, &["-shared", &format!("{tag}.o"), "-o", &out]);
            let image = dir.join(&out);
            let dynamic = readelf(&["-S", "-W"], &image)
                .lines()
                .find_map(|line| {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    let at = f.iter().position(|s| *s == ".dynamic")?;
                    u64::from_str_radix(f.get(at + 2)?, 16).ok()
                })
                .expect(".dynamic");
            let symbol = static_symbol(&image, "_DYNAMIC")
                .unwrap_or_else(|| panic!("{tag} as {flavor}: no _DYNAMIC in .symtab (GNU ld and LLD write one)"));
            assert_eq!(u64::from_str_radix(&symbol[1], 16).unwrap(), dynamic, "{tag} as {flavor}: {symbol:?}");
            assert_eq!(symbol[4], "LOCAL", "{tag} as {flavor}: {symbol:?}");
        }
    }
}

/// Severity: wrong-output (symbol table, low).
///
/// GNU ld 2.42 defines `_GLOBAL_OFFSET_TABLE_` whenever it creates the GOT
/// on a `want_got_sym` target (`_bfd_elf_create_got_section`: ARM, AArch64,
/// LoongArch, RISC-V, s390x, SPARC, x86, ...), so `.symtab` lists it (LOCAL
/// OBJECT at the GOT base) even when no input names it. bald's GNU mode does
/// that on x86-64 but not on ARM or LoongArch: `arm-linux-gnueabihf-ld
/// -shared` of a `.word x(GOT_PREL)` object has `_GLOBAL_OFFSET_TABLE_` at
/// `.got`, bald's has none. Offending code: the reserved-symbol policy in
/// `bald-elf-reserved-symbols/src/lib.rs` (reference-driven outside x86).
#[test]
fn gnu_mode_arm_got_lists_the_global_offset_table_symbol() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("got-symbol");
    assemble(
        &dir,
        "armv7a-linux-gnueabihf",
        "a",
        ".text\n.globl f\nf:\n bx lr\n.word x(GOT_PREL)\n.data\n.globl x\nx: .word 1\n",
    );
    linked(&dir, "ld", &["-shared", "a.o", "-o", "a.so"]);
    let image = dir.join("a.so");
    assert!(
        dynamic_relocations(&image).iter().any(|(kind, sym)| kind == "R_ARM_GLOB_DAT" && sym == "x"),
        "expected a GOT slot for x"
    );
    assert!(
        static_symbol(&image, "_GLOBAL_OFFSET_TABLE_").is_some(),
        "GNU ld 2.42 lists _GLOBAL_OFFSET_TABLE_ in .symtab of an ARM output with a GOT"
    );
}

/// Severity: wrong-output (dynamic relocations / symbol values, low).
///
/// GNU ld 2.42 on ARM, AArch64, RISC-V, s390x, SPARC64 and m68k resolves an
/// absolute data word naming a shared library's function in a non-PIE
/// executable through a canonical PLT entry: the word holds the PLT address
/// at link time, there is no symbolic dynamic relocation for it, and the
/// undefined `.dynsym` entry gets the PLT address as `st_value` (x86, ppc
/// and LoongArch keep the symbolic relocation). bald's GNU mode always writes
/// `R_*_ABS64`/`R_ARM_ABS32` etc. for a word in writable data
/// (`Demands::absolute_word_or_canonical`, whose comment says "as in lld and
/// GNU ld"; LLD 23 does keep the dynamic relocation). Repro:
/// `.data; ptr: .xword lib_func` + a DSO defining `lib_func`, `ld m.o l.so`:
/// GNU gives `R_AARCH64_JUMP_SLOT lib_func` and `st_value` = PLT entry, bald
/// `R_AARCH64_ABS64 lib_func`, `st_value` 0.
/// Offending code: `bald-reloc-scan-loop/src/demands.rs`
/// `absolute_word_or_canonical`.
#[test]
fn gnu_mode_data_word_to_a_library_function_uses_a_canonical_plt() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("canonical-word");
    let cases = [
        ("aarch64-linux-gnu", ".xword", "ret", "R_AARCH64_ABS64"),
        ("armv7a-linux-gnueabihf", ".word", "bx lr", "R_ARM_ABS32"),
        ("riscv64-linux-gnu", ".dword", "ret", "R_RISCV_64"),
        ("s390x-linux-gnu", ".quad", "br %r14", "R_390_64"),
    ];
    for (triple, word, ret, symbolic) in cases {
        let tag = triple.split('-').next().unwrap();
        assemble(
            &dir,
            triple,
            &format!("{tag}-lib"),
            &format!(".text\n.globl lib_func\n.type lib_func,%function\nlib_func:\n {ret}\n"),
        );
        assemble(
            &dir,
            triple,
            &format!("{tag}-main"),
            &format!(".text\n.globl _start\n_start:\n {ret}\n.data\n.globl ptr\nptr: {word} lib_func\n"),
        );
        let lib = format!("{tag}-lib.so");
        linked(&dir, "ld", &["-shared", "-soname", &lib, &format!("{tag}-lib.o"), "-o", &lib]);
        let exe = format!("{tag}.out");
        linked(&dir, "ld", &[&format!("{tag}-main.o"), &lib, "-o", &exe]);
        let image = dir.join(&exe);
        let relocs = dynamic_relocations(&image);
        assert!(
            !relocs.iter().any(|(kind, sym)| kind == symbolic && sym.starts_with("lib_func")),
            "{tag}: GNU ld 2.42 gives the word lib_func's canonical PLT entry, bald wrote {relocs:?}"
        );
        assert_ne!(dynamic_symbol_value(&image, "lib_func"), 0, "{tag}: canonical PLT entry as st_value");
    }
}

/// Severity: wrong-output (symbol values, low).
///
/// SPARC64 `call lib_func` in non-PIC code is `R_SPARC_WDISP30`, a plain
/// PC-relative reference. In a non-PIE executable against a shared library's
/// function both GNU ld 2.42 and LLD 23 give it a canonical PLT entry: the
/// undefined `.dynsym` entry gets the PLT entry's address as `st_value`
/// (LLD: `R_PC` against a non-preemptible-in-place function needs a canonical
/// address; GNU: `ref_regular_nonweak` keeps the PLT value). s390x GNU ld
/// does the same for every PLT-called function in an executable
/// (`brasl %r14, f@PLT`, `R_390_PLT32DBL`): `st_value` = PLT entry. bald writes
/// `st_value` 0 in both cases (both personalities on SPARC64). Repro:
/// `_start: call lib_func; nop` + DSO; `ld m.o l.so`; `readelf --dyn-syms`.
/// Offending code: the SPARC64 scan (`bald-reloc-scan-sparc64`, WDISP30 →
/// plain call) and the canonical-PLT `st_value` choice in
/// `bald-output-dyn-symbols` for s390x GNU mode.
#[test]
fn sparc64_and_s390x_plt_calls_in_executables_give_a_canonical_address() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("canonical-call");
    let cases: [(&str, &str, &str, &[&str]); 2] = [
        ("sparc64-linux-gnu", "retl\n nop", "call lib_func\n nop", &["ld", "ld.lld"]),
        ("s390x-linux-gnu", "br %r14", "brasl %r14, lib_func@PLT", &["ld"]),
    ];
    for (triple, ret, call, flavors) in cases {
        let tag = triple.split('-').next().unwrap();
        assemble(
            &dir,
            triple,
            &format!("{tag}-lib"),
            &format!(".text\n.globl lib_func\n.type lib_func,@function\nlib_func:\n {ret}\n"),
        );
        assemble(&dir, triple, &format!("{tag}-main"), &format!(".text\n.globl _start\n_start:\n {call}\n {ret}\n"));
        for flavor in flavors {
            let lib = format!("{tag}-{flavor}-lib.so");
            linked(&dir, flavor, &["-shared", "-soname", &lib, &format!("{tag}-lib.o"), "-o", &lib]);
            let exe = format!("{tag}-{flavor}.out");
            linked(&dir, flavor, &[&format!("{tag}-main.o"), &lib, "-o", &exe]);
            assert_ne!(
                dynamic_symbol_value(&dir.join(&exe), "lib_func"),
                0,
                "{tag} as {flavor}: the PLT entry is lib_func's canonical address"
            );
        }
    }
}

/// Severity: wrong-output (`.dynsym` `st_other`, low).
///
/// On ELFv2 ppc64 both GNU ld 2.42 (`ppc64_elf_merge_symbol_attribute`
/// copies the non-visibility `st_other` bits of a dynamic definition) and
/// LLD 23 (a `SharedSymbol` keeps the library's `stOther`) write the
/// library definition's local-entry bits (`STO_PPC64_LOCAL`, 0x60 for an
/// 8-byte global entry) into the executable's undefined `.dynsym` entry;
/// glibc uses them with `PPC64_OPT_LOCALENTRY`. bald writes `st_other` 0.
/// Repro: a DSO with `f: addis 2,12,.TOC.-f@ha; addi ...; .localentry f,.-f`,
/// an executable calling `f`; `readelf --dyn-syms` shows `[<other: 0x60>]
/// UND f` for both references, plain `UND f` for bald.
/// Offending code: `bald-output-dyn-symbols` (undefined entries written with
/// visibility only).
#[test]
fn ppc64_undefined_dynamic_symbols_keep_the_library_local_entry_bits() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("localentry");
    let triple = "powerpc64le-linux-gnu";
    assemble(
        &dir,
        triple,
        "lib",
        ".abiversion 2\n.text\n.globl f\n.type f,@function\nf:\n addis 2,12,.TOC.-f@ha\n addi 2,2,.TOC.-f@l\n.localentry f, .-f\n blr\n",
    );
    assemble(&dir, triple, "main", ".abiversion 2\n.text\n.globl _start\n_start:\n bl f\n nop\n blr\n");
    for flavor in ["ld", "ld.lld"] {
        let lib = format!("lib-{flavor}.so");
        linked(&dir, flavor, &["-shared", "-soname", &lib, "lib.o", "-o", &lib]);
        assert!(dynamic_symbol_line(&dir.join(&lib), "f").contains("0x60"), "{flavor}: library f has localentry 8");
        let exe = format!("main-{flavor}");
        linked(&dir, flavor, &["main.o", &lib, "-o", &exe]);
        let line = dynamic_symbol_line(&dir.join(&exe), "f");
        assert!(line.contains("0x60"), "{flavor}: GNU ld and LLD keep the library's local-entry bits: {line}");
    }
}

/// Severity: wrong-output (runtime value of a data word).
///
/// LLD 23 (`ElfSym` for ppc32: `addOptionalRegular("_SDA_BASE_", nullptr,
/// 0)`) defines `_SDA_BASE_` as an absolute 0 (LOCAL HIDDEN ABS), so in a
/// PIE `.long _SDA_BASE_` (glibc's Scrt1.o has one) gets no dynamic
/// relocation and reads 0 at run time. bald's ld.lld mode gives it `.sdata`
/// + 0x8000 (or 0 without `.sdata`) and treats it as section-relative: the
/// word gets `R_PPC_RELATIVE` (addend 0 without `.sdata`), so at run time it
/// holds the load base, while `.symtab` claims an ABS symbol. Repro:
/// `.data; .long _SDA_BASE_`, `ld.lld -pie`. Offending code:
/// `bald-layout-assign-values/src/lib.rs` (`_SDA_BASE_` arm) with the
/// reserved symbol treated as relocatable.
#[test]
fn lld_mode_ppc32_sda_base_is_absolute_zero() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("sda-base");
    assemble(&dir, "powerpc-linux-gnu", "a", ".text\n.globl _start\n_start:\n blr\n.data\n.long _SDA_BASE_\n");
    linked(&dir, "ld.lld", &["-pie", "a.o", "-o", "a.out"]);
    let image = dir.join("a.out");
    let relocs = dynamic_relocations(&image);
    assert!(relocs.is_empty(), "LLD 23 writes no dynamic relocation for the absolute _SDA_BASE_: {relocs:?}");
    let symbol = static_symbol(&image, "_SDA_BASE_").expect("_SDA_BASE_");
    assert_eq!(u64::from_str_radix(&symbol[1], 16).unwrap(), 0, "{symbol:?}");
}

/// Severity: rejection (valid link refused).
///
/// GNU ld 2.42's ppc32 back end provides both small-data bases,
/// `_SDA_BASE_` and `_SDA2_BASE_` (`ppc_elf_set_sdata_syms`, the latter
/// relative to `.sdata2`/`.sbss2` or the GOT region when those are absent),
/// whenever an input names them. bald's GNU mode defines only `_SDA_BASE_`
/// and refuses `.long _SDA2_BASE_` with "undefined symbol: _SDA2_BASE_"
/// (EABI/`-msdata=eabi` objects use it through `R_PPC_EMB_SDA2*`). Repro:
/// `.data; .long _SDA2_BASE_`, `powerpc-linux-gnu-ld -pie` links (symbol
/// `_SDA2_BASE_` LOCAL OBJECT), bald fails. Offending code:
/// `bald-elf-reserved-symbols/src/lib.rs` (`is_linker_defined` lists only
/// `_SDA_BASE_`).
#[test]
fn gnu_mode_ppc32_provides_sda2_base() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("sda2-base");
    assemble(&dir, "powerpc-linux-gnu", "a", ".text\n.globl _start\n_start:\n blr\n.data\n.long _SDA2_BASE_\n");
    let out = link(&dir, "ld", &["a.o", "-o", "a.out"]);
    assert!(out.status.success(), "GNU ld 2.42 provides _SDA2_BASE_: {}", String::from_utf8_lossy(&out.stderr));
    assert!(static_symbol(&dir.join("a.out"), "_SDA2_BASE_").is_some());
}

/// Severity: wrong-output (crash at run time).
///
/// In an ELFv1 ppc64 non-PIE dynamic executable, a data word naming a local
/// IFUNC (`int (*p)(int) = ifunc;`) needs `R_PPC64_IRELATIVE`: the loader
/// stores the resolver's result (a function-descriptor pointer) in the
/// 8-byte word. GNU ld 2.42 writes exactly that. bald writes
/// `R_PPC64_JMP_IREL`, the descriptor-slot relocation, against the word, so
/// glibc copies a 24-byte descriptor over it and the 16 bytes after it
/// (here the next data / `.opd` entries): the program from the repro
/// segfaults under qemu-ppc64 with glibc 2.39 while GNU's runs. bald's PIE
/// path already picks `R_PPC64_IRELATIVE` for ELFv1 data words; the
/// non-PIE `abs64_sites` path uses `r_irelative(arch)` (JMP_IREL).
/// Repro: `int (*m_ifn_p)(int) = m_ifn;` with `m_ifn` an IFUNC,
/// `clang --target=powerpc64-linux-gnu -fno-pie`, linked against any DSO.
/// Offending code: `bald-output-dyn-relocs/src/lib.rs` (non-PIE ELFv1
/// IFUNC word records, `r_irelative(layout.arch)`).
#[test]
fn ppc64_elfv1_non_pie_ifunc_data_word_uses_irelative() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("v1-ifunc-word");
    let triple = "powerpc64-linux-gnu";
    assemble(&dir, triple, "lib", ".section .opd,\"aw\"\n.globl g\ng: .quad 0, 0, 0\n");
    assemble(
        &dir,
        triple,
        "main",
        "\t.text
.Lm_a:
\tblr
.Lresolve:
\taddis 3, 2, .LC0@toc@ha
\tld 3, .LC0@toc@l(3)
\tblr
.Lstart:
\tblr
\t.section .opd,\"aw\",@progbits
\t.p2align 3
m_a:
\t.quad .Lm_a, .TOC.@tocbase, 0
m_resolve:
\t.quad .Lresolve, .TOC.@tocbase, 0
\t.globl _start
_start:
\t.quad .Lstart, .TOC.@tocbase, 0
\t.section .toc,\"aw\",@progbits
.LC0:
\t.tc m_a[TC], m_a
\t.globl m_ifn
\t.type m_ifn,@gnu_indirect_function
\t.set m_ifn, m_resolve
\t.data
\t.p2align 3
\t.globl m_ifn_p
m_ifn_p:
\t.quad m_ifn
",
    );
    linked(&dir, "ld", &["-shared", "-soname", "libg.so", "lib.o", "-o", "libg.so"]);
    linked(&dir, "ld", &["main.o", "libg.so", "-o", "a.out"]);
    let image = dir.join("a.out");
    let word = static_symbol(&image, "m_ifn_p").expect("m_ifn_p");
    let word = u64::from_str_radix(&word[1], 16).unwrap();
    let at_word: Vec<String> = readelf(&["-r", "-W"], &image)
        .lines()
        .filter(|line| line.split_whitespace().next().and_then(|a| u64::from_str_radix(a, 16).ok()) == Some(word))
        .map(|line| line.split_whitespace().nth(2).unwrap_or_default().to_owned())
        .collect();
    assert_eq!(at_word, ["R_PPC64_IRELATIVE"], "GNU ld 2.42 relocates the 8-byte word with IRELATIVE");
}

/// Severity: wrong-output (dynamic relocations; run-time binding).
///
/// GNU ld 2.42 resolves an undefined weak symbol named by a data word of a
/// non-PIE executable to 0 at link time on ARM, AArch64, RISC-V, s390x,
/// m68k, SPARC64 and x86 (SPARC64 and x86 also in a PIE): no dynamic
/// relocation and no `.dynsym` entry, so a library loaded later (or
/// `LD_PRELOAD`) that defines the name does not change the word. bald's GNU
/// mode does that on x86 but writes symbolic `R_ARM_ABS32` / `R_390_64` /
/// `R_68K_32` / `R_SPARC_64` relocations against the weak name on ARM,
/// s390x, m68k and SPARC64 (and still lists the name in `.dynsym` on
/// AArch64/RISC-V/LoongArch). Repro: `.weak w; .data; .quad w` + any DSO,
/// `ld m.o l.so` (no `-pie`): GNU `.rela.dyn` empty, bald
/// `R_390_64 w`. Offending code: the per-target undefined-weak export
/// decision in GNU mode (`bald-layout-dyn-common` binding / the targets'
/// `absolute_word` scan paths).
#[test]
fn gnu_mode_executable_undefined_weak_words_resolve_to_zero() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("undef-weak");
    let cases: [(&str, &str, &[&str]); 7] = [
        ("aarch64-linux-gnu", ".xword", &[]),
        ("riscv64-linux-gnu", ".dword", &[]),
        ("loongarch64-linux-gnu", ".dword", &[]),
        ("armv7a-linux-gnueabihf", ".word", &[]),
        ("s390x-linux-gnu", ".quad", &[]),
        ("m68k-linux-gnu", ".long", &[]),
        ("sparc64-linux-gnu", ".xword", &["-pie"]),
    ];
    for (triple, word, extra) in cases {
        let tag = triple.split('-').next().unwrap();
        assemble(&dir, triple, &format!("{tag}-lib"), ".globl dummy\ndummy:\n");
        assemble(
            &dir,
            triple,
            &format!("{tag}-main"),
            &format!(".weak w\n.text\n.globl _start\n_start:\n nop\n.data\n.p2align 3\n{word} w\n"),
        );
        let lib = format!("{tag}-lib.so");
        linked(&dir, "ld", &["-shared", "-soname", &lib, &format!("{tag}-lib.o"), "-o", &lib]);
        let mut modes: Vec<&[&str]> = vec![&[]];
        if !extra.is_empty() {
            modes.push(extra);
        }
        for mode in modes {
            let exe = format!("{tag}{}.out", mode.join(""));
            let mut args: Vec<&str> = mode.to_vec();
            let main = format!("{tag}-main.o");
            args.extend([main.as_str(), lib.as_str(), "-o", exe.as_str()]);
            linked(&dir, "ld", &args);
            let relocs = dynamic_relocations(&dir.join(&exe));
            assert!(
                !relocs.iter().any(|(_, sym)| sym == "w"),
                "{tag} {mode:?}: GNU ld 2.42 resolves the undefined weak word to 0 with no dynamic relocation: {relocs:?}"
            );
            assert!(
                symbol_rows(&dir.join(&exe), "--dyn-syms").iter().all(|row| row.last().is_none_or(|name| name != "w")),
                "{tag} {mode:?}: the zero-bound weak name is not a dynamic import"
            );
        }
    }
}

/// Severity: rejection (valid link refused).
///
/// On ppc64 (ELFv1 and ELFv2) GNU ld 2.42 never forces a COPY relocation it
/// may not make: for an absolute `lis 3,pv@ha; addi 3,3,pv@l` reference
/// from an executable to a library's protected object (the
/// `h->protected_def` case of `ppc64_elf_adjust_dynamic_symbol`, "text
/// relocations are preferable to an incorrect program"), and likewise for
/// any library object under `-z nocopyreloc`, it keeps the references as
/// `R_PPC64_ADDR16_HA`/`_LO` dynamic text relocations and sets
/// `DT_TEXTREL`. bald's GNU mode refuses both ("copy relocation against
/// non-copyable protected symbol `pv'", "-z nocopyreloc: input requires a
/// COPY relocation"). Repro: library `.protected pv; pv: .long 5`,
/// executable `lis 3, pv@ha; addi 3, 3, pv@l`, `powerpc64le-linux-gnu-ld
/// m.o l.so`. Offending code: the ppc64 GNU-mode copy-relocation
/// decision (`bald-reloc-scan-ppc64`, protected / nocopyreloc refusal).
#[test]
fn gnu_mode_ppc64_uncopyable_objects_become_text_relocations() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let dir = scratch("ppc64-protected");
    for (triple, tag) in [("powerpc64le-linux-gnu", "le"), ("powerpc64-linux-gnu", "be")] {
        for (protected, extra) in [(true, &[][..]), (false, &["-z", "nocopyreloc"][..])] {
            let name = format!("{tag}-{protected}");
            let vis = if protected { ".protected pv\n" } else { "" };
            assemble(
                &dir,
                triple,
                &format!("{name}-lib"),
                &format!(".data\n.globl pv\n{vis}.type pv,@object\n.size pv,4\npv: .long 5\n"),
            );
            assemble(
                &dir,
                triple,
                &format!("{name}-main"),
                ".text\n.globl _start\n_start:\n lis 3, pv@ha\n addi 3, 3, pv@l\n blr\n",
            );
            let lib = format!("{name}-lib.so");
            linked(&dir, "ld", &["-shared", "-soname", &lib, &format!("{name}-lib.o"), "-o", &lib]);
            let exe = format!("{name}.out");
            let main = format!("{name}-main.o");
            let mut args: Vec<&str> = extra.to_vec();
            args.extend([main.as_str(), lib.as_str(), "-o", exe.as_str()]);
            let out = link(&dir, "ld", &args);
            assert!(
                out.status.success(),
                "{name}: GNU ld 2.42 writes ADDR16 text relocations: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let relocs = dynamic_relocations(&dir.join(&exe));
            assert!(relocs.iter().any(|(kind, sym)| kind == "R_PPC64_ADDR16_HA" && sym == "pv"), "{name}: {relocs:?}");
            assert!(relocs.iter().any(|(kind, sym)| kind == "R_PPC64_ADDR16_LO" && sym == "pv"), "{name}: {relocs:?}");
            assert!(readelf(&["-d", "-W"], &dir.join(&exe)).contains("TEXTREL"), "{name}: DT_TEXTREL required");
            let instructions = readelf(&["-x", ".text"], &dir.join(&exe));
            let opcodes = if tag == "le" { "0000603c 00006338" } else { "3c600000 38630000" };
            assert!(instructions.contains(opcodes), "{name}: relocation fields must preserve opcodes: {instructions}");
        }
    }
}
