#![cfg(target_os = "linux")]
//! Round-34 audit of thread-local storage layout (TLSLAYOUT): PT_TLS
//! extent and alignment, TP-relative offsets and TLS dynamic structures,
//! against GNU ld 2.44 (cross builds; the host's 2.42 agrees on the x86-64
//! cases here) and LLD 23.1.1 (`target/reference-lld/*/ld.lld`).

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-tlslayout-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld` or `ld.lld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn gas(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn linked(dir: &Path, personality: &str, args: &[&str]) {
    let out =
        Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// The PT_TLS header's fields, as `readelf -lW` prints them: offset, vaddr,
/// paddr, filesz, memsz, align.
fn pt_tls(image: &Path) -> Option<[u64; 6]> {
    let text = readelf(&["-lW"], image);
    let line = text.lines().find(|line| line.trim_start().starts_with("TLS "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).ok())
        .collect();
    Some([fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]])
}

/// `name`'s `(address, sh_addralign)` from `readelf -SW`.
fn section(image: &Path, name: &str) -> (u64, u64) {
    let text = readelf(&["-SW"], image);
    let line = text
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some(name) || line.split_whitespace().nth(2) == Some(name))
        .unwrap_or_else(|| panic!("no {name} in {text}"));
    let after = line.split_once(']').unwrap().1;
    let fields: Vec<&str> = after.split_whitespace().collect();
    (u64::from_str_radix(fields[2], 16).unwrap(), fields.last().unwrap().parse().unwrap())
}

/// `name`'s `st_value` in `.symtab`.
fn symbol_value(image: &Path, name: &str) -> u64 {
    let text = readelf(&["-sW"], image);
    text.lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == name).then(|| u64::from_str_radix(fields[1], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no {name} in {text}"))
}

/// Severity: wrong-output (low; PT_TLS extent).
/// Reference: GNU ld removes an output section whose inputs are all empty
/// (`strip_excluded_output_sections`) before mapping segments, so an empty
/// `.tbss` (or `.tdata`) contributes nothing to PT_TLS: with a 4-byte
/// `.tdata` and an empty 64-aligned `.tbss`, GNU ld 2.44 (and 2.42) write
/// `p_memsz` 4, and with only an empty `.tdata` no PT_TLS at all.
/// Repro: `.section .tbss,"awT",@nobits; .balign 64; bx:` beside a 4-byte
/// `.tdata`, `ld`: bald drops the `.tbss` section header as GNU does but
/// still sizes PT_TLS to the empty section's aligned address (`p_memsz`
/// 0x40); with just an empty `.tdata` it writes a zero-sized PT_TLS.
/// Offending function: crates/bald-layout-segments/src/lib.rs
/// `tls_layout_in` and `has_tls_sections` (count a TLS output section with
/// `section.inputs.any()` even when GNU mode strips it as empty).
#[test]
fn a34_tlslayout_01_gnu_empty_tls_sections_do_not_shape_pt_tls() {
    let t = scratch("01");
    gas(
        &t,
        "a",
        ".section .tbss.x,\"awT\",@nobits\n.balign 64\nbx:\n\
         .section .tdata.y,\"awT\",@progbits\n.balign 4\ndy: .long 7\n\
         .text\n.globl _start\n_start: movq $dy@tpoff, %rax\n ret",
    );
    linked(&t, "ld", &["a.o", "-o", "a.out"]);
    let tls = pt_tls(&t.join("a.out")).expect("PT_TLS");
    assert_eq!((tls[3], tls[4]), (4, 4), "PT_TLS filesz/memsz (GNU ld: 4/4): {tls:x?}");
    assert_eq!(tls[5], 64, "GNU preserves the merged template alignment even after dropping empty .tbss");

    gas(&t, "b", ".section .tdata.e,\"awT\",@progbits\n.balign 16\n.text\n.globl _start\n_start: ret");
    linked(&t, "ld", &["b.o", "-o", "b.out"]);
    assert_eq!(pt_tls(&t.join("b.out")), None, "GNU ld writes no PT_TLS for an empty .tdata");
}

/// Severity: wrong-output (low; loader-visible dynamic structures).
/// Reference: GNU ld puts a shared library's `R_X86_64_TLSDESC` records in
/// `.rela.plt` (DT_JMPREL) and, under lazy binding, reserves a TLSDESC PLT
/// entry and GOT slot named by `DT_TLSDESC_PLT`/`DT_TLSDESC_GOT`
/// (`elf_x86_64_late_size_sections`; AArch64 and ARM do the same with
/// `R_AARCH64_TLSDESC`/`R_ARM_TLS_DESC` in `.rela.plt`/`.rel.plt`). GNU ld
/// 2.44 and 2.42 both do this for the input below.
/// Repro: `leaq ext@tlsdesc(%rip), %rax; call *ext@tlscall(%rax)` with `ext`
/// undefined, `ld -shared`: bald writes the TLSDESC record in `.rela.dyn`
/// with no `DT_JMPREL` entry and no `DT_TLSDESC_PLT`/`DT_TLSDESC_GOT` (the
/// ld.lld layout).
/// Offending function: GNU-mode TLSDESC dynamic relocation placement
/// (TLSDESC slots are planned with the eager `.rela.dyn` records; nothing
/// in the tree emits DT_TLSDESC_PLT/GOT).
#[test]
fn a34_tlslayout_02_gnu_shared_tlsdesc_records_are_lazy_plt_relocations() {
    let t = scratch("02");
    gas(&t, "a", ".text\n.globl f\nf: leaq ext@tlsdesc(%rip), %rax\n call *ext@tlscall(%rax)\n ret");
    linked(&t, "ld", &["-shared", "a.o", "-o", "a.so"]);
    let image = t.join("a.so");
    let relocs = readelf(&["-rW"], &image);
    let plt = relocs.split("Relocation section").find(|part| part.contains(".rela.plt")).unwrap_or("");
    assert!(plt.contains("R_X86_64_TLSDESC"), "GNU ld puts R_X86_64_TLSDESC in .rela.plt:\n{relocs}");
    let dynamic = readelf(&["-dW"], &image);
    assert!(
        dynamic.contains("TLSDESC_PLT") && dynamic.contains("TLSDESC_GOT"),
        "GNU ld writes DT_TLSDESC_PLT/DT_TLSDESC_GOT for lazy binding:\n{dynamic}"
    );
}

/// Severity: wrong-output (low; TLS symbol values, PT_TLS start and
/// local-exec offsets; runtime-equivalent under glibc's dynamic loader).
/// Reference: LLD 23 leaves the first TLS output section at its own
/// alignment: PT_TLS takes the largest TLS section alignment in `p_align`,
/// but `p_vaddr` is wherever `.tdata` falls, and the TP offsets account for
/// the misalignment. With `-N`, a 1-byte `.tdata` (align 1) and a 64-aligned
/// `.tbss`, LLD puts `.tdata` right after `.text` (`sh_addralign` 1, here
/// 0x2000f6), `.tbss`'s symbol `b` gets `st_value` 0xa and `a@tpoff` is -74.
/// The same holds without `-N` once the TLS alignment exceeds the page
/// size (`.tbss` aligned to 65536: `.tdata` stays at 0x212000).
/// Repro: as above, `ld.lld -N`: bald raises `.tdata` to `sh_addralign` 64,
/// moves it to 0x200100 and so gives `b` `st_value` 0x40 and `a@tpoff`
/// -128.
/// Offending function: crates/bald-layout-assign-sections/src/lib.rs
/// `order_sections` (raises the first TLS section's alignment to the
/// largest TLS alignment in ld.lld mode unless a script is given).
#[test]
fn a34_tlslayout_03_lld_first_tls_section_keeps_its_own_alignment() {
    let t = scratch("03");
    gas(
        &t,
        "a",
        ".section .tdata,\"awT\",@progbits\na: .byte 1\n\
         .section .tbss,\"awT\",@nobits\n.balign 64\nb: .zero 4\n\
         .text\n.globl _start\n_start: movq $a@tpoff, %rax\n movq $b@tpoff, %rax",
    );
    linked(&t, "ld.lld", &["-N", "a.o", "-o", "a.out"]);
    let image = t.join("a.out");
    let (text, _) = section(&image, ".text");
    let (tdata, align) = section(&image, ".tdata");
    assert_eq!(align, 1, "LLD keeps .tdata's own sh_addralign");
    assert_eq!(tdata, text + 14, ".tdata follows .text unpadded (LLD 23: 0x2000f6 after a 14-byte .text)");
    let tls = pt_tls(&image).expect("PT_TLS");
    assert_eq!(tls[1], tdata, "PT_TLS starts at .tdata");
    assert_eq!(symbol_value(&image, "b"), (tdata + 1).next_multiple_of(64) - tdata, "b's TLS offset");
}

/// Severity: wrong-output (low; symbol value and the address it names).
/// Reference: GNU ld (bfd/elfxx-x86.c) defines `_TLS_MODULE_BASE_` in an
/// x86-64 executable at the end of the static TLS block, so its TP offset
/// is 0: with PT_TLS `p_memsz` 0xc and `p_align` 0x20, GNU ld 2.44 and 2.42
/// give it `st_value` 0x20 (`.tdata` relative) and a `.quad
/// _TLS_MODULE_BASE_` holds the PT_TLS start + 0x20; in a shared library it
/// stays at offset 0.
/// Repro: a GNU2 local-dynamic sequence (`leaq _TLS_MODULE_BASE_@tlsdesc
/// (%rip), %rax; call *_TLS_MODULE_BASE_@tlscall(%rax); leaq x@dtpoff
/// (%rax), %rcx`) and `.quad _TLS_MODULE_BASE_`, `ld` (static executable):
/// bald gives `_TLS_MODULE_BASE_` `st_value` 0 and stores the PT_TLS start.
/// Offending function: GNU-mode definition of `_TLS_MODULE_BASE_`
/// (bald-layout-assign-symbols, TLS-relative synthetic values).
#[test]
fn a34_tlslayout_04_gnu_tls_module_base_is_the_static_block_end_in_executables() {
    let t = scratch("04");
    gas(
        &t,
        "a",
        ".text\n.globl _start\n_start:\n leaq _TLS_MODULE_BASE_@tlsdesc(%rip), %rax\n \
         call *_TLS_MODULE_BASE_@tlscall(%rax)\n leaq x@dtpoff(%rax), %rcx\n ret\n\
         .section .tdata,\"awT\",@progbits\n.balign 32\nx: .quad 1\n\
         .section .tbss,\"awT\",@nobits\ny: .zero 4\n\
         .data\n.quad _TLS_MODULE_BASE_",
    );
    linked(&t, "ld", &["a.o", "-o", "a.out"]);
    let image = t.join("a.out");
    let tls = pt_tls(&image).expect("PT_TLS");
    assert_eq!((tls[4], tls[5]), (0xc, 0x20));
    assert_eq!(symbol_value(&image, "_TLS_MODULE_BASE_"), 0x20, "GNU ld: the TLS block end");
}

fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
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

/// Severity: wrong-output (low; a dead `.got` and its slot).
/// Reference: an executable's initial-exec access to its own thread-local
/// that the linker rewrites to local-exec needs no GOT slot: for
/// `adrp x0, :gottprel:v; ldr x0, [x0, :gottprel_lo12:v]` GNU ld 2.44 and
/// LLD 23 write `movz`/`movk` and create no `.got` at all; LLD 23 likewise
/// for LoongArch's `pcalau12i %ie_pc_hi20` + `ld.d %ie_pc_lo12` (rewritten
/// to `nop; li.w`).
/// Repro: the sequences above against a local `.tdata` variable, static
/// link: bald rewrites the instructions to local-exec too but still
/// allocates the TP-offset slot, so the image carries a 16-byte AArch64
/// `.got` (both personalities) and an 8-byte LoongArch `.got` (ld.lld).
/// Offending function: crates/bald-reloc-scan-aarch64/src/lib.rs (the
/// `R_AARCH64_TLSIE_MOVW_GOTTPREL_G1..=R_AARCH64_TLSIE_LD_GOTTPREL_PREL19`
/// arm demands `out.tp_offset(s)` even for the relaxable ADR_GOTTPREL_PAGE21
/// / LD64_GOTTPREL_LO12_NC pair) and the LoongArch IE scan arm
/// (crates/bald-reloc-scan-loongarch64/src/lib.rs).
#[test]
fn a34_tlslayout_05_relaxed_initial_exec_keeps_no_got_slot() {
    let t = scratch("05");
    llvm_mc(
        &t,
        "aarch64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start:\n adrp x0, :gottprel:v\n ldr x0, [x0, :gottprel_lo12:v]\n ret\n\
         .section .tdata,\"awT\",%progbits\nv: .xword 1\n",
    );
    llvm_mc(
        &t,
        "loongarch64-linux-gnu",
        "l",
        ".text\n.globl _start\n_start:\n pcalau12i $a0, %ie_pc_hi20(v)\n ld.d $a0, $a0, %ie_pc_lo12(v)\n ret\n\
         .section .tdata,\"awT\",@progbits\nv: .quad 1\n",
    );
    let has_got = |image: &Path| readelf(&["-SW"], image).lines().any(|line| line.contains(" .got "));
    for personality in ["ld", "ld.lld"] {
        let out = format!("a.{personality}");
        linked(&t, personality, &["a.o", "-o", &out]);
        assert!(!has_got(&t.join(&out)), "{personality}: AArch64 relaxed IE leaves a .got (GNU ld/LLD: none)");
    }
    linked(&t, "ld.lld", &["l.o", "-o", "l.out"]);
    assert!(!has_got(&t.join("l.out")), "ld.lld: LoongArch relaxed IE leaves a .got (LLD 23: none)");
}

/// Severity: wrong-output (low; TLS symbol offsets and PT_TLS size).
/// Reference: GNU ld's `--sort-common` (`lang_common`) orders every common
/// symbol by alignment, thread-local ones (`.tls_common`, allocated in
/// `.tbss`) included: for `t1` (4, align 4), `t2` (100, 64), `t3` (8, 8),
/// `t4` (1, 1), GNU ld 2.44 and 2.42 give `--sort-common` (descending)
/// `t2`=0, `t3`=0x68, `t1`=0x70, `t4`=0x74 (`p_memsz` 0x75) and
/// `--sort-common=ascending` `t4`=0, `t1`=4, `t3`=8, `t2`=0x40.
/// Repro: as above, `ld --sort-common[=ascending]`: bald sorts ordinary
/// commons but leaves the TLS ones in resolution order under both options
/// (`t2`=0, `t4`=0x64, `t3`=0x68, `t1`=0x70).
/// Offending function: crates/bald-layout-bin/src/lib.rs (the
/// `opts.sort_common` match sorts `commons` only; `tls_commons` is laid out
/// unsorted). Applying the same sort to `tls_commons` fixes it.
#[test]
fn a34_tlslayout_06_gnu_sort_common_orders_tls_commons() {
    let t = scratch("06");
    gas(
        &t,
        "a",
        ".tls_common t1,4,4\n.tls_common t2,100,64\n.tls_common t3,8,8\n.tls_common t4,1,1\n\
         .text\n.globl _start\n_start: movq $t1@tpoff, %rax",
    );
    let offsets = |image: &Path| ["t1", "t2", "t3", "t4"].map(|name| symbol_value(image, name));
    linked(&t, "ld", &["--sort-common", "a.o", "-o", "d.out"]);
    assert_eq!(offsets(&t.join("d.out")), [0x70, 0, 0x68, 0x74], "--sort-common (GNU ld: t2, t3, t1, t4)");
    linked(&t, "ld", &["--sort-common=ascending", "a.o", "-o", "a.out"]);
    assert_eq!(offsets(&t.join("a.out")), [4, 0x40, 8, 0], "--sort-common=ascending (GNU ld: t4, t1, t3, t2)");
}
