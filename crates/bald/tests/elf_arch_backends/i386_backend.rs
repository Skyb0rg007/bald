#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-i386-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ld` (GNU personality) or `ld.lld` (LLD personality) naming bald.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble_with(dir: &Path, name: &str, flags: &[&str], source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg("--32").args(flags).arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    assemble_with(dir, name, &[], source)
}

fn link_as(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-m")
        .arg("elf_i386")
        .args(args)
        .output()
        .unwrap()
}

fn linked_as(dir: &Path, personality: &str, args: &[&str]) {
    let out = link_as(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn linked(dir: &Path, args: &[&str]) {
    linked_as(dir, "ld", args);
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `objdump -d` of one function: its instructions' raw bytes, one string
/// (space-separated hex) per instruction.
fn function_bytes(image: &Path, function: &str) -> Vec<String> {
    let dump = tool("objdump", &["-d", "-w"], image);
    let header = format!("<{function}>:");
    let mut inside = false;
    let mut bytes = Vec::new();
    for line in dump.lines() {
        if line.ends_with(&header) {
            inside = true;
            continue;
        }
        if inside {
            let mut fields = line.split('\t');
            let (Some(addr), Some(raw)) = (fields.next(), fields.next()) else { break };
            if !addr.trim().trim_end_matches(':').bytes().all(|b| b.is_ascii_hexdigit()) {
                break;
            }
            bytes.push(raw.trim().to_owned());
        }
    }
    bytes
}

const GOT_SETUP: &str = "call 9f\n9: pop %ebx\n addl $_GLOBAL_OFFSET_TABLE_+[.-9b], %ebx\n";

/// GNU ld (bfd `elf_i386_tls_transition`/`relocate_section`) relaxes
/// `@gottpoff` (`R_386_TLS_IE_32`) against an executable's own thread-local to
/// local-exec: `movl x@gottpoff(%ebx), %reg` becomes `movl $x@tpoff, %reg` (`c7
/// c0+r`) and `subl x@gottpoff(%ebx), %reg` becomes `subl $x@tpoff, %reg` (`81
/// e8+r`), with no GOT slot, in `-no-pie` and `-pie` alike (GNU ld 2.44
/// `i686-linux-gnu-ld`; LLD 23 does not implement `R_386_TLS_IE_32`).
#[test]
fn a34_i386_01_gottpoff_relaxes_to_local_exec_in_executables() {
    let dir = scratch("ie32");
    assemble(
        &dir,
        "a",
        &format!(
            ".globl _start\n_start:\n {GOT_SETUP} movl x@gottpoff(%ebx), %ecx\n subl x@gottpoff(%ebx), %eax\n ret\n\
             .section .tbss,\"awT\",@nobits\n.zero 8\n.globl x\nx: .zero 4\n"
        ),
    );
    for mode in ["-no-pie", "-pie"] {
        linked(&dir, &[mode, "a.o", "-o", "out"]);
        let code = function_bytes(&dir.join("out"), "_start");
        assert!(code.iter().any(|insn| insn == "c7 c1 04 00 00 00"), "{mode}: {code:?}");
        assert!(code.iter().any(|insn| insn == "81 e8 04 00 00 00"), "{mode}: {code:?}");
    }
}

/// GNU ld's x86 back ends merge a symbol's TLS models (`elf_x86_64`/`elf_i386`
/// `check_relocs` record "IE at least once"): in a `-shared` library, a GD
/// (`@tlsgd` + `___tls_get_addr`) or TLS-descriptor (`@tlsdesc`/`@tlscall`)
/// access of a symbol that is also accessed with `@gotntpoff` relaxes to
/// initial-exec, sharing the `R_386_TLS_TPOFF` slot (GNU ld 2.44
/// `i686-linux-gnu-ld -shared`: no `DTPMOD32`/`DTPOFF32`/ `TLS_DESC`, `movl
/// %gs:0,%eax; addl x@gotntpoff(%ebx),%eax`).
#[test]
fn a34_i386_02_shared_gd_and_desc_relax_to_ie_when_ie_is_used() {
    let dir = scratch("gdie");
    assemble(&dir, "t", ".globl ___tls_get_addr\n.type ___tls_get_addr,@function\n___tls_get_addr: ret\n");
    linked(&dir, &["-shared", "t.o", "-soname", "libt.so", "-o", "libt.so"]);
    assemble(
        &dir,
        "g",
        ".globl f\nf:\n leal x@tlsgd(,%ebx,1), %eax\n call ___tls_get_addr@PLT\n leal y@tlsdesc(%ebx), %eax\n \
         call *y@tlscall(%eax)\n movl x@gotntpoff(%ebx), %eax\n movl y@gotntpoff(%ebx), %eax\n ret\n\
         .section .tdata,\"awT\",@progbits\n.globl x, y\nx: .long 1\ny: .long 2\n",
    );
    linked(&dir, &["-shared", "g.o", "libt.so", "-o", "out.so"]);
    let relocs = tool("readelf", &["-r", "-W"], &dir.join("out.so"));
    assert!(!relocs.contains("DTPMOD32") && !relocs.contains("DTPOFF32") && !relocs.contains("TLS_DESC"), "{relocs}");
    let code = function_bytes(&dir.join("out.so"), "f");
    assert_eq!(code.first().map(String::as_str), Some("65 a1 00 00 00 00"), "{code:?}");
}

/// GNU ld relaxes only `R_386_GOT32X` (bfd `elf_i386_scan_relocs`
/// calls `elf_i386_convert_load_reloc` for `r_type == R_386_GOT32X`); an
/// `R_386_GOT32` load (from `as -mrelax-relocations=no`, or an assembler
/// that predates GOT32X) keeps reading its GOT slot in every output (GNU ld
/// 2.44: `8b 83 <slot>` plus the slot's `R_386_RELATIVE` in a PIE). LLD 23
/// also leaves GOT32 `mov` alone in a PIE, as does bald's ld.lld mode.
#[test]
fn a34_i386_03_got32_without_x_is_not_relaxed() {
    let dir = scratch("got32");
    assemble_with(
        &dir,
        "a",
        &["-mrelax-relocations=no"],
        &format!(".globl _start\n_start:\n {GOT_SETUP} movl x@GOT(%ebx), %eax\n ret\n.data\n.globl x\nx: .long 1\n"),
    );
    let relocs = tool("readelf", &["-r", "-W"], &dir.join("a.o"));
    assert!(relocs.contains("R_386_GOT32 ") && !relocs.contains("GOT32X"), "{relocs}");
    for mode in ["-pie", "-no-pie"] {
        linked(&dir, &[mode, "a.o", "-o", "out"]);
        let code = function_bytes(&dir.join("out"), "_start");
        assert!(code.iter().any(|insn| insn.starts_with("8b 83")), "{mode}: {code:?}");
    }
}

/// GNU ld relaxes an `R_386_GOT32X` only when its addend is 0 (bfd
/// `elf_i386_convert_load_reloc`: "Addend for R_386_GOT32X relocations must be
/// 0"): `movl x@GOT+4(%ebx), %eax` loads the word 4 bytes past `x`'s slot, so
/// it stays a load (GNU ld 2.44: `8b 83`, `-pie` and `-no-pie`; LLD 23 and
/// bald's ld.lld mode also keep the load).
#[test]
fn a34_i386_04_got32x_with_an_addend_is_not_relaxed() {
    let dir = scratch("got32xadd");
    assemble(
        &dir,
        "a",
        &format!(
            ".globl _start\n_start:\n {GOT_SETUP} movl x@GOT+4(%ebx), %eax\n movl y@GOT(%ebx), %ecx\n ret\n\
             .data\n.globl x, y\nx: .long 1\ny: .long 2\n"
        ),
    );
    let relocs = tool("readelf", &["-r", "-W"], &dir.join("a.o"));
    assert!(relocs.contains("R_386_GOT32X"), "{relocs}");
    for mode in ["-pie", "-no-pie"] {
        linked(&dir, &[mode, "a.o", "-o", "out"]);
        let code = function_bytes(&dir.join("out"), "_start");
        let load = code
            .iter()
            .find(|insn| insn.starts_with("8b 83") || insn.starts_with("8d 83") || insn.starts_with("c7 c0"));
        assert!(load.is_some_and(|insn| insn.starts_with("8b 83")), "{mode}: {code:?}");
    }
}

/// GNU ld's i386 GOT32X relaxation retypes the relocation it rewrites (bfd
/// `elf_i386_convert_load_reloc` stores the new `r_info`), so `--emit-relocs`
/// keeps the record of what was written: `leal x@GOTOFF` → `R_386_GOTOFF`
/// (PIE), `movl $x` → `R_386_32` (non-PIE), `addr32 call f` → `R_386_PC32` (GNU
/// ld 2.44).
#[test]
fn a34_i386_05_emit_relocs_retypes_relaxed_got32x() {
    let dir = scratch("emitrel");
    assemble(
        &dir,
        "e",
        &format!(
            ".globl _start\n_start:\n {GOT_SETUP} movl x@GOT(%ebx), %eax\n call *f@GOT(%ebx)\n ret\n.globl f\nf: ret\n\
             .data\n.globl x\nx: .long 1\n"
        ),
    );
    for (mode, load) in [("-pie", "R_386_GOTOFF"), ("-no-pie", "R_386_32")] {
        linked(&dir, &[mode, "--emit-relocs", "e.o", "-o", "out"]);
        let relocs: Vec<String> = tool("readelf", &["-r", "-W"], &dir.join("out"))
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() >= 5 && fields[2].starts_with("R_386_")).then(|| format!("{} {}", fields[2], fields[4]))
            })
            .collect();
        assert!(relocs.contains(&format!("{load} x")), "{mode}: {relocs:?}");
        assert!(relocs.contains(&"R_386_PC32 f".to_owned()), "{mode}: {relocs:?}");
    }
}

/// GNU ld's IBT PLT (`-z ibtplt`, `-z ibt`, or all inputs IBT marked) gives the
/// IFUNC stubs (`.iplt`, in `.plt` in the default script) the IBT layout too,
/// starting with `endbr32` (bfd elf32-i386 `elf_i386_lazy_ibt_plt`'s
/// `non_lazy_ibt_plt_entry`): GNU ld 2.44 `-static -z ibtplt` writes `f3 0f 1e
/// fb ff 25 <slot>`.
#[test]
fn a34_i386_06_ibt_iplt_entries_start_with_endbr32() {
    let dir = scratch("ibtiplt");
    assemble(
        &dir,
        "f",
        ".globl _start\n_start:\n movl $g, %ecx\n call *%ecx\n ret\nimpl: ret\n.type g, @gnu_indirect_function\n.globl g\n\
         g: movl $impl, %eax\n ret\n",
    );
    linked(&dir, &["-static", "-z", "ibtplt", "f.o", "-o", "out"]);
    let start = function_bytes(&dir.join("out"), "_start");
    let mov = start.first().expect("_start disassembles");
    let imm: Vec<u8> = mov.split(' ').skip(1).map(|b| u8::from_str_radix(b, 16).unwrap()).collect();
    assert_eq!(mov.split(' ').next(), Some("b9"), "{start:?}");
    let stub = u32::from_le_bytes(imm.try_into().unwrap());
    let dump = tool(
        "objdump",
        &["-d", "-w", &format!("--start-address={stub:#x}"), &format!("--stop-address={:#x}", stub + 8)],
        &dir.join("out"),
    );
    assert!(dump.contains("f3 0f 1e fb"), "stub at {stub:#x}:\n{dump}");
}

/// GNU ld's x86 `elf_x86_valid_reloc_p` allows only `R_386_32`, `R_386_16`,
/// `R_386_8` and the GOT loads against a non-dynamic absolute symbol in a
/// position-independent output; anything else fails with "relocation
/// R_386_SIZE32 against absolute symbol `ab' in section `.data' is disallowed"
/// (GNU ld 2.44, `-pie` and `-shared` with a hidden `ab`; LLD 23 has no i386
/// SIZE32).
#[test]
fn a34_i386_07_size32_against_an_absolute_symbol_is_refused_in_pic_output() {
    let dir = scratch("sizeabs");
    assemble(
        &dir,
        "b",
        ".globl _start\n_start: ret\n.data\n.long ab@SIZE\n.globl ab\n.hidden ab\nab = 0x10\n.size ab, 7\n",
    );
    for mode in ["-pie", "-shared"] {
        let out = link_as(&dir, "ld", &[mode, "b.o", "-o", "out"]);
        assert!(!out.status.success(), "{mode}: bald accepted R_386_SIZE32 against an absolute symbol");
    }
}

/// GNU ld relaxes an executable's GD access of an imported thread-local to IE
/// through whichever IE slot the symbol already has (bfd elf32-i386
/// `relocate_section`, `GOT_TLS_IE_POS` vs `GOT_TLS_IE_NEG`): when the symbol
/// is also read with `@gotntpoff` (an `R_386_TLS_TPOFF` slot), the GD sequence
/// becomes `movl %gs:0, %eax; addl x@gotntpoff(%ebx), %eax` (`03 83`) sharing
/// that slot; the negated `R_386_TLS_TPOFF32` slot and `subl` are used only
/// without one (GNU ld 2.44, `-no-pie` and `-pie`: one `R_386_TLS_TPOFF`).
#[test]
fn a34_i386_08_gd_to_ie_shares_an_existing_gotntpoff_slot() {
    let dir = scratch("gdieslot");
    assemble(
        &dir,
        "dso",
        ".globl ___tls_get_addr\n.type ___tls_get_addr,@function\n___tls_get_addr: ret\n\
         .section .tbss,\"awT\",@nobits\n.globl dv\n.type dv,@object\n.size dv,4\ndv: .zero 4\n",
    );
    linked(&dir, &["-shared", "dso.o", "-soname", "libdso.so", "-o", "libdso.so"]);
    assemble(
        &dir,
        "h",
        &format!(
            ".globl _start\n_start:\n {GOT_SETUP} leal dv@tlsgd(,%ebx,1), %eax\n call ___tls_get_addr@PLT\n \
             movl dv@gotntpoff(%ebx), %eax\n ret\n"
        ),
    );
    for mode in ["-no-pie", "-pie"] {
        linked(&dir, &[mode, "h.o", "libdso.so", "-o", "out"]);
        let relocs = tool("readelf", &["-r", "-W"], &dir.join("out"));
        assert!(relocs.contains("R_386_TLS_TPOFF ") && !relocs.contains("TPOFF32"), "{mode}: {relocs}");
    }
}

/// LLD 23 treats an executable's `R_386_16`/`R_386_8` against a shared
/// library's function like any absolute reference: the function gets a
/// canonical PLT entry (its `.dynsym` `st_value` is the entry) and the field
/// holds that address, range-checked (`relocation R_386_16 out of range:
/// 4198848 is not in [-32768, 65535]` at the default image base; with
/// `--image-base=0x1000` it writes `0x2180`, the canonical entry). GNU ld
/// refuses both ("unresolvable R_386_16 relocation").
#[test]
fn a34_i386_09_lld_narrow_absolute_to_a_library_function_is_its_canonical_plt() {
    let dir = scratch("narrowplt");
    assemble(&dir, "d", ".text\n.globl dfun\n.type dfun,@function\ndfun: ret\n");
    linked_as(&dir, "ld.lld", &["-shared", "d.o", "-soname", "libd.so", "-o", "libd.so"]);
    assemble(&dir, "c", ".globl _start\n_start: ret\n.word dfun\n");
    linked_as(&dir, "ld.lld", &["--image-base=0x1000", "-z", "norelro", "c.o", "libd.so", "-o", "out"]);
    let start = function_bytes(&dir.join("out"), "_start");
    let syms = tool("readelf", &["--dyn-syms", "-W"], &dir.join("out"));
    let value = syms
        .lines()
        .find(|line| line.ends_with(" dfun"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .unwrap_or(0);
    assert_ne!(value, 0, "dfun has no canonical PLT entry:\n{syms}\n{start:?}");
    let dump = tool("objdump", &["-s", "-j", ".text"], &dir.join("out"));
    let expected = format!("c3{:02x}{:02x}", value & 0xff, (value >> 8) & 0xff);
    assert!(dump.contains(&expected), "want {expected} in\n{dump}");
    let out = link_as(&dir, "ld.lld", &["c.o", "libd.so", "-o", "far"]);
    assert!(!out.status.success(), "a canonical PLT address above 0xffff fit R_386_16");
}

/// LLD 23 refuses `R_386_16`/`R_386_8` against any preemptible symbol in a
/// position-independent output, since no dynamic relocation it would emit there
/// fills a read-only field: "relocation R_386_16 cannot be used against symbol
/// 'asym'; recompile with -fPIC" for an exported absolute symbol in `-shared`,
/// and the same for an undefined weak symbol in a `-pie` that links a shared
/// library.
#[test]
fn a34_i386_10_lld_narrow_absolute_to_a_preemptible_symbol_is_refused() {
    let dir = scratch("narrowpre");
    assemble(&dir, "d", ".text\n.globl dfun\n.type dfun,@function\ndfun: ret\n");
    linked_as(&dir, "ld.lld", &["-shared", "d.o", "-soname", "libd.so", "-o", "libd.so"]);
    assemble(&dir, "a", ".globl _start\n_start: ret\n.word asym\n.byte asym\n.globl asym\nasym = 0x40\n");
    let out = link_as(&dir, "ld.lld", &["-shared", "a.o", "-o", "a.so"]);
    assert!(!out.status.success(), "-shared: R_386_16 against the exported absolute `asym` linked");
    assemble(&dir, "w", ".globl _start\n_start: ret\n.word wsym\n.weak wsym\n");
    let out = link_as(&dir, "ld.lld", &["-pie", "w.o", "libd.so", "-o", "w"]);
    assert!(!out.status.success(), "-pie: R_386_16 against the undefined weak `wsym` linked");
}
