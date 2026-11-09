#![cfg(target_os = "linux")]
//! Round-34 audit of the AArch64 ELF back end (little- and big-endian)
//! against GNU ld 2.44 (`aarch64-linux-gnu-ld`, Ubuntu 2.44 cross) and
//! LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools() -> bool {
    have("llvm-mc") && have("llvm-readelf") && have("llvm-objdump")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-aarch64-{name}-{}", std::process::id()));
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

fn assemble(dir: &Path, name: &str, source: &str) -> String {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = format!("{name}.o");
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "aarch64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(dir.join(&obj))
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) -> PathBuf {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    let at = args.iter().position(|a| *a == "-o").expect("-o");
    dir.join(args[at + 1])
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn readelf(args: &[&str], image: &Path) -> String {
    tool("llvm-readelf", args, image)
}

/// The value of `name` in `.symtab`.
fn symbol(image: &Path, name: &str) -> u64 {
    let all = readelf(&["-s", "-W"], image);
    let line = all
        .lines()
        .find(|line| line.split_whitespace().last() == Some(name))
        .unwrap_or_else(|| panic!("{name} not in .symtab:\n{all}"));
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

/// The little-endian instruction words of `image` from `address` on.
fn words(image: &Path, address: u64, count: usize) -> Vec<u32> {
    let start = format!("--start-address={address:#x}");
    let stop = format!("--stop-address={:#x}", address + 4 * count as u64);
    let text = tool("llvm-objdump", &["-d", &start, &stop], image);
    text.lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once(':')?;
            let word = rest.split_whitespace().next()?;
            (word.len() == 8).then(|| u32::from_str_radix(word, 16).ok()).flatten()
        })
        .collect()
}

const NOP: u32 = 0xd503_201f;

fn is_adr(word: u32) -> bool {
    word & 0x9f00_0000 == 0x1000_0000
}

/// Severity: wrong-output (low; code bytes, same result).
///
/// A34-AARCH64-01. ld.lld mode never turns an `adrp xN, sym; add xN, xN,
/// :lo12:sym` pair (`R_AARCH64_ADR_PREL_PG_HI21` then
/// `R_AARCH64_ADD_ABS_LO12_NC` on the next instruction, same symbol and
/// register, zero addends) whose target is within ±1 MiB into `nop; adr xN,
/// sym`, and does not apply that step after relaxing a GOT load to
/// `adrp`/`add` either. LLD 23 does both by default
/// (`AArch64Relaxer::tryRelaxAdrpAdd`, called from `relocateAlloc` for
/// `R_AARCH64_PAGE_PC` pairs and from `tryRelaxAdrpLdr`); `--no-relax`
/// turns it off. Repro: the code below, `ld.lld a.o -o a`; LLD gives `nop;
/// adr x0, a` twice, bald `adrp x0, a; add x0, x0, #0`. Offending code:
/// `crates/bald-aarch64-got-relax/src/lib.rs` (`add_replacing` only) and
/// `bald-output-apply-aarch64` (no adrp/add pair rewrite).
#[test]
fn a34_aarch64_01_lld_relaxes_adrp_add_to_nop_adr() {
    if !tools() {
        return;
    }
    let dir = scratch("adrp-add-adr");
    let obj = assemble(
        &dir,
        "a",
        ".text\n.globl _start\n_start:\n adrp x0, a\n add x0, x0, :lo12:a\n adrp x1, :got:a\n ldr x1, [x1, :got_lo12:a]\n ret\n.data\n.globl a\na: .quad 1\n",
    );
    let image = linked(&dir, "ld.lld", &[&obj, "-o", "a"]);
    let start = symbol(&image, "_start");
    let a = symbol(&image, "a");
    assert!(a.abs_diff(start) < 1 << 20, "a is within adr reach: {start:#x} -> {a:#x}");
    let code = words(&image, start, 4);
    assert_eq!(code.len(), 4, "{code:x?}");
    assert!(
        code[0] == NOP && is_adr(code[1]) && code[2] == NOP && is_adr(code[3]),
        "LLD 23 relaxes both pairs to `nop; adr`: {code:08x?}"
    );
}

/// Severity: wrong-output (low; a GOT slot and load LLD drops).
///
/// A34-AARCH64-02. ld.lld mode, position-dependent output: an `adrp`/`ldr`
/// GOT load (`R_AARCH64_ADR_GOT_PAGE` + `R_AARCH64_LD64_GOT_LO12_NC`) of an
/// absolute symbol (`abs = 0x12345678`, global in another object, or a
/// local `.set`) keeps its GOT slot and load. LLD 23 relaxes it to
/// `adrp x0, 0x12345000; add x0, x0, #0x678` outside PIC (it refuses only
/// in a PIE or shared library, where the address would move). Repro: the
/// code below, `ld.lld main.o abs.o -o a`. Offending code:
/// `crates/bald-aarch64-got-relax/src/lib.rs` `relaxed` (`!symbol.is_abs()`
/// for locals) and the global `direct` flags in
/// `bald-reloc-scan-aarch64` `Aarch64::relaxed`, both not keyed on PIC.
#[test]
fn a34_aarch64_02_lld_relaxes_got_loads_of_absolute_symbols_outside_pic() {
    if !tools() {
        return;
    }
    let dir = scratch("got-abs");
    let main = assemble(
        &dir,
        "main",
        ".text\n.globl _start\n_start:\n adrp x0, :got:abs\n ldr x0, [x0, :got_lo12:abs]\n ret\n",
    );
    let abs = assemble(&dir, "abs", ".globl abs\nabs = 0x12345678\n");
    let image = linked(&dir, "ld.lld", &[&main, &abs, "-o", "a"]);
    let code = words(&image, symbol(&image, "_start"), 2);
    assert_eq!(code.len(), 2, "{code:x?}");
    assert!(
        code[1] & 0xffc0_0000 == 0x9100_0000,
        "LLD 23 relaxes the GOT load of an absolute symbol to adrp/add outside PIC: {code:08x?}"
    );
}

const TLS_LIB: &str = ".globl ev, ev2, __tls_get_addr\n.section .tbss,\"awT\",%nobits\nev: .space 8\nev2: .space 8\n.text\n__tls_get_addr: ret\n";

/// Severity: wrong-output (low; loader-visible TLS records).
///
/// A34-AARCH64-03. GNU mode `-shared`: a general-dynamic access (TLSDESC
/// or traditional `__tls_get_addr`) of a thread-local the same library also
/// reads with initial-exec (`:gottprel:`) keeps its `R_AARCH64_TLSDESC` (or
/// `TLS_DTPMOD64`/`TLS_DTPREL64`) record and the call. GNU ld 2.44 (and
/// 2.42) merges the access models (`elfNN_aarch64_check_relocs`: "If the
/// symbol is accessed by both IE and GD methods, we are able to relax")
/// and rewrites the GD sequences to IE (`adrp; ldr x0, [x0,
/// :gottprel_lo12:]; nop; nop` and `adrp; ldr; mrs x1, tpidr_el0; add x0,
/// x1, x0`), leaving only `R_AARCH64_TLS_TPREL64` records. The x86 halves
/// are A34-GNUOPTS-17 and A34-I386-02. Repro: the code below, `ld -shared
/// m.o lib.so`. Offending code: `crates/bald-reloc-scan-aarch64/src/lib.rs`
/// (`tls_descriptor`, `general_dynamic` in a shared library).
#[test]
fn a34_aarch64_03_gnu_shared_gd_and_desc_relax_to_ie_when_ie_is_used() {
    if !tools() {
        return;
    }
    let dir = scratch("shared-gd-ie");
    let lib = assemble(&dir, "lib", TLS_LIB);
    linked(&dir, "ld", &["-shared", &lib, "-o", "lib.so"]);
    let main = assemble(
        &dir,
        "m",
        ".text\n.globl f\nf:\n adrp x0, :tlsdesc:ev\n ldr x1, [x0, :tlsdesc_lo12:ev]\n add x0, x0, :tlsdesc_lo12:ev\n .tlsdesccall ev\n blr x1\n adrp x3, :gottprel:ev\n ldr x3, [x3, :gottprel_lo12:ev]\n adrp x0, :tlsdesc:ev2\n ldr x1, [x0, :tlsdesc_lo12:ev2]\n add x0, x0, :tlsdesc_lo12:ev2\n .tlsdesccall ev2\n blr x1\n adrp x3, :gottprel:ev2\n ldr x3, [x3, :gottprel_lo12:ev2]\n ret\n",
    );
    let image = linked(&dir, "ld", &["-shared", &main, "lib.so", "-o", "m.so"]);
    let relocs = readelf(&["-r", "-W"], &image);
    for rtype in ["R_AARCH64_TLSDESC", "R_AARCH64_TLS_DTPMOD64", "R_AARCH64_TLS_DTPREL64"] {
        assert!(!relocs.contains(rtype), "GNU ld 2.44 relaxes GD/TLSDESC to IE when IE is used: {relocs}");
    }
}

/// Severity: accepts-invalid (low).
///
/// A34-AARCH64-04. GNU mode `-pie`: an `adrp`/`add` (or `adr`, a literal
/// `ldr`, a `.word sym - .`) in read-only code or data naming a shared
/// library's object or function links, with an `R_AARCH64_COPY` (object) or
/// a canonical PLT entry (function). GNU ld 2.44 and 2.42 refuse it:
/// "relocation R_AARCH64_ADR_PREL_PG_HI21 against symbol `obj' which may
/// bind externally can not be used when making a shared object; recompile
/// with -fPIC" (`elfNN_aarch64_final_link_relocate`, `bfd_link_pic` holds
/// for a PIE); a `PREL32` in `.data` is "unresolvable". LLD 23 links it
/// (copy relocations in a PIE), so ld.lld mode is right. Repro: the code
/// below, `ld -pie m.o lib.so`. Offending code:
/// `crates/bald-reloc-scan-aarch64/src/lib.rs` (the PC-relative arm's
/// `(shared || s.dso().is_none())`, which exempts every PIE import).
#[test]
fn a34_aarch64_04_gnu_pie_refuses_pc_relative_references_to_library_symbols() {
    if !tools() {
        return;
    }
    let dir = scratch("pie-pcrel-import");
    let lib = assemble(
        &dir,
        "lib",
        ".data\n.globl obj\n.type obj,%object\n.size obj,8\nobj: .quad 5\n.text\n.globl fn\n.type fn,%function\nfn: ret\n",
    );
    linked(&dir, "ld", &["-shared", &lib, "-o", "lib.so"]);
    for (name, code) in
        [("object", " adrp x0, obj\n add x0, x0, :lo12:obj\n"), ("function", " adrp x0, fn\n add x0, x0, :lo12:fn\n")]
    {
        let main = assemble(&dir, name, &format!(".text\n.globl _start\n_start:\n{code} ret\n"));
        let out = link(&dir, "ld", &["-pie", &main, "lib.so", "-o", "m"]);
        assert!(
            !out.status.success(),
            "{name}: GNU ld 2.44 refuses a PIE's ADR_PREL_PG_HI21 against a library symbol (\"which may bind externally\")"
        );
    }
}

/// Severity: wrong-output (low; `.symtab`).
///
/// A34-AARCH64-05. GNU mode, position-dependent executable (static or
/// dynamic): a local IFUNC whose address is taken (`adrp`/`add`, or a data
/// word) is written to `.symtab` as `FUNC` at its `.iplt` entry. GNU ld 2.44
/// (AArch64) and 2.42 (x86-64, same rule) keep it `IFUNC` at the resolver in
/// `.text`, as bald already does for global IFUNCs; only LLD makes the
/// canonical entry a `FUNC` (ld.lld mode is right). Repro: the code below,
/// `ld a.o`. Offending code:
/// `crates/bald-layout-assign-locals/src/lib.rs` (the trailing `if IFUNCS
/// && ... iplt.canonical.contains(..)` block, not gated on the ld.lld
/// personality as `prep.canonical_ifunc` is).
#[test]
fn a34_aarch64_05_gnu_local_canonical_ifunc_keeps_its_resolver_in_symtab() {
    if !tools() {
        return;
    }
    let dir = scratch("local-ifunc-symtab");
    let obj = assemble(
        &dir,
        "a",
        ".text\n.globl _start\n_start:\n bl li\n adrp x0, li\n add x0, x0, :lo12:li\n ret\n.type li,%gnu_indirect_function\nli: ret\n",
    );
    let image = linked(&dir, "ld", &["-static", &obj, "-o", "a"]);
    let all = readelf(&["-s", "-W"], &image);
    let line = all.lines().find(|line| line.split_whitespace().last() == Some("li")).expect("li in .symtab");
    assert!(line.contains("IFUNC"), "GNU ld 2.44 keeps the local IFUNC at its resolver: {line}");
    assert_eq!(symbol(&image, "li"), symbol(&image, "_start") + 16, "li is the resolver after _start");
}

/// Severity: wrong-output (low; loader-visible `DT_FLAGS`).
///
/// A34-AARCH64-06. GNU mode AArch64 `-shared` with an initial-exec access
/// (`R_AARCH64_TLS_TPREL64` slot) sets `DF_STATIC_TLS` in `DT_FLAGS`. GNU
/// ld 2.44 and 2.42 for AArch64 never set it (their aarch64 back end has no
/// `DF_STATIC_TLS` code; the x86, ARM and RISC-V back ends do, and bald
/// matches those). LLD 23 sets it, so ld.lld mode is right. Repro: the
/// code below, `ld -shared ie.o`; GNU's output has no `FLAGS` entry.
/// Offending code: `crates/bald-layout-dyn-init/src/lib.rs`
/// `configure_dynamic_flags` (not keyed on machine for GNU mode).
#[test]
fn a34_aarch64_06_gnu_shared_initial_exec_sets_no_static_tls_flag() {
    if !tools() {
        return;
    }
    let dir = scratch("static-tls-flag");
    let obj = assemble(
        &dir,
        "ie",
        ".text\n.globl f\nf:\n adrp x2, :gottprel:v\n ldr x2, [x2, :gottprel_lo12:v]\n ret\n.globl v\n.section .tbss,\"awT\",%nobits\nv: .space 8\n",
    );
    let image = linked(&dir, "ld", &["-shared", &obj, "-o", "ie.so"]);
    let dynamic = readelf(&["-d"], &image);
    assert!(!dynamic.contains("STATIC_TLS"), "GNU ld 2.44 (AArch64) writes no DF_STATIC_TLS: {dynamic}");
}

/// Severity: wrong-output (low; loader-visible relocation records).
///
/// A34-AARCH64-07. GNU mode `-shared`: references to the library's own
/// protected thread-local (TLSDESC, traditional GD, initial-exec) or
/// protected untyped (`STT_NOTYPE`) data symbol bind locally:
/// `R_AARCH64_TLSDESC`/`TLS_DTPMOD64`/`TLS_TPREL64` with no symbol and
/// `R_AARCH64_RELATIVE`. GNU ld 2.44 and 2.42 keep them symbolic
/// (`R_AARCH64_TLSDESC hv`, `TLS_TPREL64 hw`, traditional GD's `TLS_DTPMOD64`/`DTPREL64`,
/// `R_AARCH64_ABS64 pd`), as bald already does for protected `STT_OBJECT`
/// and `STT_FUNC` symbols (A34-RELOCPACK-08); GNU ld 2.42 for x86-64 keeps
/// `R_X86_64_TPOFF64 hv` etc. too. Repro: the code below, `ld -shared
/// p.o`. Offending code: `crates/bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (`protected_address` covers only
/// FUNC/OBJECT/IFUNC, so a protected TLS or NOTYPE symbol returns `false`
/// before the GNU rule applies).
#[test]
fn a34_aarch64_07_gnu_shared_protected_tls_and_untyped_data_stay_symbolic() {
    if !tools() {
        return;
    }
    let dir = scratch("protected-tls");
    let obj = assemble(
        &dir,
        "p",
        ".text\n.globl f\nf:\n adrp x0, :tlsdesc:hv\n ldr x1, [x0, :tlsdesc_lo12:hv]\n add x0, x0, :tlsdesc_lo12:hv\n .tlsdesccall hv\n blr x1\n adrp x2, :gottprel:hw\n ldr x2, [x2, :gottprel_lo12:hw]\n ret\n.globl hv, hw, pd\n.protected hv, hw, pd\n.section .tbss,\"awT\",%nobits\nhv: .space 8\nhw: .space 8\n.data\npd: .quad 1\n.quad pd\n",
    );
    let image = linked(&dir, "ld", &["-shared", &obj, "-o", "p.so"]);
    let relocs = readelf(&["-r", "-W"], &image);
    let named = |rtype: &str, name: &str| {
        relocs.lines().any(|line| line.contains(rtype) && line.split_whitespace().any(|word| word == name))
    };
    assert!(
        named("R_AARCH64_TLSDESC", "hv") && named("R_AARCH64_TLS_TPREL64", "hw") && named("R_AARCH64_ABS64", "pd"),
        "GNU ld 2.44 keeps protected TLS and untyped data symbolic: {relocs}"
    );
}

/// Severity: wrong-output (low; a GOT slot and load GNU ld drops).
///
/// A34-AARCH64-08. GNU mode `--no-relax`: an executable's initial-exec
/// pair (`adrp x2, :gottprel:v; ldr x2, [x2, :gottprel_lo12:v]`) of its
/// own thread-local keeps the GOT load and a `.got` slot. GNU ld 2.44 and
/// 2.42 relax TLS on AArch64 whatever `--no-relax` says (`movz x2, #0,
/// lsl #16; movk x2, #0x10`, no `.got`), as bald itself still relaxes the
/// TLSDESC sequences under `--no-relax`, and as GNU ld's x86 back ends and
/// LLD 23 (ld.lld mode is right) do. Repro: the code below, `ld --no-relax
/// ie.o`. Offending code: `crates/bald-output-apply-aarch64-site/src/lib.rs`
/// (IE rewrite gated on `layout.lld || layout.x86_relax`) and the scan's
/// matching slot decision.
#[test]
fn a34_aarch64_08_gnu_no_relax_still_relaxes_initial_exec() {
    if !tools() {
        return;
    }
    let dir = scratch("no-relax-ie");
    let obj = assemble(
        &dir,
        "ie",
        ".text\n.globl _start\n_start:\n adrp x2, :gottprel:v\n ldr x2, [x2, :gottprel_lo12:v]\n ret\n.section .tbss,\"awT\",%nobits\nv: .space 8\n",
    );
    let image = linked(&dir, "ld", &["--no-relax", &obj, "-o", "a"]);
    let code = words(&image, symbol(&image, "_start"), 2);
    assert_eq!(code.len(), 2, "{code:x?}");
    assert!(
        code[0] & 0xff80_0000 == 0xd280_0000 && code[1] & 0xff80_0000 == 0xf280_0000,
        "GNU ld 2.44 rewrites IE to movz/movk under --no-relax: {code:08x?}"
    );
}

/// Severity: wrong-output (low; `--emit-relocs` metadata).
///
/// A34-AARCH64-09. GNU mode `--emit-relocs`: an executable's
/// initial-exec pair that bald relaxes to `movz`/`movk` is kept as
/// `R_AARCH64_TLSLE_MOVW_TPREL_G1`/`_G0_NC`. GNU ld 2.44 and 2.42 keep the
/// input types (`R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21`,
/// `R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC`) for the relaxed sites, as
/// they (and bald) do for relaxed TLSDESC sequences; unlike its i386 and
/// x86-64 back ends, GNU's AArch64 back end does not retype relaxed
/// records. (The ld.lld half, A34-RELOCPACK-06, is fixed by keeping the
/// types there; the GNU-mode branch was kept on the assumption that GNU
/// retypes.) Repro: the code below, `ld --emit-relocs ie.o`. Offending
/// code: `crates/bald-layout-assign-relocs/src/lib.rs` ("Retained records
/// describe the instructions we actually wrote", `EM_AARCH64 && !lld`).
#[test]
fn a34_aarch64_09_gnu_emit_relocs_keeps_relaxed_initial_exec_types() {
    if !tools() {
        return;
    }
    let dir = scratch("emit-relocs-ie");
    let obj = assemble(
        &dir,
        "ie",
        ".text\n.globl _start\n_start:\n adrp x2, :gottprel:v\n ldr x2, [x2, :gottprel_lo12:v]\n ret\n.section .tbss,\"awT\",%nobits\nv: .space 8\n",
    );
    let image = linked(&dir, "ld", &["--emit-relocs", &obj, "-o", "a"]);
    let code = words(&image, symbol(&image, "_start"), 1);
    assert_eq!(code.first().map(|word| word & 0xff80_0000), Some(0xd280_0000), "relaxed to movz: {code:08x?}");
    let relocs = readelf(&["-r", "-W"], &image);
    assert!(
        relocs.contains("R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21")
            && relocs.contains("R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC")
            && !relocs.contains("R_AARCH64_TLSLE_MOVW"),
        "GNU ld 2.44 keeps the TLSIE types of relaxed sites: {relocs}"
    );
}

/// Severity: wrong-output (low; thunk code and `.symtab` names).
///
/// A34-AARCH64-10. ld.lld mode, position-dependent output: a `bl`/`b` out
/// of ±128 MiB goes through a PC-relative `__AArch64ADRPThunk_<target>`
/// (`adrp x16; add x16; br x16`), or, beyond ±4 GiB, a PC-relative
/// `__AArch64LongThunk_<target>` (`ldr; adr; add; br`). LLD 23's
/// `addThunkAArch64` picks those only under `--pic-veneer` or PIC
/// (`ctx.arg.picThunk`); otherwise it writes `__AArch64AbsLongThunk_<target>`
/// (`ldr x16, 8; br x16; .quad target`, with `$d` over the literal), as
/// GNU ld 2.44 writes its own absolute `__<target>_veneer` forms. Repro: the
/// code below, `ld.lld -Ttext=0x10000000 --section-start=.far=0x20000000
/// t.o`. Offending code: `crates/bald-arm-mapping/src/wide.rs` (thunk kind
/// and name: `literal = far && !xo`, ADRP otherwise) and the matching thunk
/// writer in `bald-aarch64-encoding::thunk`.
#[test]
fn a34_aarch64_10_lld_position_dependent_thunks_are_absolute() {
    if !tools() {
        return;
    }
    let dir = scratch("abs-thunk");
    let obj = assemble(
        &dir,
        "t",
        ".text\n.globl _start\n.type _start,%function\n_start:\n bl far\n ret\n.section .far,\"ax\"\n.globl far\n.type far,%function\nfar: ret\n",
    );
    let image = linked(&dir, "ld.lld", &["-Ttext=0x10000000", "--section-start=.far=0x20000000", &obj, "-o", "a"]);
    let symtab = readelf(&["-s", "-W"], &image);
    assert!(symtab.contains("__AArch64AbsLongThunk_far"), "LLD 23 uses an absolute long thunk outside PIC: {symtab}");
}

/// Severity: rejection.
///
/// A34-AARCH64-11. GNU mode: `-Ttext=<image base>` (`-Ttext=0x400000`, as
/// `gcc -Wl,-Ttext=0x400000` passes with Ubuntu's default `--build-id`)
/// is refused whenever an allocated section precedes `.text` in the
/// built-in layout (`.note.gnu.build-id`, `.interp`, `.dynsym`, ...): "the
/// LOAD segment of .note.gnu.build-id [0x400000, 0x40010c) and the one of
/// .text [0x400000, 0x400004) share a 0x10000-byte page". GNU ld 2.44 (and
/// 2.42, AArch64 and x86-64 alike) links it: the headers go to the page
/// below (`LOAD` at 0x3f0000), `.text` sits at 0x400000 and the note
/// follows in the same `R E` segment. docs/compatibility.md says "`-Ttext`
/// at (or just above) the image base moves the headers and what precedes
/// the text to the page below it", which holds only when nothing precedes
/// the text (no `--build-id`). Repro: `ld -Ttext=0x400000 --build-id
/// s.o`. Offending code: the built-in layout's `-Ttext` placement
/// (refusal raised in `crates/bald-layout-user-placement/src/lib.rs`).
#[test]
fn a34_aarch64_11_gnu_ttext_at_the_image_base_with_a_build_id_links() {
    if !tools() {
        return;
    }
    let dir = scratch("ttext-base");
    let obj = assemble(&dir, "s", ".text\n.globl _start\n_start:\n ret\n");
    let out = link(&dir, "ld", &["-Ttext=0x400000", "--build-id", &obj, "-o", "a"]);
    assert!(
        out.status.success(),
        "GNU ld 2.44 links -Ttext=0x400000 --build-id: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(symbol(&dir.join("a"), "_start"), 0x40_0000);
}

/// Severity: wrong-output (low; debug information).
///
/// A34-AARCH64-12. ld.lld mode: an `R_AARCH64_TLS_DTPREL64` in a
/// non-allocated section (`.debug_info`) against a thread-local imported
/// from a shared library writes `0 - <TLS segment address>`
/// (`0xffffffffffde0000` for a non-PIE whose `PT_TLS` is at 0x220000).
/// LLD 23 writes 0: the variable's offset in another module's block is not
/// known at link time. (GNU ld 2.44 refuses `R_AARCH64_TLS_DTPREL64` in
/// `.debug_info` altogether, "dangerous relocation: unsupported
/// relocation"; GNU mode writes the same value.) Repro: the code below,
/// `ld.lld d.o lib.so`. Offending code:
/// `crates/bald-output-apply-aarch64-site/src/lib.rs` (the
/// `R_AARCH64_TLS_DTPREL64` arm subtracts `tls_vaddr` from an unbound
/// `S = 0`).
#[test]
fn a34_aarch64_12_lld_debug_dtprel_of_an_imported_thread_local_is_zero() {
    if !tools() {
        return;
    }
    let dir = scratch("debug-dtprel");
    let lib = assemble(&dir, "lib", TLS_LIB);
    linked(&dir, "ld.lld", &["-shared", &lib, "-o", "lib.so"]);
    let obj = assemble(
        &dir,
        "d",
        ".text\n.globl _start\n_start:\n ret\n.type ev,%tls_object\n.section .debug_info,\"\",%progbits\n.reloc ., R_AARCH64_TLS_DTPREL64, ev\n.xword 0\n.section .tbss,\"awT\",%nobits\nv: .space 8\n",
    );
    let image = linked(&dir, "ld.lld", &[&obj, "lib.so", "-o", "a"]);
    let dump = tool("llvm-objdump", &["-s", "-j", ".debug_info"], &image);
    let line = dump.lines().last().unwrap_or_default();
    assert!(
        line.trim_start().starts_with("0000 00000000 00000000"),
        "LLD 23 writes 0 for an imported thread-local's DTPREL64 in debug info: {dump}"
    );
}
