//! Mach-O backend tests: fixups.

use bald_test_support_base::elf_core::output_ok;
use bald_test_support_macho::image::{
    LC_DYLD_CHAINED_FIXUPS, MachoSection, le32, le64, load_commands, macho_sections,
    read_at_vmaddr, section, segments, symbol_table,
};
use bald_test_support_macho::macho::{
    ARM64, Md, Sdk, assert_success, can_execute_macho, exit_code, have_arm64_clang, have_tools,
    ld64, native_sdk, nm, nm_has, objdump, objdump_d, run, sym_addr,
};
use std::{path::PathBuf, process::Command};

/// A local relocation's `r_symbolnum` is a one-based section ordinal, not a
/// symbol-table index. Rebase collection must not look it up as a symbol.
#[test]
fn local_pointer_relocation_is_not_treated_as_a_symbol() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc(
        "local-pointer.S",
        ".section __DATA,__data\n\
         Lpointer: .quad Ltarget\n\
         .section __TEXT,__text\n\
         Ltarget: ret\n\
         .globl _main\n\
         _main: mov w0, #0\n ret\n",
    );
    t.link_ok(&[&object], &["-static", "-e", "_main"]);
}

/// A 128-bit SIMD load's PAGEOFF12 immediate is scaled by 16: `ldr q`
/// encodes size = 00 with opc<1> = 1, so the size field alone gives no shift.
#[test]
fn arm64_simd_pageoff12_immediate_is_scaled() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // Padding keeps the constant off offset 0 of its section, so an unscaled
    // immediate lands elsewhere.
    let o = t.cc(
        "v.c",
        "typedef int v4 __attribute__((vector_size(16)));\n\
         const v4 pad[16] = {0};\n\
         const v4 k = {3, 5, 7, 11};\n\
         int main(void){ v4 a = k; return a[0]+a[1]+a[2]+a[3]+(int)(long)pad; }",
    );
    let exe = t.link_ok(&[&o], &sdk.libs());

    // Decode the adrp + `ldr q` pair and check where it actually points.
    let d = std::fs::read(&exe).unwrap();
    let k = sym_addr(&exe, "_k");
    assert_ne!(k, 0, "no _k symbol");
    let text = section(&d, "__text").expect("no __text");
    assert!(text.size > 0, "no __text");

    let mut checked = 0;
    let mut adrp: [u64; 32] = [0; 32];
    let mut have: [bool; 32] = [false; 32];
    for i in (0..text.size as usize).step_by(4) {
        let insn = le32(&d, text.file_offset as usize + i);
        let pc = text.address + i as u64;
        if insn & 0x9f00_0000 == 0x9000_0000 {
            let immlo = ((insn >> 29) & 3) as i64;
            let immhi = ((insn >> 5) & 0x7ffff) as i64;
            let mut imm = (immhi << 2) | immlo;
            if imm & (1 << 20) != 0 {
                imm -= 1 << 21; // sign-extend the 21-bit field
            }
            let rd = (insn & 0x1f) as usize;
            adrp[rd] = ((pc & !0xfff) as i64 + (imm << 12)) as u64;
            have[rd] = true;
        } else if insn & 0xffc0_0000 == 0x3dc0_0000 {
            // LDR (immediate, SIMD&FP, unsigned offset), 128-bit.
            let rn = ((insn >> 5) & 0x1f) as usize;
            if !have[rn] {
                continue;
            }
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let target = adrp[rn] + imm12 * 16; // the scale under test
            // The load may be satisfied from a literal copy of the constant,
            // so check the bytes rather than the address of _k.
            let bytes = read_at_vmaddr(&d, target, 16).unwrap_or_else(|| {
                panic!(
                    "128-bit load at {pc:#x} resolves to {target:#x}, which is in no \
                     section (imm12 = {imm12:#x}; _k is at {k:#x})"
                )
            });
            let lanes: Vec<i32> = (0..4).map(|i| le32(&bytes, i * 4) as i32).collect();
            assert_eq!(
                lanes,
                vec![3, 5, 7, 11],
                "128-bit load at {pc:#x} resolves to {target:#x} holding {lanes:?}, \
                 not the constant (imm12 = {imm12:#x}; _k is at {k:#x})"
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked, 1,
        "expected exactly one 128-bit vector load, found {checked}"
    );

    let st = run(&exe).status;
    assert!(st.code().is_some(), "binary did not exit normally: {st:?}");
}

/// A SUBTRACTOR/UNSIGNED pair adds the addend stored in the field; for an
/// FDE's `pc_begin` (`func - .`) that addend is most of the answer.
#[test]
fn subtractor_pairs_apply_the_stored_addend() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // A difference taken at a non-zero offset from the section start: that
    // offset is the addend.
    let o = t.cc(
        "s.S",
        ".section __DATA,__mydiff\n\
         Lbase:\n\
         .quad 0\n\
         .quad 0\n\
         Lhere:\n\
         .quad _target - Lhere\n\
         .section __TEXT,__text\n\
         .globl _target\n\
         _target: ret\n\
         .globl _main\n\
         _main: mov w0, #0\n ret\n",
    );
    let exe = t.link_ok(&[&o], &["-static", "-e", "_main"]);

    let d = std::fs::read(&exe).unwrap();
    let target = sym_addr(&exe, "_target");
    let diff = section(&d, "__mydiff").expect("no __mydiff section in the output");
    let fo = diff.file_offset as usize;
    assert!(fo != 0, "no __mydiff section in the output");
    let stored = le64(&d, fo + 16) as i64;
    let field_addr = diff.address + 16;
    let got = (field_addr as i64 + stored) as u64;
    assert_eq!(
        got, target,
        "difference at {field_addr:#x} holds {stored:#x}, resolving to {got:#x}, \
         but _target is at {target:#x} (the field's addend was dropped)"
    );
}

/// A SUBTRACTOR pair with a section-based end: the assembler folds that
/// end's in-object address into the field, so the linker has to take it
/// out again. x86-64 names a label with no symbol before it by section, at
/// either end; arm64 always names a symbol.
#[test]
fn subtractor_pairs_with_section_based_ends() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    for target in [ARM64, "x86_64-apple-macos11"] {
        let t = Md::new();
        let o = t.cc_for(
            target,
            "s.s",
            ".section __TEXT,__text,regular,pure_instructions\n\
             .globl _main\n\
             _main: ret\n\
             .section __DATA,__data\n\
             Lfrom:\n\
             .quad Lto - Lfrom\n\
             .long Lto - Lfrom\n\
             .globl _from\n\
             _from:\n\
             .quad Lto - _from\n\
             .long Lto - _from\n\
             .section __DATA,__mine\n\
             .quad 1, 2\n\
             Lto:\n\
             .quad 3\n\
             .subsections_via_symbols\n",
        );
        let exe = t.link_ok(&[&o], &["-static", "-e", "_main"]);
        let d = std::fs::read(&exe).unwrap();
        let from = sym_addr(&exe, "_from");
        let to = section(&d, "__mine").expect("no __mine").address + 16;
        let data = section(&d, "__data").expect("no __data");
        let at = data.file_offset as usize + (from - 12 - data.address) as usize;
        let got = [
            le64(&d, at) as i64,
            i64::from(le32(&d, at + 8) as i32),
            le64(&d, at + 12) as i64,
            i64::from(le32(&d, at + 20) as i32),
        ];
        let lfrom = (from - 12) as i64;
        let want = [
            to as i64 - lfrom,
            to as i64 - lfrom,
            to as i64 - from as i64,
            to as i64 - from as i64,
        ];
        assert_eq!(got, want, "{target}: differences to Lto at {to:#x}");
    }
}

/// Two objects' non-external symbols of one name, reached through the GOT
/// or a thread-local pointer, get a slot each: the slot of a local symbol
/// is its own, not its name's.
#[test]
fn same_named_locals_get_their_own_slots() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let got = |n: u32| {
        t.cc(
            &format!("g{n}.s"),
            &format!(
                ".section __TEXT,__text,regular,pure_instructions\n\
                 .globl _f{n}\n_f{n}:\n adrp x0, _x@GOTPAGE\n\
                 ldr x0, [x0, _x@GOTPAGEOFF]\n ret\n\
                 .section __DATA,__data\n_x: .quad {n}\n\
                 .subsections_via_symbols\n"
            ),
        )
    };
    let tlv = |n: u32| {
        t.cc(
            &format!("t{n}.c"),
            &format!(
                "static __thread int counter = {n};\n\
                 int get{n}(void) {{ return counter; }}\n"
            ),
        )
    };
    let objects = [got(1), got(2), tlv(1), tlv(2)];
    let objects: Vec<&std::path::Path> = objects.iter().map(|o| o.as_path()).collect();
    let dylib = t.link_to_ok(
        "libslots.dylib",
        &objects,
        &["-dylib", "-undefined", "dynamic_lookup"],
    );
    let d = std::fs::read(&dylib).unwrap();
    let symbols = symbol_table(&d);
    for (slots, name) in [("__got", "_x"), ("__thread_ptrs", "_counter")] {
        let section = section(&d, slots).unwrap_or_else(|| panic!("no {slots}"));
        let held: Vec<u64> = (0..section.size as usize / 8)
            .map(|index| le64(&d, section.file_offset as usize + index * 8))
            .collect();
        let mut defined: Vec<u64> = (symbols.iter())
            .filter(|symbol| symbol.name == name)
            .map(|symbol| symbol.n_value)
            .collect();
        defined.sort_unstable();
        let mut held_sorted = held.clone();
        held_sorted.sort_unstable();
        assert_eq!(
            held_sorted, defined,
            "{slots} holds {held:x?}, but the two {name} are at {defined:x?}"
        );
    }
}

/// An `N_ABS` symbol resolves to its value, which is not slid, and is
/// exported as absolute, as ld64 and lld do.
#[test]
fn absolute_symbols_resolve_and_export() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let definitions = t.cc(
        "abs.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _f\n_f: ret\n\
         .globl _abs\n_abs = 0x1234\n\
         .subsections_via_symbols\n",
    );
    let user = t.cc(
        "user.s",
        ".section __DATA,__data\n.globl _p\n_p:\n.quad _abs\n.quad _f\n\
         .subsections_via_symbols\n",
    );
    let dylib = t.link_to_ok("libabs.dylib", &[&definitions, &user], &["-dylib"]);
    let d = std::fs::read(&dylib).unwrap();
    let p = sym_addr(&dylib, "_p");
    let data = section(&d, "__data").expect("no __data");
    let at = data.file_offset as usize + (p - data.address) as usize;
    assert_eq!(
        le64(&d, at),
        0x1234,
        "a pointer to _abs does not hold its value"
    );
    let rebases = objdump(&["--macho", "--rebase"], &dylib);
    assert!(
        rebases.contains(&format!("{:#010x}", p + 8)) && !rebases.contains(&format!("{p:#010x}")),
        "the pointer to _f must be rebased and the one to _abs not:\n{rebases}"
    );
    let exports = objdump(&["--macho", "--exports-trie"], &dylib);
    assert!(
        exports.contains("0x00001234  _abs [absolute]"),
        "_abs is not exported as absolute:\n{exports}"
    );
    assert!(
        nm(&dylib).contains("0000000000001234 A _abs"),
        "_abs is not in the symbol table as absolute"
    );
}

/// An `-alias` of an absolute symbol is exported and listed absolute too,
/// and one of a symbol in no placed section is not exported, as its target
/// is not; neither has an image offset (in an executable, computing one
/// underflowed).
#[test]
fn aliases_export_what_their_targets_do() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "alias.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _f\n_f: ret\n\
         .section __LD,__unplaced\n.globl _x\n_x: .quad 0\n\
         .globl _abs\n_abs = 0x1234\n",
    );
    let dylib = t.link_to_ok(
        "libalias.dylib",
        &[&o],
        &[
            "-dylib",
            "-alias",
            "_abs",
            "_abs_alias",
            "-alias",
            "_x",
            "_y",
        ],
    );
    let exports = objdump(&["--macho", "--exports-trie"], &dylib);
    assert!(
        exports.contains("0x00001234  _abs_alias [absolute]"),
        "the alias of _abs is not absolute:\n{exports}"
    );
    assert!(
        !exports.contains("_x") && !exports.contains("_y"),
        "an unplaced symbol or its alias is exported:\n{exports}"
    );
    let symbols = nm(&dylib);
    assert!(
        symbols.contains("0000000000001234 A _abs_alias"),
        "the alias of _abs is not in the symbol table as absolute:\n{symbols}"
    );
}

/// dyld slides and binds 8-byte pointers in writable segments only: a
/// 32-bit pointer or one in __TEXT that needs either is an error, as in
/// ld64, rather than left unfixed. A difference needs neither, wherever it
/// is and whatever its width.
#[test]
fn pointers_dyld_cannot_fix_up_are_errors() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    for target in [ARM64, "x86_64-apple-macos11"] {
        let t = Md::new();
        let link = |name: &str, body: &str| {
            let o = t.cc_for(
                target,
                &format!("{name}.s"),
                &format!(
                    ".section __TEXT,__text,regular,pure_instructions\n\
                     .globl _f\n_f: ret\n{body}\n.subsections_via_symbols\n"
                ),
            );
            let (dylib, output) = t.link_to(
                &format!("lib{name}.dylib"),
                &[&o],
                &["-dylib", "-undefined", "dynamic_lookup"],
            );
            (
                dylib,
                output.status.success(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };
        for (name, body, error) in [
            (
                "narrow",
                ".section __DATA,__data\n.long _f",
                "32-bit pointer",
            ),
            (
                "import",
                ".section __DATA,__data\n.long _imported",
                "32-bit pointer",
            ),
            (
                "text",
                ".section __TEXT,__const\n.quad _f",
                "text relocation",
            ),
        ] {
            let (_, linked, stderr) = link(name, body);
            assert!(
                !linked && stderr.contains(error),
                "{target}: {name} linked or failed otherwise:\n{stderr}"
            );
        }
        let (dylib, linked, stderr) = link(
            "differences",
            ".section __TEXT,__const\nLt: .long _f - Lt\n.quad _f - Lt\n\
             .section __DATA,__data\n.globl _d\n_d: .quad _f - _d\n.long _f - _d",
        );
        assert!(linked, "{target}: differences did not link:\n{stderr}");
        let rebases = objdump(&["--macho", "--rebase"], &dylib);
        assert!(
            !rebases.contains("__data") && !rebases.contains("__const"),
            "{target}: a difference is rebased:\n{rebases}"
        );
    }
}

/// A GOT slot for a LOCAL definition is filled: an "external" Mach-O
/// relocation may still name a local symbol.
#[test]
fn got_slot_for_a_local_symbol_is_filled() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // `_lsym` is deliberately not .globl.
    let o = t.cc(
        "g.S",
        ".section __TEXT,__text\n\
         .globl _main\n\
         _main:\n\
         adrp x0, _lsym@GOTPAGE\n\
         ldr  x0, [x0, _lsym@GOTPAGEOFF]\n\
         ldr  w0, [x0]\n\
         ret\n\
         .section __DATA,__data\n\
         .p2align 3\n\
         _lsym:\n\
         .long 77\n",
    );
    let exe = t.link_ok(&[&o], &sdk.libs());

    let d = std::fs::read(&exe).unwrap();
    let mut checked = 0;
    for got in macho_sections(&d)
        .1
        .iter()
        .filter(|s| s.name.starts_with("__got"))
    {
        let fo = got.file_offset as usize;
        for i in 0..got.size as usize / 8 {
            assert_ne!(le64(&d, fo + i * 8), 0, "__got slot {i} left at zero");
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no __got section; the test is not exercising anything"
    );

    assert_eq!(
        exit_code(&exe),
        Some(77),
        "expected the local's value through the GOT"
    );
}

/// Every chained fixup sits in a writable segment, at a site inside a
/// section, and a rebase names a real target. An 8-byte pointer in
/// __TEXT,__const once produced phantom rebases; it is now refused.
#[test]
fn chained_fixups_stay_in_writable_segments_and_point_somewhere_real() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let text = ".section __TEXT,__text\n\
                .globl _main\n\
                _main: mov w0, #0\n ret\n\
                .section __DATA,__data\n\
                .p2align 3\n\
                .globl _rw_ptr\n\
                _rw_ptr: .quad _main\n";
    // A pointer in __TEXT,__const needs a rebase dyld cannot apply there:
    // bald refuses it as a text relocation, as ld64 does.
    let o = t.cc(
        "ro.S",
        &format!("{text}.section __TEXT,__const\n.p2align 3\n_ro_ptr: .quad _main\n"),
    );
    let (_, refused) = t.link(&[&o], &sdk.with(&["-fixup_chains"]));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && stderr.contains("(a text relocation)"),
        "{stderr}"
    );
    let o = t.cc("p.S", text);
    // Chained fixups explicitly: the default deployment target predates them.
    let exe = t.link_ok(&[&o], &sdk.with(&["-fixup_chains"]));
    let d = std::fs::read(&exe).unwrap();

    let segs = segments(&d);
    let sects: Vec<&MachoSection> = segs.iter().flat_map(|s| &s.sections).collect();
    let chained = load_commands(&d)
        .into_iter()
        .rfind(|c| c.cmd == LC_DYLD_CHAINED_FIXUPS);
    let (cf_off, cf_size) = chained.map_or((0, 0), |c| {
        (
            le32(&d, c.offset + 8) as usize,
            le32(&d, c.offset + 12) as usize,
        )
    });
    assert!(
        cf_size > 0,
        "no LC_DYLD_CHAINED_FIXUPS; the test is not exercising anything"
    );
    let image_end = segs.iter().map(|s| s.vmaddr + s.vmsize).max().unwrap();
    let base = segs
        .iter()
        .map(|s| s.vmaddr)
        .filter(|&a| a != 0)
        .min()
        .unwrap_or(0);
    let in_sec = |a: u64| {
        sects
            .iter()
            .any(|s| a >= s.address && a < s.address + s.size)
    };

    let b = &d[cf_off..cf_off + cf_size];
    let le16 = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
    let starts_off = le32(b, 4) as usize;
    let seg_count = le32(b, starts_off) as usize;
    assert!(
        seg_count <= segs.len(),
        "fixup table names {seg_count} segments but the image has only {}",
        segs.len()
    );
    let mut sites = 0;
    for (i, seg) in segs.iter().take(seg_count).enumerate() {
        let so = le32(b, starts_off + 4 + i * 4) as usize;
        if so == 0 {
            continue;
        }
        let p = starts_off + so;
        let page_size = le16(p + 4) as u64;
        let seg_off = le64(b, p + 8);
        let page_count = le16(p + 20) as usize;
        for pg in 0..page_count {
            let start = le16(p + 22 + pg * 2);
            if start == 0xffff {
                continue;
            }
            let writable = seg.initprot & 0x2 != 0; // VM_PROT_WRITE
            assert!(
                writable,
                "{} has chained fixups but is not writable — dyld cannot slide it",
                seg.name
            );
            let page_base = seg_off + pg as u64 * page_size;
            let mut cur = page_base + start as u64;
            for _ in 0..100_000 {
                let file_at = (seg.fileoff + (cur - seg_off)) as usize;
                assert!(
                    file_at + 8 <= d.len(),
                    "chain entry at {cur:#x} is past EOF"
                );
                let raw = le64(&d, file_at);
                sites += 1;
                let site = seg.vmaddr + (cur - seg_off);
                assert!(
                    in_sec(site),
                    "fixup site {site:#x} is in no section — nothing there needs fixing"
                );
                if raw >> 63 == 0 {
                    // Rebase: the 36-bit target is an image offset.
                    let target = base + (raw & 0xF_FFFF_FFFF);
                    assert!(
                        target < image_end && in_sec(target),
                        "rebase at {site:#x} targets {target:#x}, which is in no section"
                    );
                }
                let next = (raw >> 51) & 0xfff;
                if next == 0 {
                    break;
                }
                let nx = cur + next * 4;
                assert!(
                    nx < page_base + page_size,
                    "chain leaves its page: {cur:#x} + {} -> {nx:#x} (page ends {:#x})",
                    next * 4,
                    page_base + page_size
                );
                cur = nx;
            }
        }
    }
    assert!(sites > 0, "no chained fixup sites walked");
}

/// A weak definition yields to a strong one whichever order the objects
/// arrive in.
#[test]
fn weak_definition_yields_to_strong_in_either_order() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let weak = t.cc(
        "wk.c",
        "__attribute__((weak)) int contested(int x){ return x + 139; }",
    );
    let strong = t.cc("st.c", "int contested(int x){ return x * 6; }");
    let user = t.cc(
        "us.c",
        "int contested(int); int _start(void){ return contested(3); }",
    );

    for (label, objs) in [
        ("weak_first", [&weak, &strong, &user]),
        ("strong_first", [&strong, &weak, &user]),
    ] {
        let exe = t.link_to_ok(
            &format!("{label}.out"),
            &objs.map(PathBuf::as_path),
            &["-static", "-e", "__start"],
        );
        // Both bodies stay in __text; what matters is which one the symbol
        // names. The weak body adds 139 (#0x8b).
        let syms = nm(&exe);
        let line = syms
            .lines()
            .find(|l| l.trim_end().ends_with(" _contested"))
            .unwrap_or_else(|| panic!("{label}: no _contested in the symbol table:\n{syms}"));
        let addr = line
            .split_whitespace()
            .next()
            .unwrap()
            .trim_start_matches('0');
        let d = objdump_d(&exe);
        let at = d
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{addr}:")))
            .unwrap_or_else(|| panic!("{label}: no code at _contested ({addr}):\n{d}"));
        assert!(
            !at.contains("#0x8b"),
            "{label}: _contested resolved to the WEAK body: {at}"
        );
    }

    // Two strong definitions must still be an error.
    let strong2 = t.cc("st2.c", "int contested(int x){ return x * 7; }");
    let (_, out) = t.link_to("dup.out", &[&strong, &strong2, &user], &[]);
    assert!(
        !out.status.success(),
        "two strong definitions of the same symbol must be a duplicate-symbol error"
    );
}

/// A universal archive is unwrapped to THIS target's slice. Built with
/// `lipo`, x86_64 slice first, so taking slice 0 fails.
#[test]
fn universal_archive_input_resolves_through_the_targets_slice() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    if !Command::new("lipo")
        .arg("-info")
        .output()
        .is_ok_and(|o| o.status.code().is_some())
    {
        eprintln!("skipping: lipo unavailable — universal inputs NOT tested");
        return;
    }
    let t = Md::new();
    // Different return values per slice, so the exit code says which ran.
    let mk_a = |target: &str, tag: &str, ret: i32| -> PathBuf {
        let o = t.cc_for(
            target,
            &format!("h_{tag}.c"),
            &format!("int helper(void){{ return {ret}; }}"),
        );
        t.archive(&format!("libh_{tag}.a"), &[&o])
    };
    let intel = mk_a("x86_64-apple-macos11", "intel", 9);
    let apple = mk_a(ARM64, "apple", 40);
    let universal = t.path("libh.a");
    output_ok(
        Command::new("lipo")
            .arg("-create")
            .arg(&intel)
            .arg(&apple)
            .arg("-output")
            .arg(&universal),
        "lipo",
    );

    let main_o = t.cc(
        "umain.c",
        "int helper(void); int main(void){ return helper() + 2; }",
    );

    if can_execute_macho() {
        let Some(sdk) = Sdk::probe() else {
            eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
            return;
        };
        let exe = t.link_ok(&[&main_o, &universal], &sdk.libs());
        // 42 is the arm64 member; 11 would be the x86_64 one.
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "the wrong universal slice was linked in"
        );
    } else {
        // No loader to ask, but the link must succeed and _helper resolve.
        let exe = t.link_ok(&[&main_o, &universal], &[]);
        assert!(
            nm_has(&exe, " _helper"),
            "_helper was not pulled out of the universal archive:\n{}",
            nm(&exe)
        );
    }
}

/// `ARM64_RELOC_ADDEND` holds a signed 24-bit addend. The fixture is
/// `adrp x0, _arr-16@PAGE; add x0, x0, _arr-16@PAGEOFF`, whose ADDEND records
/// were rewritten to the form LLVM intends (LLVM 18's assembler writes a
/// negative addend into the whole word, an invalid type 15). `ld64.lld`
/// resolves it to `_arr - 16`; read as unsigned it lands 16 MiB past `_arr`.
#[test]
fn negative_arm64_addend_is_sign_extended() {
    let object = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/macho-arm64-negative-addend.o"
    );
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("negative.dylib");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args([
                "--no-fork",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ])
            .args(["-dylib", "-o"])
            .arg(&out)
            .arg(object)
            .env("BALD_CACHE", "0"),
        "link the negative-addend object",
    );
    let image = std::fs::read(&out).unwrap();
    let symbols = symbol_table(&image);
    let address = |name: &str| {
        symbols
            .iter()
            .find(|symbol| symbol.name == name)
            .unwrap_or_else(|| panic!("{name} missing"))
            .n_value
    };
    let (f, arr) = (address("_f"), address("_arr"));
    let code = read_at_vmaddr(&image, f, 8).unwrap();
    let adrp = u32::from_le_bytes(code[..4].try_into().unwrap());
    let add = u32::from_le_bytes(code[4..].try_into().unwrap());
    let pages = (((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3) as i64;
    let page = (f & !0xfff).wrapping_add_signed((pages << 43 >> 43) << 12);
    assert_eq!(page + u64::from((add >> 10) & 0xfff), arr - 16);
}

/// `section$start$SEG$SECT`/`section$end$SEG$SECT` are a section's bounds,
/// and a referenced section no input provides is created empty, as ld64 and
/// lld do (Rust's and clang's profiling runtimes depend on both).
#[test]
fn section_boundary_symbols_resolve_and_create_missing_sections() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let object = t.cc(
        "bounds.s",
        concat!(
            ".globl _f\n.p2align 2\n_f:\n",
            " adrp x0, section$start$__DATA$__data@PAGE\n",
            " add x0, x0, section$start$__DATA$__data@PAGEOFF\n",
            " adrp x1, section$end$__DATA$__data@PAGE\n",
            " add x1, x1, section$end$__DATA$__data@PAGEOFF\n",
            " adrp x2, section$end$__DATA$__mine@PAGE\n",
            " add x2, x2, section$end$__DATA$__mine@PAGEOFF\n",
            " ret\n",
            ".data\n_v: .quad 1, 2\n",
        ),
    );
    // dynamic_lookup must not turn the boundaries into imports.
    let out = t.link_to_ok(
        "bounds.dylib",
        &[&object],
        &[
            "--no-fork",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
        ],
    );
    let out_lookup = t.link_to_ok(
        "bounds-lookup.dylib",
        &[&object],
        &[
            "--no-fork",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
            "-undefined",
            "dynamic_lookup",
        ],
    );
    for image in [out, out_lookup] {
        let image = std::fs::read(image).unwrap();
        let sections = macho_sections(&image).1;
        let bounds = |name: &str| {
            let section = sections.iter().find(|s| s.name == name).unwrap();
            (section.address, section.address + section.size)
        };
        let (data_start, data_end) = bounds("__data");
        let (mine_start, mine_end) = bounds("__mine");
        assert_eq!(
            (data_end - data_start, mine_start),
            (16, mine_end),
            "__mine is empty"
        );
        let f = symbol_table(&image)
            .into_iter()
            .find(|s| s.name == "_f")
            .unwrap()
            .n_value;
        let code = read_at_vmaddr(&image, f, 24).unwrap();
        let word = |i: usize| u32::from_le_bytes(code[i * 4..i * 4 + 4].try_into().unwrap());
        let target = |pair: usize| {
            let (adrp, add) = (word(pair * 2), word(pair * 2 + 1));
            let pages = (((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3) as i64;
            let page =
                ((f + pair as u64 * 8) & !0xfff).wrapping_add_signed((pages << 43 >> 43) << 12);
            page + u64::from((add >> 10) & 0xfff)
        };
        assert_eq!(
            [target(0), target(1), target(2)],
            [data_start, data_end, mine_end]
        );
    }
}

/// Commons the linker allocates join an input's own `__DATA,__common`
/// rather than a second section of that name, which a lookup by name would
/// miss (Rust's objects bring one).
#[test]
fn commons_join_an_input_common_section() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let given = t.cc(
        "given.s",
        ".zerofill __DATA,__common,_given,24,4\n.globl _given\n",
    );
    let tentative = t.cc_with(
        "tentative.c",
        "int tentative_a; long tentative_b[3];\nint touch(void) { return tentative_a + (int)tentative_b[2]; }\n",
        &["-O1", "-fcommon"],
    );
    let out = t.link_to_ok(
        "commons.dylib",
        &[&given, &tentative],
        &[
            "--no-fork",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
        ],
    );
    let image = std::fs::read(out).unwrap();
    let commons: Vec<_> = macho_sections(&image)
        .1
        .into_iter()
        .filter(|s| s.name == "__common")
        .collect();
    assert_eq!(commons.len(), 1, "one __common section");
    let (start, end) = (commons[0].address, commons[0].address + commons[0].size);
    for symbol in symbol_table(&image)
        .iter()
        .filter(|s| ["_given", "_tentative_a", "_tentative_b"].contains(&s.name.as_str()))
    {
        assert!(
            (start..end).contains(&symbol.n_value),
            "{} outside __common",
            symbol.name
        );
    }
    assert!(end - start >= 24 + 4 + 24, "__common holds all three");
}

/// `segment$start$SEG`/`segment$end$SEG` are a segment's bounds, __TEXT's
/// including the header, and a segment no input provides is emitted empty,
/// as lld does. ld64.lld's values, where it is here, are the same.
#[test]
fn segment_boundary_symbols_resolve_and_create_missing_segments() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let object = t.cc(
        "segments.s",
        concat!(
            ".globl _f\n.p2align 2\n_f:\n ret\n",
            ".data\n.globl _bounds\n_bounds:\n",
            " .quad segment$start$__TEXT, segment$end$__TEXT\n",
            " .quad segment$start$__DATA, segment$end$__DATA\n",
            " .quad segment$start$__FOO, segment$end$__FOO\n",
        ),
    );
    let link = |linker: &str, name: &str| {
        let out = t.path(name);
        let status = Command::new(linker)
            .args([
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ])
            .args(["-dylib", "-no_fixup_chains", "-o"])
            .arg(&out)
            .arg(&object)
            .output()
            .unwrap();
        assert_success(&status, linker);
        std::fs::read(out).unwrap()
    };
    let check = |image: &[u8]| {
        let segments = segments(image);
        let span = |name: &str| {
            let segment = segments.iter().find(|s| s.name == name).unwrap();
            [segment.vmaddr, segment.vmaddr + segment.vmsize]
        };
        let foo = segments.iter().find(|s| s.name == "__FOO").unwrap();
        assert!(foo.sections.is_empty() && foo.vmsize == 0, "{foo:?}");
        let bounds = symbol_table(image)
            .into_iter()
            .find(|s| s.name == "_bounds")
            .unwrap()
            .n_value;
        let words = read_at_vmaddr(image, bounds, 48).unwrap();
        let words: Vec<u64> = (words.chunks(8))
            .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
            .collect();
        assert_eq!(
            words,
            [span("__TEXT"), span("__DATA"), span("__FOO")].concat()
        );
        assert_eq!(span("__TEXT")[0], 0, "__TEXT's bounds include the header");
        segments.iter().map(|s| s.name.clone()).collect::<Vec<_>>()
    };
    let ours = check(&link(
        bald_test_support_base::bald_executable().to_str().unwrap(),
        "b.dylib",
    ));
    assert_eq!(
        ours,
        check(&link(ld64().to_str().unwrap(), "l.dylib")),
        "segment order"
    );
    // __LINKEDIT's bounds are not known until it is written.
    let linkedit = t.cc(
        "linkedit.s",
        ".data\n.globl _l\n_l: .quad segment$end$__LINKEDIT\n",
    );
    let (_, out) = t.link_to(
        "linkedit.dylib",
        &[&linkedit],
        &[
            "--no-fork",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("segment$end$__LINKEDIT is not supported by bald"),
        "{stderr}"
    );
}

/// The header symbol is named for the image kind: a bundle defines
/// `__mh_bundle_header`, as ld64 and lld do, and not the executable's.
#[test]
fn bundle_defines_its_own_header_symbol() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let base = [
        "--no-fork",
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
    ];
    let bundle_ref = t.cc(
        "bundle.c",
        "extern char _mh_bundle_header; char *h(void) { return &_mh_bundle_header; }",
    );
    let out = t.link_to_ok(
        "a.bundle",
        &[&bundle_ref],
        &[&base[..], &["-bundle"]].concat(),
    );
    let image = std::fs::read(out).unwrap();
    let header = symbol_table(&image)
        .into_iter()
        .find(|s| s.name.starts_with("__mh_"))
        .unwrap();
    assert_eq!(
        (header.name.as_str(), header.n_value),
        ("__mh_bundle_header", 0)
    );
    let execute_ref = t.cc(
        "exec.c",
        "extern char _mh_execute_header; char *h(void) { return &_mh_execute_header; }",
    );
    let (_, out) = t.link_to(
        "b.bundle",
        &[&execute_ref],
        &[&base[..], &["-bundle"]].concat(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("undefined symbol __mh_execute_header"),
        "{stderr}"
    );
}

/// A dylib's exported weak definitions are bound by name (weakly, so dyld
/// can coalesce them across images), so their stub and GOT slots name them
/// in the indirect symbol table, as ld64 and lld do; INDIRECT_SYMBOL_LOCAL
/// would tell tools and dyld those slots are this image's own.
#[test]
fn weak_definition_slots_name_their_symbol() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let t = Md::new();
    let a = t.cc_with(
        "a.c",
        "__attribute__((weak)) int weak_value = 5;\n__attribute__((weak)) int shared_weak(int x) { return x + 2; }\nint use_a(int x) { return shared_weak(x) + weak_value; }\n",
        &["-O1"],
    );
    let b = t.cc_with(
        "b.c",
        "__attribute__((weak)) int weak_value = 6;\n__attribute__((weak)) int shared_weak(int x) { return x + 2; }\nint use_b(int x) { return shared_weak(x) * weak_value; }\n",
        &["-O1"],
    );
    let out = t.link_to_ok(
        "weak.dylib",
        &[&a, &b],
        &[
            "--no-fork",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
        ],
    );
    let table = objdump(&["--macho", "--indirect-symbols"], &out);
    for name in ["_weak_value", "_shared_weak"] {
        assert!(
            table
                .lines()
                .any(|line| line.trim_end().ends_with(&format!(" {name}"))),
            "{name} has no named indirect entry:\n{table}"
        );
    }
}

/// Aliases preserve the winning definition's TLS kind, weakness and intrinsic
/// visibility. Export lists then filter each name independently.
#[test]
fn aliases_inherit_definition_attributes() {
    if !have_tools() {
        return;
    }
    for (target, arch) in [(ARM64, "arm64"), ("x86_64-apple-macos11", "x86_64")] {
        for (label, source, weak, tls, hidden) in [
            (
                "weak",
                "__attribute__((weak)) int value = 42;",
                true,
                false,
                false,
            ),
            ("tls", "__thread int value = 42;", false, true, false),
            (
                "weak-tls",
                "__thread __attribute__((weak)) int value = 42;",
                true,
                true,
                false,
            ),
            (
                "private",
                "__attribute__((visibility(\"hidden\"))) int value = 42;",
                false,
                false,
                true,
            ),
            (
                "private-weak",
                "__attribute__((visibility(\"hidden\"),weak)) int value = 42;",
                true,
                false,
                true,
            ),
        ] {
            let t = Md::new();
            let object = t.cc_for(target, "definition.c", source);
            let aliases = ["-alias", "_value", "_alias", "-alias", "_alias", "_chain"];
            for selected in [false, true] {
                let mut flags = vec![
                    "-arch",
                    arch,
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-dylib",
                    "-undefined",
                    "dynamic_lookup",
                ];
                flags.extend(aliases);
                if selected {
                    flags.extend(["-exported_symbol", "_chain"]);
                }
                let out = t.link_to_ok("attributes.dylib", &[&object], &flags);
                let exports = objdump(&["--macho", "--exports-trie"], &out);
                let symbols = bald_test_support_macho::macho::nm_with(&["-m"], &out);
                for name in ["_value", "_alias", "_chain"] {
                    let exported = !hidden && (!selected || name == "_chain");
                    let line = exports
                        .lines()
                        .find(|line| line.split_whitespace().any(|word| word == name));
                    assert_eq!(
                        line.is_some(),
                        exported,
                        "{arch}/{label}/{selected}: {exports}"
                    );
                    if let Some(line) = line {
                        assert_eq!(line.contains("weak_def"), weak, "{line}");
                        assert_eq!(line.contains("per-thread"), tls, "{line}");
                    }
                    let symbol = symbols
                        .lines()
                        .find(|line| line.ends_with(&format!(" {name}")))
                        .unwrap();
                    assert_eq!(symbol.contains(" weak "), weak && exported, "{symbol}");
                    assert_eq!(symbol.contains("non-external"), !exported, "{symbol}");
                }
                let image = std::fs::read(&out).unwrap();
                assert_eq!(
                    le32(&image, 24) & 0x8000 != 0,
                    weak && !hidden,
                    "MH_WEAK_DEFINES must include the alias-only export"
                );
                let table = symbol_table(&image);
                let command = load_commands(&image)
                    .into_iter()
                    .find(|c| c.cmd == 0xb)
                    .unwrap();
                let locals = le32(&image, command.offset + 12) as usize;
                let definitions = le32(&image, command.offset + 20) as usize;
                assert!(table[..locals].iter().all(|symbol| symbol.n_type & 1 == 0));
                assert!(
                    table[locals..locals + definitions]
                        .iter()
                        .all(|symbol| symbol.n_type & 1 != 0)
                );
                let reference = t.path("reference.dylib");
                output_ok(
                    Command::new(ld64())
                        .args(&flags)
                        .arg(&object)
                        .arg("-o")
                        .arg(&reference),
                    "ld64 aliases",
                );
                let expected = objdump(&["--macho", "--exports-trie"], &reference);
                for name in ["_alias", "_chain"] {
                    let flags_for = |text: &str| {
                        text.lines()
                            .find(|line| line.split_whitespace().any(|word| word == name))
                            .map(|line| (line.contains("weak_def"), line.contains("per-thread")))
                    };
                    assert_eq!(
                        flags_for(&exports),
                        flags_for(&expected),
                        "{arch}/{label}: {expected}"
                    );
                }
            }
        }
    }
}

/// References to a weak alias need weak binding and named indirect entries,
/// even when an export list hides the underlying definition's original name.
#[test]
fn weak_alias_references_use_weak_binding() {
    if !have_tools() {
        return;
    }
    for reverse in [false, true] {
        let t = Md::new();
        let definition = t.cc("weak.c", "__attribute__((weak)) int value = 42;");
        let user = t.cc(
            "user.c",
            "extern int chain; int *address(void) { return &chain; }",
        );
        let mut flags = vec![
            "-dylib",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-exported_symbol",
            "_chain",
            "-exported_symbol",
            "_address",
        ];
        if reverse {
            flags.extend(["-alias", "_alias", "_chain", "-alias", "_value", "_alias"]);
        } else {
            flags.extend(["-alias", "_value", "_alias", "-alias", "_alias", "_chain"]);
        }
        for mode in ["-no_fixup_chains", "-fixup_chains"] {
            let mut options = flags.clone();
            options.push(mode);
            let out = t.link_to_ok("weak-alias.dylib", &[&definition, &user], &options);
            let image = std::fs::read(&out).unwrap();
            assert_ne!(
                le32(&image, 24) & 0x10000,
                0,
                "MH_BINDS_TO_WEAK must include aliases"
            );
            let table = objdump(&["--macho", "--indirect-symbols"], &out);
            assert!(
                table
                    .lines()
                    .any(|line| line.trim_end().ends_with(" _chain")),
                "{table}"
            );
            if mode == "-no_fixup_chains" {
                let binds = objdump(&["--macho", "--weak-bind"], &out);
                assert!(binds.contains("_chain"), "{binds}");
            }
        }
    }
}

/// Synthetic definitions have no input symbol to supply their alias's address.
#[test]
fn synthetic_definition_aliases_keep_their_exports() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("synthetic.c", "int function(void) { return 42; }");
    let out = t.link_to_ok(
        "synthetic.dylib",
        &[&object],
        &[
            "-dylib",
            "-alias",
            "__mh_dylib_header",
            "_header_alias",
            "-alias",
            "___dso_handle",
            "_dso_alias",
        ],
    );
    let exports = objdump(&["--macho", "--exports-trie"], &out);
    for name in ["_header_alias", "_dso_alias"] {
        assert!(
            exports.contains(&format!("0x00000000  {name}")),
            "{exports}"
        );
    }
}

/// Authenticated references to a coalescible weak definition are binds,
/// carrying the signing scheme and the signed low-word addend. LLVM 18's
/// cross assembler ignores @AUTH, so set those documented input fields.
#[test]
fn authenticated_weak_pointers_coalesce_and_keep_their_signing_scheme() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc_for(
        "arm64e-apple-macos13",
        "auth.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _weak, _strong\n.weak_definition _weak\n_weak: ret\n_strong: ret\n\
         .section __DATA,__data\n.p2align 3\n\
         .globl _weakptr, _strongptr, _importptr\n\
         _weakptr: .quad _weak\n_strongptr: .quad _strong\n_importptr: .quad _imported\n\
         .subsections_via_symbols\n",
    );
    let original = std::fs::read(&object).unwrap();
    assert_eq!(le32(&original, 8) & 0x00ff_ffff, 2, "arm64e input required");
    let data = section(&original, "__data").unwrap();
    assert_eq!(data.nreloc, 3);
    for key in 0u64..4 {
        for addr_div in [false, true] {
            for addend in [-8i32, 0, 300, i32::MAX] {
                let scheme = (0xbeefu64 << 32) | ((addr_div as u64) << 48) | (key << 49);
                let mut input = original.clone();
                for index in 0..3 {
                    let relocation = data.reloff as usize + index * 8;
                    let at = le32(&input, relocation) as usize;
                    let info = le32(&input, relocation + 4);
                    assert_eq!(info >> 28, 0);
                    input[relocation + 4..relocation + 8]
                        .copy_from_slice(&((info & 0x0fff_ffff) | (11 << 28)).to_le_bytes());
                    let value = scheme | u64::from(addend as u32);
                    input[data.file_offset as usize + at..data.file_offset as usize + at + 8]
                        .copy_from_slice(&value.to_le_bytes());
                }
                std::fs::write(&object, input).unwrap();
                let path = t.link_to_ok(
                    "auth.dylib",
                    &[&object],
                    &[
                        "-dylib",
                        "-arch",
                        "arm64e",
                        "-platform_version",
                        "macos",
                        "13",
                        "13",
                        "-undefined",
                        "dynamic_lookup",
                    ],
                );
                let image = std::fs::read(path).unwrap();
                assert_ne!(le32(&image, 24) & 0x10000, 0, "MH_BINDS_TO_WEAK");
                let symbols = symbol_table(&image);
                let address = |name: &str| {
                    symbols
                        .iter()
                        .find(|symbol| symbol.name == name)
                        .unwrap()
                        .n_value
                };
                let command = load_commands(&image)
                    .into_iter()
                    .find(|command| command.cmd == LC_DYLD_CHAINED_FIXUPS)
                    .unwrap();
                let blob_at = le32(&image, command.offset + 8) as usize;
                let blob = &image[blob_at..blob_at + le32(&image, command.offset + 12) as usize];
                let record_size = match le32(blob, 20) {
                    1 => 4,
                    2 => 8,
                    3 => 16,
                    value => panic!("import format {value}"),
                };
                let imports_at = le32(blob, 8) as usize;
                let names_at = le32(blob, 12) as usize;
                for (name, bind, ordinal) in [
                    ("_weakptr", true, -3i64),
                    ("_strongptr", false, 0),
                    ("_importptr", true, -2),
                ] {
                    let bytes = read_at_vmaddr(&image, address(name), 8).unwrap();
                    let word = le64(&bytes, 0);
                    assert_ne!(word >> 63, 0, "{name}: auth bit");
                    assert_eq!(word >> 62 & 1, u64::from(bind), "{name}: bind bit");
                    assert_eq!(word & (0x7ffff << 32), scheme, "{name}: signing scheme");
                    if bind {
                        let record =
                            imports_at + (word as u32 & 0x00ff_ffff) as usize * record_size;
                        let (library, name_at, record_addend) = if record_size == 16 {
                            (
                                i64::from(le64(blob, record) as u16 as i16),
                                (le64(blob, record) >> 32) as usize,
                                le64(blob, record + 8) as i64,
                            )
                        } else {
                            let packed = le32(blob, record);
                            (
                                i64::from(packed as u8 as i8),
                                (packed >> 9) as usize,
                                if record_size == 8 {
                                    i64::from(le32(blob, record + 4) as i32)
                                } else {
                                    0
                                },
                            )
                        };
                        assert_eq!(library, ordinal, "{name}: lookup policy");
                        let from = names_at + name_at;
                        let end = from + blob[from..].iter().position(|&byte| byte == 0).unwrap();
                        assert_eq!(
                            &blob[from..end],
                            if name == "_weakptr" {
                                &b"_weak"[..]
                            } else {
                                &b"_imported"[..]
                            }
                        );
                        assert_eq!(record_addend, i64::from(addend), "{name}: signed addend");
                    } else {
                        assert_eq!(
                            word as u32 as u64,
                            address("_strong").wrapping_add_signed(i64::from(addend)),
                            "strong rebase target"
                        );
                    }
                }
            }
        }
    }
}

/// A present export command, even a zero-sized or empty trie, prevents the
/// symbol table from promising names that the loader cannot resolve.
#[test]
fn empty_dylib_export_commands_do_not_leak_symbol_table_definitions() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let t = Md::new();
        let provider = t.cc_for(
            &format!("{arch}-apple-macos11"),
            "visible.c",
            "int hidden = 42;\n",
        );
        let user = t.cc_for(
            &format!("{arch}-apple-macos11"),
            "user.c",
            "extern int hidden; int get(void) { return hidden; }\n",
        );
        for chains in [false, true] {
            let flags = [
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "13",
                "13",
                if chains {
                    "-fixup_chains"
                } else {
                    "-no_fixup_chains"
                },
            ];
            let library = t.link_to_ok("visible.dylib", &[&provider], &flags);
            let original = std::fs::read(&library).unwrap();
            let command = load_commands(&original)
                .into_iter()
                .find(|command| command.cmd == if chains { 0x8000_0033 } else { 0x8000_0022 })
                .unwrap();
            let fields = command.offset + if chains { 8 } else { 40 };
            for size in [0u32, 2] {
                let mut bytes = original.clone();
                let trie_at = le32(&bytes, fields) as usize;
                bytes[fields + 4..fields + 8].copy_from_slice(&size.to_le_bytes());
                if size != 0 {
                    bytes[trie_at..trie_at + 2].fill(0);
                }
                assert!(
                    symbol_table(&bytes)
                        .iter()
                        .any(|symbol| symbol.name == "_hidden" && symbol.n_type & 1 != 0)
                );
                std::fs::write(&library, bytes).unwrap();
                let output = t.path("user.dylib");
                std::fs::write(&output, b"existing output").unwrap();
                let (_, refused) = t.link_to("user.dylib", &[&user, &library], &flags);
                let stderr = String::from_utf8_lossy(&refused.stderr);
                assert!(
                    !refused.status.success() && stderr.contains("undefined symbol _hidden"),
                    "{arch}: chains={chains}, size={size}: {stderr}"
                );
                assert_eq!(std::fs::read(&output).unwrap(), b"existing output");
                let control = Command::new(ld64())
                    .args(flags)
                    .arg("-o")
                    .arg(t.path("llvm-user.dylib"))
                    .args([&user, &library])
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&control.stderr);
                assert!(
                    !control.status.success() && stderr.contains("undefined symbol: _hidden"),
                    "LLVM: {stderr}"
                );
            }
        }
    }
}

/// Weak coalescing may leave an image's own definition selected. Classic
/// pointers must already work after rebasing, before any weak override.
#[test]
fn classic_weak_locations_rebase_their_default_definitions() {
    if !have_tools() {
        return;
    }
    for (arch, target) in [("arm64", ARM64), ("x86_64", "x86_64-apple-macos11")] {
        let t = Md::new();
        let object = t.cc_for(
            target,
            "weak-default.c",
            "__attribute__((weak)) int values[3]={7,8,9};\n\
             __attribute__((weak)) int weak_fn(void){return 7;}\n\
             int *pointer=&values[1]; int (*fp)(void)=weak_fn;\n\
             int answer(void){return values[0]+*pointer+fp()+weak_fn();}",
        );
        let flags = [
            "-arch",
            arch,
            "-platform_version",
            "macos",
            "11",
            "11",
            "-dylib",
            "-no_fixup_chains",
        ];
        let reference = t.path("reference.dylib");
        let result = Command::new(ld64())
            .args(flags)
            .arg(&object)
            .arg("-o")
            .arg(&reference)
            .output()
            .unwrap();
        assert_success(&result, "ld64.lld");
        for incremental in [false, true] {
            let mut options = flags.to_vec();
            if incremental {
                options.push("--incremental");
            }
            let output = t.link_to_ok("weak-default.dylib", &[&object], &options);
            for (label, image) in [("lld", &reference), ("bald", &output)] {
                let rebases = objdump(&["--macho", "--rebase"], image);
                let addresses: Vec<_> = rebases
                    .lines()
                    .filter_map(|line| {
                        let address = line.split_whitespace().nth(2)?;
                        u64::from_str_radix(address.strip_prefix("0x")?, 16).ok()
                    })
                    .collect();
                let weak = objdump(&["--macho", "--weak-bind"], image);
                let bytes = std::fs::read(image).unwrap();
                let mut count = 0;
                for line in weak.lines() {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    if fields.len() != 6 || !fields[2].starts_with("0x") {
                        continue;
                    }
                    let address = u64::from_str_radix(&fields[2][2..], 16).unwrap();
                    assert!(
                        addresses.contains(&address),
                        "{label}, {arch}, incremental={incremental}: weak location {address:#x} has no rebase:\n{rebases}\n{weak}"
                    );
                    let initial = read_at_vmaddr(&bytes, address, 8).unwrap();
                    let addend: i64 = fields[4].parse().unwrap();
                    assert_eq!(
                        le64(&initial, 0),
                        sym_addr(image, fields[5]).wrapping_add_signed(addend),
                        "{line}"
                    );
                    count += 1;
                }
                assert!(
                    count >= 4,
                    "fixture must cover GOT, function and data pointers: {weak}"
                );
            }
        }
    }
}
