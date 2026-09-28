//! Mach-O backend tests: fixups.

use bald_test_support_macho::image::*;
use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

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
    let (_, output) = t.link(&[&object], &["-static"]);
    assert!(
        output.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A 128-bit SIMD load's PAGEOFF12 immediate must be scaled by 16.
///
/// The imm12 of an unsigned-offset LDR/STR counts access units, so the linker
/// shifts the byte offset down by the access size. For the integer forms that
/// size is the size field; the SIMD&FP forms extend it with opc<1>, and a
/// 128-bit `ldr q` encodes size = 00 with opc<1> = 1. Reading the size field
/// alone yields a shift of 0, the byte offset goes in unscaled, and the
/// hardware multiplies it by 16 — so the load lands 15/16ths of the way past
/// the constant it wanted, usually in another section entirely. Nothing about
/// the image looks wrong; it just reads the wrong bytes.
#[test]
fn arm64_simd_pageoff12_immediate_is_scaled() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    // A 16-byte constant loaded whole. Padding before it keeps the constant
    // off offset 0 of its section, so an unscaled immediate lands elsewhere
    // instead of accidentally still being right.
    let o = t.cc(
        "v.c",
        "typedef int v4 __attribute__((vector_size(16)));\n\
         const v4 pad[16] = {0};\n\
         const v4 k = {3, 5, 7, 11};\n\
         int main(void){ v4 a = k; return a[0]+a[1]+a[2]+a[3]+(int)(long)pad; }",
    );
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Decode the adrp + `ldr q` pair and check where it actually points.
    let d = std::fs::read(&exe).unwrap();
    let k = sym_addr(&exe, "_k");
    assert_ne!(k, 0, "no _k symbol");

    // Locate __text so the instruction stream can be walked.
    let ncmds = le32(&d, 16) as usize;
    let (mut taddr, mut toff, mut tsize) = (0u64, 0usize, 0usize);
    let mut off = 32usize;
    for _ in 0..ncmds {
        let (cmd, sz) = (le32(&d, off), le32(&d, off + 4) as usize);
        if cmd == 0x19 {
            let nsects = le32(&d, off + 64) as usize;
            let mut p = off + 72;
            for _ in 0..nsects {
                if &d[p..p + 6] == b"__text" {
                    taddr = u64::from_le_bytes(d[p + 32..p + 40].try_into().unwrap());
                    tsize = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap()) as usize;
                    toff = le32(&d, p + 48) as usize;
                }
                p += 80;
            }
        }
        off += sz;
    }
    assert!(tsize > 0, "no __text");

    // adrp Xd, #imm  followed by  ldr Qt, [Xd, #imm12]  (128-bit SIMD).
    let mut checked = 0;
    let mut adrp: [u64; 32] = [0; 32];
    let mut have: [bool; 32] = [false; 32];
    for i in (0..tsize).step_by(4) {
        let insn = le32(&d, toff + i);
        let pc = taddr + i as u64;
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
            // Assert on the bytes, not on _k: both linkers satisfy this load
            // from a literal copy of the constant rather than from the named
            // object, so the address is not required to equal _k — but it must
            // land on the value.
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

    // And it runs: the four lanes sum to 26 plus the low byte of a section
    // address, so the point is simply that it does not fault.
    let st = Command::new(&exe).status().unwrap();
    assert!(st.code().is_some(), "binary did not exit normally: {st:?}");
}

/// A SUBTRACTOR/UNSIGNED pair must add the addend stored in the field.
///
/// The pair gives the linker two symbols; the third term — how far the result
/// sits from them — is written in the field itself, and for the common case it
/// IS the answer's magnitude rather than a tweak. An FDE's `pc_begin` is
/// `func - .`, which the assembler emits against the section-start label with
/// the field holding -(offset of the field within the section):
///
///   SUBTRACTOR ltmp6 (0x3c8)  UNSIGNED ___rust_try (0x1a0)  field -0x168
///   value = (0x1a0 - 0x3c8) + (-0x168) = 0x1a0 - (0x3c8 + 0x168)
///
/// Dropping it left every FDE describing the wrong address: 20 of 1406
/// pc_begin values in a Rust link landed on a function, against 1406 of 1406
/// for ld64, and unwinding could not find a handler.
#[test]
fn subtractor_pairs_apply_the_stored_addend() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // Two labelled positions in one section and a difference taken at a
    // non-zero offset from the section start: that offset is the addend.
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
    let (exe, out) = t.link(&[&o], &["-static"]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let d = std::fs::read(&exe).unwrap();
    let target = sym_addr(&exe, "_target");
    // Find __mydiff and read the difference word at offset 16.
    let ncmds = le32(&d, 16) as usize;
    let (mut addr, mut fo) = (0u64, 0usize);
    let mut off = 32usize;
    for _ in 0..ncmds {
        let (cmd, sz) = (le32(&d, off), le32(&d, off + 4) as usize);
        if cmd == 0x19 {
            let nsects = le32(&d, off + 64) as usize;
            let mut p = off + 72;
            for _ in 0..nsects {
                if d[p..p + 8].starts_with(b"__mydiff") {
                    addr = u64::from_le_bytes(d[p + 32..p + 40].try_into().unwrap());
                    fo = le32(&d, p + 48) as usize;
                }
                p += 80;
            }
        }
        off += sz;
    }
    assert!(fo != 0, "no __mydiff section in the output");
    let stored = i64::from_le_bytes(d[fo + 16..fo + 24].try_into().unwrap());
    let field_addr = addr + 16;
    let got = (field_addr as i64 + stored) as u64;
    assert_eq!(
        got, target,
        "difference at {field_addr:#x} holds {stored:#x}, resolving to {got:#x}, \
         but _target is at {target:#x} (the field's addend was dropped)"
    );
}

/// A GOT slot for a LOCAL definition must still be filled.
///
/// An "external" relocation on Mach-O only means r_symbolnum indexes the
/// symbol table — the symbol it names can be local, and a local never reaches
/// the global table. Resolving these slots through the globals alone left
/// them at zero, which is a null pointer in a table whose entire purpose is
/// to be dereferenced. The same mistake in __thread_ptrs crashed every Rust
/// binary before main; here it is a plain null load.
#[test]
fn got_slot_for_a_local_symbol_is_filled() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    // `_lsym` is deliberately not .globl: a GOT-kind relocation naming a
    // symbol that is local to the object that defines it.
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
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // No GOT slot may be left at zero.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = le32(&d, 16) as usize;
    let mut off = 32usize;
    let mut checked = 0;
    for _ in 0..ncmds {
        let (cmd, sz) = (le32(&d, off), le32(&d, off + 4) as usize);
        if cmd == 0x19 {
            let nsects = le32(&d, off + 64) as usize;
            let mut p = off + 72;
            for _ in 0..nsects {
                if d[p..p + 5].starts_with(b"__got") {
                    let size = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap()) as usize;
                    let fo = le32(&d, p + 48) as usize;
                    for i in 0..size / 8 {
                        let v =
                            u64::from_le_bytes(d[fo + i * 8..fo + i * 8 + 8].try_into().unwrap());
                        assert_ne!(v, 0, "__got slot {i} left at zero");
                        checked += 1;
                    }
                }
                p += 80;
            }
        }
        off += sz;
    }
    assert!(
        checked > 0,
        "no __got section; the test is not exercising anything"
    );

    // And the load reaches the value rather than address zero.
    let st = Command::new(&exe).status().unwrap();
    assert_eq!(
        st.code(),
        Some(77),
        "expected the local's value through the GOT: {st:?}"
    );
}

/// Every chained fixup must sit in a writable segment and name a real target.
///
/// __TEXT is mapped read-only, so dyld can never slide anything there and a
/// rebase naming it is meaningless. bald emitted them anyway — thousands on a
/// real link — and the consumers assume __DATA regardless of the segment the
/// rebase records, so each one read a slot at (data_fileoff + a __TEXT offset)
/// and registered a fixup at (data_vmaddr + a __TEXT offset): a garbage target
/// at an address unrelated to the relocation. Those landed at arbitrary
/// offsets into __DATA with no reason to be 8-byte aligned, and since a chain's
/// `next` counts 4-byte strides an unrepresentable step truncates and the chain
/// walks out of its page, after which dyld reads the section's own bytes as
/// fixup entries ("out of range bind ordinal 398853 (max 191)").
///
/// The input below puts an 8-byte pointer in __TEXT,__const, which is what
/// produced those phantom rebases.
#[test]
fn chained_fixups_stay_in_writable_segments_and_point_somewhere_real() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "p.S",
        ".section __TEXT,__text\n\
         .globl _main\n\
         _main: mov w0, #0\n ret\n\
         .section __TEXT,__const\n\
         .p2align 3\n\
         _ro_ptr: .quad _main\n\
         .section __DATA,__data\n\
         .p2align 3\n\
         .globl _rw_ptr\n\
         _rw_ptr: .quad _main\n",
    );
    // Chained fixups explicitly: the default deployment target predates them.
    let (exe, out) = t.link(
        &[&o],
        &["-lSystem", "-L", &format!("{sdk}/usr/lib"), "-fixup_chains"],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let d = std::fs::read(&exe).unwrap();

    // Segments, and the chained-fixups blob.
    struct Seg {
        name: String,
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        writable: bool,
    }
    let mut segs: Vec<Seg> = Vec::new();
    let mut sects: Vec<(String, u64, u64)> = Vec::new();
    let (mut cf_off, mut cf_size) = (0usize, 0usize);
    let ncmds = le32(&d, 16) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let (cmd, sz) = (le32(&d, off), le32(&d, off + 4) as usize);
        if cmd == 0x8000_0034 {
            cf_off = le32(&d, off + 8) as usize;
            cf_size = le32(&d, off + 12) as usize;
        } else if cmd == 0x19 {
            let nsects = le32(&d, off + 64) as usize;
            let mut sp = off + 72;
            for _ in 0..nsects {
                let a = u64::from_le_bytes(d[sp + 32..sp + 40].try_into().unwrap());
                let z = u64::from_le_bytes(d[sp + 40..sp + 48].try_into().unwrap());
                let nm = String::from_utf8_lossy(&d[sp..sp + 16])
                    .trim_end_matches('\0')
                    .to_string();
                sects.push((nm, a, z));
                sp += 80;
            }
            let name = String::from_utf8_lossy(&d[off + 8..off + 24])
                .trim_end_matches('\0')
                .to_string();
            segs.push(Seg {
                name,
                vmaddr: u64::from_le_bytes(d[off + 24..off + 32].try_into().unwrap()),
                vmsize: u64::from_le_bytes(d[off + 32..off + 40].try_into().unwrap()),
                fileoff: u64::from_le_bytes(d[off + 40..off + 48].try_into().unwrap()),
                writable: le32(&d, off + 60) & 0x2 != 0, // initprot & VM_PROT_WRITE
            });
        }
        off += sz;
    }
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

    let b = &d[cf_off..cf_off + cf_size];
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
        let page_size = u16::from_le_bytes(b[p + 4..p + 6].try_into().unwrap()) as u64;
        let seg_off = u64::from_le_bytes(b[p + 8..p + 16].try_into().unwrap());
        let page_count = u16::from_le_bytes(b[p + 20..p + 22].try_into().unwrap()) as usize;
        for pg in 0..page_count {
            let start = u16::from_le_bytes(b[p + 22 + pg * 2..p + 24 + pg * 2].try_into().unwrap());
            if start == 0xffff {
                continue;
            }
            // A page with fixups belongs to a segment dyld can write.
            assert!(
                seg.writable,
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
                let raw = u64::from_le_bytes(d[file_at..file_at + 8].try_into().unwrap());
                sites += 1;
                // The SITE must be a real slot: a fixup in a gap between
                // sections is one the linker invented. A phantom __TEXT rebase
                // is recorded at (data_vmaddr + a __TEXT offset), which lands
                // wherever that arithmetic happens to reach.
                let site = seg.vmaddr + (cur - seg_off);
                let in_sec = |a: u64| sects.iter().any(|(_, sa, sz)| a >= *sa && a < sa + sz);
                assert!(
                    in_sec(site),
                    "fixup site {site:#x} is in no section — nothing there needs fixing"
                );
                if raw >> 63 == 0 {
                    // Rebase: the 36-bit target is an image offset, and it must
                    // name a real address. A slot read from the wrong file
                    // position yields whatever happened to be there.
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

/// A weak definition must yield to a strong one WHICHEVER ORDER the objects
/// arrive in. Resolution consulted only the INCOMING symbol's weakness, never
/// the stored one's, so "weak first, strong second" reported a spurious
/// `duplicate symbol` — precisely the order clang produces when the weak
/// definition sits in an earlier translation unit. Found by difftest-macho.py.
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
        (
            "weak_first",
            [weak.as_path(), strong.as_path(), user.as_path()],
        ),
        (
            "strong_first",
            [strong.as_path(), weak.as_path(), user.as_path()],
        ),
    ] {
        let refs: Vec<&Path> = objs.to_vec();
        let (exe, out) = t.link_to(&format!("{label}.out"), &refs, &["-static"]);
        assert!(
            out.status.success(),
            "{label}: bald refused a weak/strong pair: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Both bodies remain in __text (bald does not discard the replaced
        // atom); what must be right is WHICH ONE the symbol resolves to. Ask
        // the symbol table for the winner's address, then read the code there:
        // the strong body is x*6, the weak one x + 139 (#0x8b).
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

    // Two strong definitions must still be an error, not silently resolved.
    let strong2 = t.cc("st2.c", "int contested(int x){ return x * 7; }");
    let (_, out) = t.link_to(
        "dup.out",
        &[strong.as_path(), strong2.as_path(), user.as_path()],
        &[],
    );
    assert!(
        !out.status.success(),
        "two strong definitions of the same symbol must be a duplicate-symbol error"
    );
}

/// A universal ("fat") input must be unwrapped to THIS target's slice.
///
/// Apple ships SDK libraries this way — `libclang_rt.osx.a` is five slices —
/// and the compiler driver puts them on the link line, so before this a
/// driver-run C++ link on macOS died with "not a 64-bit Mach-O object" on a
/// file the real linker takes without comment.
///
/// Built with `lipo`, deliberately: a fat file this repo assembled itself
/// would only prove the reader agrees with our own writer. The x86_64 slice
/// is placed FIRST so that taking slice 0 — or reading the index as
/// little-endian — fails loudly instead of happening to work.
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
    let mk_a = |target: &str, tag: &str, ret: i32| -> PathBuf {
        let o = t.cc_for(
            target,
            &format!("h_{tag}.c"),
            &format!("int helper(void){{ return {ret}; }}"),
        );
        let a = t.path(&format!("libh_{tag}.a"));
        let out = Command::new("ar")
            .arg("rcs")
            .arg(&a)
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ar: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        a
    };
    // Different return values per slice: if the wrong one were ever pulled,
    // the program's exit code says so rather than merely linking.
    let intel = mk_a("x86_64-apple-macos11", "intel", 9);
    let apple = mk_a("arm64-apple-macos11", "apple", 40);
    let universal = t.path("libh.a");
    let lipo = Command::new("lipo")
        .arg("-create")
        .arg(&intel)
        .arg(&apple)
        .arg("-output")
        .arg(&universal)
        .output()
        .unwrap();
    assert!(
        lipo.status.success(),
        "lipo: {}",
        String::from_utf8_lossy(&lipo.stderr)
    );

    let main_o = t.cc(
        "umain.c",
        "int helper(void); int main(void){ return helper() + 2; }",
    );

    if can_execute_macho() {
        let Some(sdk) = sdk_path() else {
            eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
            return;
        };
        let (exe, out) = t.link(
            &[&main_o, &universal],
            &["-lSystem", "-L", &format!("{sdk}/usr/lib")],
        );
        assert!(
            out.status.success(),
            "bald refused a universal archive: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must be runnable");
        // 42 proves the arm64 member ran; 11 would mean the x86_64 slice's
        // member was pulled, which cannot even execute here.
        assert_eq!(
            run.status.code(),
            Some(42),
            "the wrong universal slice was linked in"
        );
    } else {
        // Off a macOS arm64 host there is no loader to ask, but selection is
        // still checkable: the link must succeed and _helper must resolve.
        let (exe, out) = t.link(&[&main_o, &universal], &[]);
        assert!(
            out.status.success(),
            "bald refused a universal archive: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let syms = nm(&exe);
        assert!(
            syms.lines().any(|l| l.trim_end().ends_with(" _helper")),
            "_helper was not pulled out of the universal archive:\n{syms}"
        );
    }
}
