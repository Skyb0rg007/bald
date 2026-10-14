//! lld's `-z retpolineplt` code for x86-64 and i386: PLT headers and
//! entries that reach their target through a retpoline (a `call` whose
//! return address is replaced with the target, so a mispredicted `ret`
//! spins in a `pause; lfence` loop) instead of an indirect `jmp`, and the
//! `.iplt` stubs that do the same for IFUNCs.
//!
//! The PLT is lld 18's byte for byte: x86-64's lazy form (`Retpoline`) and
//! its `-z now` form (`RetpolineZNow`), whose entries carry no lazy path,
//! and i386's PIC and absolute forms, which always bind lazily. Every
//! writer takes the output bytes from the start of its header, entry or
//! stub.

/// Bytes of a `.iplt` retpoline thunk, which follows the stubs.
pub const IPLT_THUNK_SIZE: u64 = 32;

/// The PLT's header and entry sizes.
pub const fn plt_geometry(x86_64: bool, bind_now: bool) -> (u64, u64) {
    if x86_64 && bind_now {
        (32, 16)
    } else {
        (48, 32)
    }
}

fn put32(out: &mut [u8], at: usize, value: u64) {
    out[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

/// `call next; loop: pause; lfence; jmp loop`, then int3s to `next`.
const SPIN: [u8; 7] = [0xf3, 0x90, 0x0f, 0xae, 0xe8, 0xeb, 0xf9];
/// x86-64's `next: mov %r11, (%rsp); ret`.
const NEXT_64: [u8; 5] = [0x4c, 0x89, 0x1c, 0x24, 0xc3];
/// i386's `next`: swap the target in %eax with the %eax saved below the
/// return address, restore %ecx, and return to the target.
const NEXT_32: [u8; 15] = [
    0x89, 0x0c, 0x24, // mov %ecx, (%esp)
    0x8b, 0x4c, 0x24, 0x04, // mov 4(%esp), %ecx
    0x89, 0x44, 0x24, 0x04, // mov %eax, 4(%esp)
    0x89, 0xc8, // mov %ecx, %eax
    0x59, // pop %ecx
    0xc3, // ret
];

/// A `call` at `at` to `next` at 0x10 or 0x20, the spin loop after it, and
/// `next`'s code, int3-padded to `size` bytes.
fn thunk(out: &mut [u8], at: usize, next: usize, tail: &[u8], size: usize) {
    out[..size].fill(0xcc);
    out[at] = 0xe8;
    put32(out, at + 1, (next - at - 5) as u64);
    out[at + 5..at + 12].copy_from_slice(&SPIN);
    out[next..next + tail.len()].copy_from_slice(tail);
}

/// x86-64's header. The lazy one pushes `.got.plt[1]` and loads the
/// resolver from `.got.plt[2]` before its thunk at 0xd; `-z now`'s is only
/// the thunk, which its entries jump to with the target in %r11.
pub fn write_x86_64_header(out: &mut [u8], plt: u64, got_plt: u64, bind_now: bool) {
    if bind_now {
        thunk(out, 0, 0x10, &NEXT_64, 32);
        return;
    }
    thunk(out, 0xd, 0x20, &NEXT_64, 48);
    out[..2].copy_from_slice(&[0xff, 0x35]); // push .got.plt+8(%rip)
    put32(out, 2, got_plt.wrapping_add(8).wrapping_sub(plt + 6));
    out[6..9].copy_from_slice(&[0x4c, 0x8b, 0x1d]); // mov .got.plt+16(%rip), %r11
    put32(out, 9, got_plt.wrapping_add(16).wrapping_sub(plt + 13));
}

/// x86-64 entry `index` at `entry`, bound through `.got.plt` slot `slot`:
/// `mov slot(%rip), %r11`, then lazily `call plt+0x20; jmp plt+0x12`
/// (the thunk) and the lazy path `push $index; jmp plt`, or under
/// `-z now` `jmp plt`.
pub fn write_x86_64_entry(out: &mut [u8], [plt, entry, slot]: [u64; 3], index: u64, now: bool) {
    let size = if now { 16 } else { 32 };
    out[..size].fill(0xcc);
    out[..3].copy_from_slice(&[0x4c, 0x8b, 0x1d]);
    put32(out, 3, slot.wrapping_sub(entry + 7));
    if now {
        out[7] = 0xe9;
        put32(out, 8, plt.wrapping_sub(entry + 12));
        return;
    }
    for (at, op, target) in [
        (7, 0xe8, plt + 0x20),
        (12, 0xe9, plt + 0x12),
        (22, 0xe9, plt),
    ] {
        out[at] = op;
        put32(out, at + 1, target.wrapping_sub(entry + at as u64 + 5));
    }
    out[17] = 0x68;
    put32(out, 18, index);
}

/// What an x86-64 entry's `.got.plt` slot holds before binding: its lazy
/// path's `push`. lld leaves a `-z now` slot zero.
pub const fn x86_64_lazy_slot(entry: u64, bind_now: bool) -> u64 {
    if bind_now { 0 } else { entry + 17 }
}

/// i386's header: it pushes `.got.plt[1]` and %eax, loads the resolver
/// from `.got.plt[2]` into %eax, and enters the thunk, which returns to
/// %eax with %eax restored. A PIC image reaches `.got.plt` through %ebx.
pub fn write_i386_header(out: &mut [u8], got_plt: u64, pic: bool) {
    if pic {
        thunk(out, 0xd, 0x20, &NEXT_32, 48);
        out[..13].copy_from_slice(&[0xff, 0xb3, 4, 0, 0, 0, 0x50, 0x8b, 0x83, 8, 0, 0, 0]);
    } else {
        thunk(out, 0xc, 0x20, &NEXT_32, 48);
        out[..2].copy_from_slice(&[0xff, 0x35]); // push .got.plt+4
        put32(out, 2, got_plt + 4);
        out[6..8].copy_from_slice(&[0x50, 0xa1]); // push %eax; mov .got.plt+8, %eax
        put32(out, 8, got_plt + 8);
    }
}

/// i386 entry at `entry`: `push %eax`, load slot `slot` (its offset from
/// `.got.plt` through %ebx in a PIC image, else its address) into %eax,
/// `call plt+0x20; jmp` the spin loop, and the lazy path `push $rel_offset;
/// jmp plt`.
pub fn write_i386_entry(out: &mut [u8], [plt, entry, slot]: [u64; 3], rel_offset: u64, pic: bool) {
    out[..32].fill(0xcc);
    out[0] = 0x50;
    // The PIC load is a byte longer than `mov moffs32, %eax`.
    let load = if pic {
        out[1..3].copy_from_slice(&[0x8b, 0x83]);
        put32(out, 3, slot);
        7
    } else {
        out[1] = 0xa1;
        put32(out, 2, slot);
        6
    };
    let spin = 0x12 - u64::from(!pic);
    for (at, op, target) in [
        (load, 0xe8, plt + 0x20),
        (load + 5, 0xe9, plt + spin),
        (load + 15, 0xe9, plt),
    ] {
        out[at] = op;
        put32(out, at + 1, target.wrapping_sub(entry + at as u64 + 5));
    }
    out[load + 10] = 0x68;
    put32(out, load + 11, rel_offset);
}

/// What an i386 entry's slot holds before binding: its lazy `push`.
pub const fn i386_lazy_slot(entry: u64, pic: bool) -> u64 {
    entry + if pic { 17 } else { 16 }
}

/// The thunk `.iplt` stubs jump to, at the end of the section: x86-64's
/// returns to %r11, i386's to %eax, restoring the %eax its stub pushed.
pub fn write_iplt_thunk(out: &mut [u8], x86_64: bool) {
    let tail: &[u8] = if x86_64 { &NEXT_64 } else { &NEXT_32 };
    thunk(out, 0, 0x10, tail, 32);
}

/// An x86-64 `.iplt` stub at `stub`: `[endbr64] mov slot(%rip), %r11;
/// jmp thunk`. An IBT image pads it, since an IFUNC's canonical address can
/// be its stub.
pub fn write_x86_64_iplt_stub(out: &mut [u8], endbr: bool, [stub, slot, thunk]: [u64; 3]) {
    out[..16].fill(0xcc);
    let at = 4 * usize::from(endbr);
    out[..at].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa][..at]);
    out[at..at + 3].copy_from_slice(&[0x4c, 0x8b, 0x1d]);
    put32(out, at + 3, slot.wrapping_sub(stub + at as u64 + 7));
    out[at + 7] = 0xe9;
    put32(out, at + 8, thunk.wrapping_sub(stub + at as u64 + 12));
}

/// An i386 `.iplt` stub at `stub`: `[endbr32] push %eax`, load the slot
/// (`slot` is its offset from the GOT base in %ebx in a PIC image, else its
/// address) into %eax, and `jmp thunk`.
pub fn write_i386_iplt_stub(out: &mut [u8], endbr: bool, pic: bool, [stub, slot, thunk]: [u64; 3]) {
    out[..16].fill(0xcc);
    let mut at = 4 * usize::from(endbr);
    out[..at].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfb][..at]);
    out[at] = 0x50;
    if pic {
        out[at + 1..at + 3].copy_from_slice(&[0x8b, 0x83]);
        at += 3;
    } else {
        out[at + 1] = 0xa1;
        at += 2;
    }
    put32(out, at, slot);
    out[at + 4] = 0xe9;
    put32(out, at + 5, thunk.wrapping_sub(stub + at as u64 + 9));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (text.split_whitespace())
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    }

    // Each expectation is `llvm-objdump -d` of ld.lld 18's output.

    #[test]
    fn x86_64_lazy_matches_lld() {
        let mut out = [0; 48];
        write_x86_64_header(&mut out, 0x1440, 0x3560, false);
        let header = "ff 35 22 21 00 00 4c 8b 1d 23 21 00 00 e8 0e 00 00 00 f3 90 0f ae e8 eb f9 \
            cc cc cc cc cc cc cc 4c 89 1c 24 c3 cc cc cc cc cc cc cc cc cc cc cc";
        assert_eq!(out[..], hex(header));
        let mut out = [0; 32];
        write_x86_64_entry(&mut out, [0x1440, 0x1490, 0x3580], 1, false);
        let entry = "4c 8b 1d e9 20 00 00 e8 c4 ff ff ff e9 b1 ff ff ff 68 01 00 00 00 \
            e9 95 ff ff ff cc cc cc cc cc";
        assert_eq!(out[..], hex(entry));
        assert_eq!(x86_64_lazy_slot(0x1470, false), 0x1481);
    }

    #[test]
    fn x86_64_now_matches_lld() {
        let mut out = [0; 32];
        write_x86_64_header(&mut out, 0x1360, 0x2470, true);
        let header = "e8 0b 00 00 00 f3 90 0f ae e8 eb f9 cc cc cc cc \
            4c 89 1c 24 c3 cc cc cc cc cc cc cc cc cc cc cc";
        assert_eq!(out[..], hex(header));
        let mut out = [0; 16];
        write_x86_64_entry(&mut out, [0x1360, 0x1390, 0x2490], 1, true);
        let entry = "4c 8b 1d f9 10 00 00 e9 c4 ff ff ff cc cc cc cc";
        assert_eq!(out[..], hex(entry));
    }

    #[test]
    fn i386_entries_reach_the_header() {
        for pic in [false, true] {
            let mut out = [0; 32];
            write_i386_entry(&mut out, [0x1000, 0x1050, 0x2010], 8, pic);
            let load = if pic { 7 } else { 6 };
            let rel = |at: usize| i32::from_le_bytes(out[at + 1..at + 5].try_into().unwrap());
            // call plt+0x20, jmp to the spin loop, jmp plt.
            assert_eq!(0x1050 + load as i64 + 5 + i64::from(rel(load)), 0x1020);
            let spin = 0x1050 + load as i64 + 10 + i64::from(rel(load + 5));
            assert_eq!(spin, if pic { 0x1012 } else { 0x1011 });
            assert_eq!(
                0x1050 + load as i64 + 20 + i64::from(rel(load + 15)),
                0x1000
            );
            // The lazy slot is the push of the relocation offset.
            let push = i386_lazy_slot(0x1050, pic) - 0x1050;
            assert_eq!(out[push as usize..push as usize + 5], [0x68, 8, 0, 0, 0]);
            let mut header = [0; 48];
            write_i386_header(&mut header, 0x2000, pic);
            assert_eq!(header[spin as usize - 0x1000..][..2], [0xf3, 0x90]);
            assert_eq!(header[0x20..0x23], [0x89, 0x0c, 0x24]);
        }
    }

    #[test]
    fn iplt_stubs_fit_with_landing_pads() {
        for endbr in [false, true] {
            let mut out = [0; 16];
            write_x86_64_iplt_stub(&mut out, endbr, [0x1000, 0x3000, 0x1020]);
            let at = 4 * usize::from(endbr);
            let jmp = i32::from_le_bytes(out[at + 8..at + 12].try_into().unwrap());
            assert_eq!(0x1000 + at as i64 + 12 + i64::from(jmp), 0x1020);
            write_i386_iplt_stub(&mut out, endbr, true, [0x1000, 0xc, 0x1020]);
            assert_eq!(out[at..at + 3], [0x50, 0x8b, 0x83]);
            let jmp = i32::from_le_bytes(out[at + 8..at + 12].try_into().unwrap());
            assert_eq!(0x1000 + at as i64 + 12 + i64::from(jmp), 0x1020);
        }
    }
}
