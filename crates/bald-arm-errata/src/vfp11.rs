//! The VFP11 denormal erratum: an FMAC- or DS-pipeline instruction followed
//! (directly in scalar mode, after one unrelated instruction too in vector
//! mode) by a VFP instruction overwriting one of its inputs. The first
//! instruction moves to a veneer, so the branch to it separates the two.
//! Only ARM code is scanned, as in GNU ld. `big` code is BE32, as in
//! `bald_arm_a8`, and veneers are written little-endian.

use bald_arm_a8::{arm_reaches, put_word, word};

/// Bytes of a veneer: the moved instruction and `b` back.
pub const VENEER_SIZE: u64 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pipe {
    Fmac,
    Ls,
    Ds,
    Bad,
}

/// s0..s31 are 0..31, d0..d31 32..63.
fn regno(insn: u32, double: bool, rx: u32, x: u32) -> u32 {
    if double {
        (((insn >> rx) & 0xf) | (((insn >> x) & 1) << 4)) + 32
    } else {
        (((insn >> rx) & 0xf) << 1) | ((insn >> x) & 1)
    }
}

fn write_mask(mask: &mut u32, reg: u32) {
    if reg < 32 {
        *mask |= 1 << reg;
    } else if reg < 48 {
        *mask |= 3 << ((reg - 32) * 2);
    }
}

fn antidependency(mask: u32, regs: &[u32]) -> bool {
    regs.iter().any(|&reg| {
        if reg < 32 { mask & (1 << reg) != 0 } else { reg - 32 < 16 && mask & (3 << ((reg - 32) * 2)) != 0 }
    })
}

/// `bfd_arm_vfp11_insn_decode`: the pipe, the registers written into
/// `mask`, and the inputs that may underflow into `regs`.
fn decode(insn: u32, mask: &mut u32, regs: &mut [u32; 3], count: &mut usize) -> Pipe {
    let double = insn & 0xf00 == 0xb00;
    if insn & 0x0f00_0e10 == 0x0e00_0a00 {
        let fd = regno(insn, double, 12, 22);
        let fm = regno(insn, double, 0, 5);
        let pqrs = ((insn & 0x0080_0000) >> 20) | ((insn & 0x0030_0000) >> 19) | ((insn & 0x40) >> 6);
        match pqrs {
            0..=3 => {
                write_mask(mask, fd);
                *regs = [fd, regno(insn, double, 16, 7), fm];
                *count = 3;
                Pipe::Fmac
            }
            4..=8 => {
                write_mask(mask, fd);
                regs[0] = regno(insn, double, 16, 7);
                regs[1] = fm;
                *count = 2;
                if pqrs == 8 { Pipe::Ds } else { Pipe::Fmac }
            }
            15 => match ((insn >> 15) & 0x1e) | ((insn >> 7) & 1) {
                0 | 1 | 2 | 8 | 9 | 10 | 11 | 16 | 17 | 24 | 25 | 26 | 27 => {
                    *count = 0;
                    Pipe::Fmac
                }
                3 => {
                    write_mask(mask, fd);
                    Pipe::Ds
                }
                15 => {
                    write_mask(mask, fd);
                    *count = 0;
                    if insn & 0x100 != 0 {
                        regs[0] = fm;
                        *count = 1;
                    }
                    Pipe::Fmac
                }
                _ => Pipe::Bad,
            },
            _ => Pipe::Bad,
        }
    } else if insn & 0x0fe0_0ed0 == 0x0c40_0a10 {
        let fm = regno(insn, double, 0, 5);
        if insn & 0x10_0000 == 0 {
            write_mask(mask, fm);
            if !double {
                write_mask(mask, fm + 1);
            }
        }
        Pipe::Ls
    } else if insn & 0x0e10_0e00 == 0x0c10_0a00 {
        let fd = regno(insn, double, 12, 22);
        match ((insn >> 21) & 1) | (((insn >> 23) & 3) << 1) {
            2 | 3 | 5 => {
                let words = if double { (insn & 0xff) >> 1 } else { insn & 0xff };
                for reg in fd..fd + words {
                    write_mask(mask, reg);
                }
            }
            4 | 6 => write_mask(mask, fd),
            _ => return Pipe::Bad,
        }
        Pipe::Ls
    } else if insn & 0x0f10_0e10 == 0x0e00_0a10 {
        if (insn >> 21) & 7 <= 1 {
            write_mask(mask, regno(insn, double, 16, 7));
        }
        Pipe::Ls
    } else {
        Pipe::Bad
    }
}

/// Where the scan is: between sequences, or after the FMAC/DS instruction
/// at `first`, watching for an instruction that overwrites its inputs.
#[derive(Clone, Copy)]
enum Window {
    Idle,
    /// Vector mode: two more instructions to watch.
    Vector {
        first: usize,
    },
    /// The last instruction to watch.
    Last {
        first: usize,
    },
}

/// Call `f` with each offset in the ARM code `bytes[start..end]` whose
/// instruction needs a veneer, as GNU ld's state machine finds them.
pub fn scan(bytes: &[u8], (start, end): (usize, usize), vector: bool, big: bool, mut f: impl FnMut(usize)) {
    let end = end.min(bytes.len());
    let (mut window, mut regs, mut count) = (Window::Idle, [0; 3], 0);
    let mut i = start;
    while i + 4 <= end {
        let insn = word(bytes, i, big);
        let mut next = i + 4;
        let mut mask = 0;
        let (mut other, mut other_count) = ([0; 3], 0);
        match window {
            Window::Idle => {
                let pipe = decode(insn, &mut mask, &mut regs, &mut count);
                if matches!(pipe, Pipe::Fmac | Pipe::Ds) {
                    window = if vector { Window::Vector { first: i } } else { Window::Last { first: i } };
                }
            }
            Window::Vector { first } | Window::Last { first } => {
                let pipe = decode(insn, &mut mask, &mut other, &mut other_count);
                if pipe != Pipe::Bad && antidependency(mask, &regs[..count]) {
                    f(first);
                    window = Window::Idle;
                } else if let Window::Vector { first } = window {
                    window = Window::Last { first };
                } else {
                    window = Window::Idle;
                    next = first + 4;
                }
            }
        }
        i = next;
    }
}

/// Move the instruction at `site` (file offset; `site_address` in memory)
/// to the veneer at `stub`: the site becomes `b<cond> stub` with the
/// instruction's condition, and the veneer runs it and branches back.
/// Whether both branches reach.
pub fn write(
    out: &mut [u8],
    (site, site_address): (usize, u64),
    (stub, stub_address): (usize, u64),
    big: bool,
) -> bool {
    let reach =
        |from: u64, to: u64| arm_reaches(from, to).then_some((to.wrapping_sub(from + 8) as u32 >> 2) & 0xff_ffff);
    let (Some(there), Some(back)) = (reach(site_address, stub_address), reach(stub_address + 4, site_address + 4))
    else {
        return false;
    };
    let insn = word(out, site, big);
    put_word(out, stub, insn, false);
    put_word(out, stub + 4, 0xea00_0000 | back, false);
    put_word(out, site, (insn & 0xf000_0000) | 0x0a00_0000 | there, big);
    true
}

#[cfg(test)]
mod tests {
    use super::{scan, write};

    fn code(words: &[u32]) -> [u8; 16] {
        let mut bytes = [0; 16];
        for (k, word) in words.iter().enumerate() {
            bytes[k * 4..k * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn an_overwritten_input_needs_a_veneer() {
        // fmuls s0, s1, s2; then flds s1, [r0] overwrites an input.
        let bytes = code(&[0xee20_0a81, 0xedd0_0a00, 0xe1a0_0000, 0xe1a0_0000]);
        let mut sites = [usize::MAX; 2];
        let mut n = 0;
        scan(&bytes, (0, 16), false, false, |at| {
            sites[n] = at;
            n += 1;
        });
        assert_eq!(&sites[..n], &[0]);
        // Vector mode needs the overwrite one instruction later, or never.
        n = 0;
        scan(&bytes, (0, 16), true, false, |_| n += 1);
        assert_eq!(n, 1);
        let bytes = code(&[0xee20_0a81, 0xe1a0_0000, 0xe1a0_0000, 0xedd0_0a00]);
        n = 0;
        scan(&bytes, (0, 16), false, false, |_| n += 1);
        assert_eq!(n, 0);
    }

    #[test]
    fn veneer_branches_both_ways() {
        let mut out = [0u8; 32];
        out[..4].copy_from_slice(&0x0e20_0a81u32.to_le_bytes());
        assert!(write(&mut out, (0, 0x1000), (16, 0x1010), false));
        assert_eq!(u32::from_le_bytes(out[..4].try_into().unwrap()), 0x0a00_0002);
        assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 0x0e20_0a81);
        assert_eq!(u32::from_le_bytes(out[20..24].try_into().unwrap()), 0xeaff_fffa);
    }
}
