//! Conservative PC-capture patterns that cannot follow a public entry thunk.
#![forbid(unsafe_code)]

/// Recognize RIP-relative LEA and local CALL address captures. A callee can
/// read its return PC with POP, a stack load, or after intervening instructions;
/// its first opcode cannot prove the address unobserved. Relocated fields
/// instead use the named public entry. Require an in-body CALL destination so
/// arbitrary displacement bytes are not mistaken for local calls.
pub fn x86(bytes: &[u8], rip_relative: bool, mut relocated: impl FnMut(usize) -> bool) -> bool {
    bytes.iter().enumerate().any(|(at, &opcode)| {
        let operand = if rip_relative
            && opcode == 0x8d
            && bytes.get(at + 1).is_some_and(|&modrm| modrm & 0xc7 == 0x05)
            && bytes.get(at + 2..at + 6).is_some()
        {
            at + 2
        } else if opcode == 0xe8 {
            let Some(field) = bytes.get(at + 1..at + 5) else {
                return false;
            };
            let delta = i32::from_le_bytes(field.try_into().unwrap());
            let Some(target) = (at + 5).checked_add_signed(delta as isize) else {
                return false;
            };
            if target >= bytes.len() {
                return false;
            }
            at + 1
        } else {
            return false;
        };
        !relocated(operand)
    })
}

/// Where x86-64 code that moves as a whole names its own addresses without
/// a relocation: the offsets its RIP-relative LEAs compute, which then
/// follow the code and not an entry left behind for it. `None` when a CALL
/// to the next instruction captures the PC itself, for arithmetic no scan
/// can follow. A CALL into the body elsewhere (a recursion, a function the
/// assembler bound) runs what moved with it, and names nothing.
///
/// The bytes are not decoded, and a CALL's five are also the end of a
/// store of zero at `-0x18(%rbp)`: unoptimized code is full of them, and
/// took every function of most objects for one that captures its PC. A
/// compiler's x86-64 code never does (`compiled`); only what a person
/// assembled is held to the pattern.
pub fn x86_64_references(bytes: &[u8], compiled: bool, mut relocated: impl FnMut(usize) -> bool) -> Option<Vec<usize>> {
    let mut targets = Vec::new();
    for (at, &opcode) in bytes.iter().enumerate() {
        if opcode == 0x8d && bytes.get(at + 1).is_some_and(|&modrm| modrm & 0xc7 == 0x05) {
            let Some(field) = bytes.get(at + 2..at + 6) else {
                continue;
            };
            let delta = i32::from_le_bytes(field.try_into().unwrap());
            if let Some(target) = (at + 6).checked_add_signed(delta as isize).filter(|&target| target < bytes.len())
                && !relocated(at + 2)
            {
                targets.push(target);
            }
        } else if !compiled
            && opcode == 0xe8
            && bytes.get(at + 1..at + 5) == Some(&[0; 4])
            && at + 5 < bytes.len()
            && !relocated(at + 1)
        {
            return None;
        }
    }
    Some(targets)
}

/// ADR/ADRP expose the instruction's address/page, and BL exposes its return
/// address through LR. Without a relocation these can observe a moved body
/// independently of the function's retained public entry.
pub fn arm64(bytes: &[u8], mut relocated: impl FnMut(usize) -> bool) -> bool {
    bytes.as_chunks::<4>().0.iter().enumerate().any(|(i, word)| {
        let word = u32::from_le_bytes(*word);
        (word & 0x1f00_0000 == 0x1000_0000 || word & 0xfc00_0000 == 0x9400_0000) && !relocated(i * 4)
    })
}

/// Where AArch64 code that moves as a whole names its own addresses
/// without a relocation: the offsets its ADRs compute (a jump table's
/// base, a label), which then follow the code and not an entry left behind
/// for it. `None` for an ADR out of the code, and for an ADRP, whose page
/// no move keeps. A BL or B into the body runs what moved with it, and a
/// literal load reads what did; they name nothing.
pub fn arm64_references(bytes: &[u8], mut relocated: impl FnMut(usize) -> bool) -> Option<Vec<usize>> {
    let mut targets = Vec::new();
    for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*word);
        if word & 0x1f00_0000 != 0x1000_0000 || relocated(i * 4) {
            continue;
        }
        if word & 0x8000_0000 != 0 {
            return None;
        }
        let encoded = (((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3);
        let delta = ((encoded as i64) << 43) >> 43;
        targets.push((i * 4).checked_add_signed(delta as isize).filter(|&target| target <= bytes.len())?);
    }
    Some(targets)
}

/// The offsets of RISC-V code's instructions that take their own address
/// without a relocation: each `auipc`, and, with `links`, each `jal` that
/// leaves a return address in a register. Instructions are two bytes long
/// or four, as their low bits say.
fn riscv_captures(bytes: &[u8], links: bool, relocated: &mut dyn FnMut(usize) -> bool) -> Vec<usize> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(&[low, high]) = bytes.get(at..at + 2) {
        if low & 3 != 3 {
            at += 2;
            continue;
        }
        let Some(&[third, fourth]) = bytes.get(at + 2..at + 4) else {
            break;
        };
        let word = u32::from_le_bytes([low, high, third, fourth]);
        let captures = match word & 0x7f {
            0x17 => true,
            0x6f => links && word & 0xf80 != 0,
            _ => false,
        };
        if captures && !relocated(at) {
            found.push(at);
        }
        at += 4;
    }
    found
}

/// An `auipc` exposes its own address, and a `jal` that links its return
/// address. Without a relocation these can observe a moved body
/// independently of the function's retained public entry.
pub fn riscv(bytes: &[u8], mut relocated: impl FnMut(usize) -> bool) -> bool {
    !riscv_captures(bytes, true, &mut relocated).is_empty()
}

/// Where RISC-V code that moves as a whole names its own addresses
/// without a relocation: nowhere, if every `auipc` has one, as an
/// assembler that leaves relaxation to the link writes them. `None` for one
/// without, whose low part may be anywhere. A `jal` into the body runs
/// what moved with it, and names nothing.
pub fn riscv_references(bytes: &[u8], mut relocated: impl FnMut(usize) -> bool) -> Option<Vec<usize>> {
    riscv_captures(bytes, false, &mut relocated).is_empty().then(Vec::new)
}

/// Build the relocation index only when a capture candidate needs it. Scans
/// query in source order, so even thousands of relocated LEAs take one walk
/// over the sorted sites rather than one relocation search per instruction.
pub fn relocation_sites(mut sites: impl Iterator<Item = usize>) -> impl FnMut(usize) -> bool {
    let mut sorted = None;
    let mut cursor = 0;
    let mut previous = 0;
    move |offset| {
        let sorted = sorted.get_or_insert_with(|| {
            let mut values: Vec<_> = sites.by_ref().collect();
            values.sort_unstable();
            values
        });
        if offset < previous {
            cursor = 0;
        }
        previous = offset;
        while sorted.get(cursor).is_some_and(|&at| at < offset) {
            cursor += 1;
        }
        sorted.get(cursor) == Some(&offset)
    }
}

#[cfg(test)]
mod tests;
