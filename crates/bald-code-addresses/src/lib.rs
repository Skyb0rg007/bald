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

/// ADR/ADRP expose the instruction's address/page, and BL exposes its return
/// address through LR. Without a relocation these can observe a moved body
/// independently of the function's retained public entry.
pub fn arm64(bytes: &[u8], mut relocated: impl FnMut(usize) -> bool) -> bool {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .enumerate()
        .any(|(i, word)| {
            let word = u32::from_le_bytes(*word);
            (word & 0x1f00_0000 == 0x1000_0000 || word & 0xfc00_0000 == 0x9400_0000)
                && !relocated(i * 4)
        })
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
