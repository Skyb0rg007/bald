//! Instruction-only AArch64 far branches for execute-only output.

/// Absolute builds need four wide moves and a branch. Relative builds
/// add the instruction's PC, preserving the load bias in PIEs and DSOs.
pub const fn xo_size(pic: bool) -> u64 {
    if pic { 28 } else { 20 }
}

/// Words of an execute-only long thunk; only [`xo_size`] bytes are used.
/// The relative form's ADR at `address + 16` supplies the runtime PC.
pub fn xo_words(address: u64, target: u64, pic: bool) -> [u32; 7] {
    let value = if pic { target.wrapping_sub(address.wrapping_add(16)) } else { target };
    let mut words = [crate::NOP; 7];
    for (part, word) in words[..4].iter_mut().enumerate() {
        let opcode = if part == 0 { 0xd280_0010 } else { 0xf280_0010 | ((part as u32) << 21) };
        *word = crate::patch_field(opcode, 5, 16, (value >> (part * 16)) as u32);
    }
    if pic {
        words[4] = 0x1000_0011; // adr x17, .
        words[5] = 0x8b10_0230; // add x16, x17, x16
        words[6] = 0xd61f_0200; // br x16
    } else {
        words[4] = 0xd61f_0200;
    }
    words
}
