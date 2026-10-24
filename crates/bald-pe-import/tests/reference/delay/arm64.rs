//! Windows ARM64 resolver: preserve x0-x8, q0-q7 and the caller's LR.
use anyhow::{Result, ensure};
use bald_aarch64_encoding::{patch_adr, patch_field};

pub(super) const UNWIND: [u8; 8] = [0x1e, 0, 0x20, 8, 0xd2, 0xc9, 0x0d, 0xe4];
// 120-byte function; packed epilogue uses the prologue unwind sequence:
// save LR at sp+72, allocate 208 bytes, end. Volatile saves are in the body.
pub(super) fn resolver() -> (Vec<u8>, usize, usize) {
    let words: [u32; 30] = [
        0xd10343ff, // sub sp,sp,#208
        0xf90027fe, // str lr,[sp,#72]
        0xa90007e0, 0xa9010fe2, 0xa90217e4, 0xa9031fe6, // save x0-x7
        0xf90023e8, // str x8,[sp,#64] (indirect result address)
        0xad0287e0, 0xad038fe2, 0xad0497e4, 0xad059fe6, // save q0-q7
        0xaa1003e1, // mov x1,x16 (IAT slot)
        0x90000000, 0x91000000, // adrp/add x0,descriptor
        0x90000011, 0x91000231, // adrp/add x17,helper
        0xd63f0220, // blr x17
        0xaa0003f0, // mov x16,x0 (resolved function)
        0xad4287e0, 0xad438fe2, 0xad4497e4, 0xad459fe6, // restore q0-q7
        0xa94007e0, 0xa9410fe2, 0xa94217e4, 0xa9431fe6, // restore x0-x7
        0xf94023e8, // ldr x8,[sp,#64]
        0xf94027fe, // ldr lr,[sp,#72]
        0x910343ff, // add sp,sp,#208
        0xd61f0200, // br x16
    ];
    (
        words.into_iter().flat_map(u32::to_le_bytes).collect(),
        48,
        56,
    )
}

pub(super) fn address(
    bytes: &mut [u8],
    at: usize,
    rva: u64,
    target: u64,
    register: u32,
) -> Result<()> {
    let page = (target >> 12) as i64 - ((rva + at as u64) >> 12) as i64;
    ensure!(
        (-(1 << 20)..1 << 20).contains(&page),
        "ARM64 delay import target exceeds ADRP range"
    );
    let adrp = patch_adr(0x90000000 | register, page);
    let add = patch_field(0x91000000 | register << 5 | register, 10, 12, target as u32);
    bytes[at..at + 4].copy_from_slice(&adrp.to_le_bytes());
    bytes[at + 4..at + 8].copy_from_slice(&add.to_le_bytes());
    Ok(())
}

pub(super) fn thunk(bytes: &mut [u8], at: usize, rva: u64, slot: u64, resolver: u64) -> Result<()> {
    address(bytes, at, rva, slot, 16)?;
    let delta = resolver as i64 - (rva + at as u64 + 8) as i64;
    ensure!(
        delta % 4 == 0 && (-(1 << 27)..1 << 27).contains(&delta),
        "ARM64 delay resolver exceeds branch range"
    );
    let branch = patch_field(0x14000000, 0, 26, (delta >> 2) as u32);
    bytes[at + 8..at + 12].copy_from_slice(&branch.to_le_bytes());
    Ok(())
}
