//! Windows ARM64 resolver: preserve x0-x8, q0-q7 and the caller's LR.
use anyhow::{Result, ensure};
use bald_aarch64_encoding::{patch_adr, patch_field};

pub(super) fn resolver() -> (Vec<u8>, usize, usize) {
    let words: [u32; 29] = [
        0xa9b27bfd, 0x910003fd, 0xa90107e0, 0xa9020fe2, 0xa90317e4, 0xa9041fe6, 0xf9002be8, 0xad0307e0, 0xad040fe2,
        0xad0517e4, 0xad061fe6, 0xaa1103e1, 0x90000000, 0x91000000, 0x90000002, 0x91000042, 0xd63f0040, 0xaa0003f0,
        0xad461fe6, 0xad4517e4, 0xad440fe2, 0xad4307e0, 0xf9402be8, 0xa9441fe6, 0xa94317e4, 0xa9420fe2, 0xa94107e0,
        0xa8ce7bfd, 0xd61f0200,
    ];
    (words.into_iter().flat_map(u32::to_le_bytes).collect(), 48, 56)
}

pub(super) fn address(bytes: &mut [u8], at: usize, rva: u64, target: u64, register: u32) -> Result<()> {
    let page = (target >> 12) as i64 - ((rva + at as u64) >> 12) as i64;
    ensure!((-(1 << 20)..1 << 20).contains(&page), "ARM64 delay import target exceeds ADRP range");
    let adrp = patch_adr(0x90000000 | register, page);
    let add = patch_field(0x91000000 | register << 5 | register, 10, 12, target as u32);
    bytes[at..at + 4].copy_from_slice(&adrp.to_le_bytes());
    bytes[at + 4..at + 8].copy_from_slice(&add.to_le_bytes());
    Ok(())
}

pub(super) fn thunk(bytes: &mut [u8], at: usize, rva: u64, slot: u64, resolver: u64) -> Result<()> {
    address(bytes, at, rva, slot, 17)?;
    let delta = resolver as i64 - (rva + at as u64 + 8) as i64;
    ensure!(delta % 4 == 0 && (-(1 << 27)..1 << 27).contains(&delta), "ARM64 delay resolver exceeds branch range");
    let branch = patch_field(0x14000000, 0, 26, (delta >> 2) as u32);
    bytes[at + 8..at + 12].copy_from_slice(&branch.to_le_bytes());
    Ok(())
}

// LLVM SEH encoding for the unchanged 116-byte resolver: FP/LR frame224, epilogue instruction27.
pub(super) const UNWIND: &[u8] = b"\x1d\x00\x40\x10\x1b\x00\xc0\x00\xe1\x9b\xe4\x9b\xe3\xe4\xe3\xe3";
