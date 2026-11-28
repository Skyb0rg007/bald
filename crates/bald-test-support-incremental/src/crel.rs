//! Objects whose relocation tables are in LLVM's compact encoding.

use bald_binary_read::endian::{ByteOrder, Le};
use std::path::Path;

const SHT_RELA: u32 = 4;
const SHT_CREL: u32 = 0x4000_0014;

fn uleb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        out.push(byte | u8::from(value != 0) << 7);
        if value == 0 {
            break;
        }
    }
}

fn sleb(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = value == 0 && byte & 0x40 == 0 || value == -1 && byte & 0x40 != 0;
        out.push(byte | u8::from(!done) << 7);
        if done {
            break;
        }
    }
}

/// Rewrite every `SHT_RELA` table of the ELF64 little-endian object at
/// `path` as an `SHT_CREL` table with explicit addends, as
/// `clang -Wa,--crel` writes them, in place.
pub fn rela_to_crel(path: &Path) {
    let mut data = std::fs::read(path).unwrap();
    let u16_at = |d: &[u8], at: usize| Le::get_at::<u16>(d, at);
    let u32_at = |d: &[u8], at: usize| Le::get_at::<u32>(d, at);
    let u64_at = |d: &[u8], at: usize| Le::get_at::<u64>(d, at);
    let shoff = u64_at(&data, 0x28) as usize;
    for index in 0..usize::from(u16_at(&data, 0x3c)) {
        let header = shoff + index * 64;
        if u32_at(&data, header + 4) != SHT_RELA {
            continue;
        }
        let (offset, size) = (u64_at(&data, header + 24) as usize, u64_at(&data, header + 32) as usize);
        let count = size / 24;
        let mut encoded = Vec::new();
        uleb((count as u64) << 3 | 4, &mut encoded);
        let (mut at, mut symbol, mut kind, mut addend) = (0u64, 0u64, 0u64, 0i64);
        for entry in 0..count {
            let base = offset + entry * 24;
            let (r_offset, info) = (u64_at(&data, base), u64_at(&data, base + 8));
            let r_addend = u64_at(&data, base + 16) as i64;
            let (sym, ty) = (info >> 32, info & 0xffff_ffff);
            let delta = r_offset - at;
            at = r_offset;
            let flags = u8::from(sym != symbol) | u8::from(ty != kind) << 1 | u8::from(r_addend != addend) << 2;
            let first = (delta << 3) as u8 & 0x78 | flags;
            if delta < 0x10 {
                encoded.push(first);
            } else {
                encoded.push(first | 0x80);
                uleb(delta >> 4, &mut encoded);
            }
            if flags & 1 != 0 {
                sleb(sym as i64 - symbol as i64, &mut encoded);
                symbol = sym;
            }
            if flags & 2 != 0 {
                sleb(ty as i64 - kind as i64, &mut encoded);
                kind = ty;
            }
            if flags & 4 != 0 {
                sleb(r_addend.wrapping_sub(addend), &mut encoded);
                addend = r_addend;
            }
        }
        assert!(encoded.len() <= size);
        data[offset..offset + encoded.len()].copy_from_slice(&encoded);
        Le::put_at::<u32>(&mut data, header + 4, SHT_CREL);
        Le::put_at(&mut data, header + 32, encoded.len() as u64);
        Le::put_at(&mut data, header + 48, 1u64);
        Le::put_at(&mut data, header + 56, 1u64);
    }
    std::fs::write(path, data).unwrap();
}
