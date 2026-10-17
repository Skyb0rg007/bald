//! Partial Mach-O field and relocation-record transformations.
use bald_macho_types::RelocationInfo;
use bald_relink_reuse::{Key, Session};
pub fn field(
    bytes: &mut [u8],
    target_delta: u64,
    self_delta: u64,
    subtract: bool,
    pcrel: bool,
    record: RelocationInfo,
    reuse: Option<&Session>,
) -> RelocationInfo {
    let correction = correction(target_delta, self_delta, subtract, pcrel);
    let key = reuse.map(|_| field_key(bytes, correction, record));
    if let Some((reuse, key)) = reuse.zip(key)
        && let Some(saved) = reuse.probe(key)
        && saved.len() == bytes.len() + 8
    {
        let record = bytemuck::pod_read_unaligned(&saved[bytes.len()..]);
        bytes.copy_from_slice(&saved[..bytes.len()]);
        reuse.accept(key, saved, true);
        return record;
    }
    let mut word = [0u8; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    let value = u64::from_le_bytes(word);
    let value = value.wrapping_add(correction);
    bytes.copy_from_slice(&value.to_le_bytes()[..bytes.len()]);
    if let Some((reuse, key)) = reuse.zip(key) {
        let mut saved = bytes.to_vec();
        saved.extend_from_slice(bytemuck::bytes_of(&record));
        reuse.record(key, &saved);
    }
    record
}
pub fn external(
    source: RelocationInfo,
    symbol: u32,
    address: i32,
    reuse: Option<&Session>,
) -> RelocationInfo {
    let key = reuse.map(|_| external_key(source, symbol, address));
    if let Some((reuse, key)) = reuse.zip(key)
        && let Some(saved) = reuse.probe(key)
        && saved.len() == 8
    {
        let record = bytemuck::pod_read_unaligned(&saved);
        reuse.accept(key, saved, true);
        return record;
    }
    let record = RelocationInfo {
        r_address: address,
        r_info: (source.r_info & 0xff00_0000) | symbol,
    };
    if let Some((reuse, key)) = reuse.zip(key) {
        reuse.record(key, bytemuck::bytes_of(&record));
    }
    record
}

fn correction(target: u64, source: u64, subtract: bool, pcrel: bool) -> u64 {
    let target = if subtract {
        target.wrapping_neg()
    } else {
        target
    };
    if pcrel {
        target.wrapping_sub(source)
    } else {
        target
    }
}
fn field_key(bytes: &[u8], correction: u64, record: RelocationInfo) -> [u8; 16] {
    let mut key = Key::with_capacity(80);
    key.bytes(b"macho-partial-field-v2");
    key.compact_bytes(bytes);
    key.compact_bytes(bytemuck::bytes_of(&record));
    // Plain integer fields observe the net correction modulo their width.
    // Architecture/shape validation belongs to the caller before this point.
    key.compact_bytes(&correction.to_le_bytes()[..bytes.len()]);
    key.finish()
}
fn external_key(source: RelocationInfo, symbol: u32, address: i32) -> [u8; 16] {
    let mut key = Key::with_capacity(48);
    key.bytes(b"macho-partial-extern-v2");
    // Only the high-byte shape survives remapping of input coordinates.
    key.word(u64::from(source.r_info & 0xff00_0000));
    key.word(u64::from(symbol));
    key.word(address as u64);
    key.finish()
}
#[cfg(test)]
#[path = "../tests/unit/proofs.rs"]
mod tests;
