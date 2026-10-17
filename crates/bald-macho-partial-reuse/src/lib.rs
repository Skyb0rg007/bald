//! Partial Mach-O field and relocation-record transformations.
use bald_macho_types::RelocationInfo;
use bald_relink_reuse::{Key, Session};
#[expect(
    clippy::too_many_arguments,
    reason = "the proof records every field transformation input"
)]
pub fn field(
    bytes: &mut [u8],
    target_delta: u64,
    self_delta: u64,
    subtract: bool,
    pcrel: bool,
    arch: i32,
    record: RelocationInfo,
    reuse: Option<&Session>,
) -> RelocationInfo {
    let key = reuse.map(|_| {
        let mut key = Key::default();
        key.bytes(b"macho-partial-field-v1");
        key.bytes(bytes);
        key.bytes(bytemuck::bytes_of(&record));
        for v in [
            target_delta,
            self_delta,
            subtract as u64,
            pcrel as u64,
            arch as u64,
        ] {
            key.word(v);
        }
        key.finish()
    });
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
    let value = if subtract {
        value.wrapping_sub(target_delta)
    } else {
        value.wrapping_add(target_delta)
    };
    let value = if pcrel {
        value.wrapping_sub(self_delta)
    } else {
        value
    };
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
    let key = reuse.map(|_| {
        let mut key = Key::default();
        key.bytes(b"macho-partial-extern-v1");
        key.bytes(bytemuck::bytes_of(&source));
        key.word(symbol as u64);
        key.word(address as u64);
        key.finish()
    });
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
