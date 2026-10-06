//! What a re-placing patch records about an input archive that holds hot
//! members: its symbol index by member, so a patch can tell index changes
//! its own changed members make from ones that could select differently.
use crate::state::name_key;

/// A member's key in a recorded index: a hash of its stable name.
pub fn member_key(name: &str) -> u64 {
    twox_hash::XxHash3_128::oneshot(name.as_bytes()) as u64
}

/// An archive's imports-and-bitcode digest and sorted symbol index.
pub type Selection = ([u8; 16], Vec<(u128, u64)>);

/// What a link reads from members it has no object for (import records
/// and bitcode), and the symbol index as (name key, member key), sorted.
/// Members sharing a name have no key and make the index unusable.
pub fn selection(data: &[u8]) -> Option<Selection> {
    let archive = bald_coff_archive::Archive::parse(data).ok()?;
    if archive.index.is_empty() {
        return None;
    }
    let mut rest = Vec::new();
    for (_, member) in &archive.members {
        let body = match member {
            bald_coff_archive::Member::Import(body) => body,
            bald_coff_archive::Member::Coff(body)
                if body.starts_with(b"BC\xC0\xDE")
                    || body.starts_with(&[0xDE, 0xC0, 0x17, 0x0B]) =>
            {
                body
            }
            bald_coff_archive::Member::Thin(_) => return None,
            _ => continue,
        };
        rest.extend_from_slice(&(body.len() as u64).to_le_bytes());
        rest.extend_from_slice(body);
    }
    let mut index = Vec::with_capacity(archive.index.len());
    for &(symbol, offset) in &archive.index {
        let at = archive
            .members
            .binary_search_by_key(&offset, |(offset, _)| *offset)
            .ok()?;
        let name = archive.names.get(at)?;
        if name.is_empty() {
            return None;
        }
        index.push((name_key(symbol), member_key(name)));
    }
    index.sort_unstable();
    Some((twox_hash::XxHash3_128::oneshot(&rest).to_le_bytes(), index))
}
