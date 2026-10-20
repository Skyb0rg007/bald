use bald_cache_codec::{Cursor, write_usize};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rewrite {
    pub offset: u64,
    pub original: u32,
    pub applied: u32,
    pub stub: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub input: u32,
    pub offset: u64,
    pub address: u64,
    pub len: u64,
    pub capacity: u64,
    pub rewrites: Vec<Rewrite>,
}
pub fn encode_section(section: &Section) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(52 + section.rewrites.len() * 24);
    bytes.extend_from_slice(b"BA53SC03");
    bytes.extend_from_slice(&section.input.to_le_bytes());
    for value in [
        section.offset,
        section.address,
        section.len,
        section.capacity,
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    write_usize(&mut bytes, section.rewrites.len());
    for rewrite in &section.rewrites {
        bytes.extend_from_slice(&rewrite.offset.to_le_bytes());
        bytes.extend_from_slice(&rewrite.original.to_le_bytes());
        bytes.extend_from_slice(&rewrite.applied.to_le_bytes());
        bytes.extend_from_slice(&rewrite.stub.unwrap_or(u64::MAX).to_le_bytes());
    }
    bytes
}
pub fn decode_section(bytes: &[u8]) -> Option<Section> {
    let mut c = Cursor::new(bytes.strip_prefix(b"BA53SC03")?);
    let mut section = Section {
        input: u32::from_le_bytes(c.array()?),
        offset: u64::from_le_bytes(c.array()?),
        address: u64::from_le_bytes(c.array()?),
        len: u64::from_le_bytes(c.array()?),
        capacity: u64::from_le_bytes(c.array()?),
        rewrites: Vec::new(),
    };
    if section.len > section.capacity || section.offset.checked_add(section.capacity).is_none() {
        return None;
    }
    section.rewrites = c.list(24, |c| {
        let offset = u64::from_le_bytes(c.array()?);
        let original = u32::from_le_bytes(c.array()?);
        let applied = u32::from_le_bytes(c.array()?);
        let stub = u64::from_le_bytes(c.array()?);
        if offset < section.offset
            || offset.checked_add(4)? > section.offset.checked_add(section.len)?
        {
            return None;
        }
        Some(Rewrite {
            offset,
            original,
            applied,
            stub: (stub != u64::MAX).then_some(stub),
        })
    })?;
    c.is_done().then_some(section)
}
pub fn stub_key(offset: u64) -> u128 {
    (1u128 << 64) | u128::from(offset)
}
pub fn stub_value(owner: u64, site: u64) -> Vec<u8> {
    [owner.to_le_bytes(), site.to_le_bytes()].concat()
}
pub fn decode_stub(bytes: &[u8]) -> Option<(u64, u64)> {
    let [a, b] = bytes.as_chunks::<8>().0 else {
        return None;
    };
    (bytes.len() == 16).then_some((u64::from_le_bytes(*a), u64::from_le_bytes(*b)))
}

/// Complete erratum component in a shared code-transformation root.
pub const COVERAGE_KEY: u128 = 2u128 << 64;
pub const COVERAGE: &[u8; 8] = b"BA53CMP1";
