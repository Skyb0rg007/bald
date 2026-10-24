//! Mutable bindings store provider provenance in their existing 32-byte wire row.
use bald_cache_codec::{Cursor, write_usize};
use bald_pe_incr_model::Resolved;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Binding {
    pub key: u128,
    tag: u64,
    value: u64,
}
const _: () = assert!(std::mem::size_of::<Binding>() == 32);
const _: () = assert!(std::mem::size_of::<Binding>() <= std::mem::size_of::<(u128, Resolved)>());
impl Binding {
    #[inline]
    pub fn new(key: u128, resolved: Resolved, weak: bool) -> Self {
        let (kind, value, section) = match resolved {
            Resolved::Defined { rva, out } => (0u64, rva, u64::from(out)),
            Resolved::Absolute(value) => (1, value, 0),
            Resolved::Address(value) => (2, value, 0),
            Resolved::Gone => (3, 0, 0),
        };
        Self {
            key,
            value,
            tag: kind | (u64::from(weak && kind != 3) << 4) | (section << 8),
        }
    }
    pub fn direct((key, value): (u128, Resolved)) -> Self {
        Self::new(key, value, false)
    }
    #[inline]
    pub fn is_weak(&self) -> bool {
        self.tag & 16 != 0
    }
    #[inline]
    pub fn resolved(&self) -> Resolved {
        match self.tag & 15 {
            0 => Resolved::Defined {
                rva: self.value,
                out: (self.tag >> 8) as u32,
            },
            1 => Resolved::Absolute(self.value),
            2 => Resolved::Address(self.value),
            _ => Resolved::Gone,
        }
    }
}
pub fn put_names(out: &mut Vec<u8>, names: &[Binding]) {
    write_usize(out, names.len());
    for name in names {
        out.extend_from_slice(&name.key.to_le_bytes());
        out.extend_from_slice(&name.tag.to_le_bytes());
        out.extend_from_slice(&name.value.to_le_bytes());
    }
}
#[inline(always)]
pub fn read_names(c: &mut Cursor<'_>) -> Option<Vec<Binding>> {
    let count = c.count(32)?;
    if count == 0 {
        return Some(Vec::new());
    }
    read_present(c, count)
}
#[inline]
fn read_binding(row: &[u8; 32]) -> Option<Binding> {
    let key = u128::from_le_bytes(row[..16].try_into().unwrap());
    let tag = u64::from_le_bytes(row[16..24].try_into().unwrap());
    let value = u64::from_le_bytes(row[24..].try_into().unwrap());
    let kind = tag & 15;
    if kind > 3
        || tag & 0xe0 != 0
        || (kind != 0 && tag >> 8 != 0)
        || (kind == 0 && tag >> 8 > u64::from(u32::MAX))
        || (kind == 3 && tag & 16 != 0)
    {
        return None;
    }
    Some(Binding { key, tag, value })
}
#[inline(never)]
fn read_present(c: &mut Cursor<'_>, count: usize) -> Option<Vec<Binding>> {
    if count <= 2 {
        let first = read_binding(c.take(32)?.try_into().ok()?)?;
        if count == 1 {
            return Some(Vec::from([first]));
        }
        let second = read_binding(c.take(32)?.try_into().ok()?)?;
        return (first.key < second.key).then(|| Vec::from([first, second]));
    }
    let mut names = Vec::with_capacity(count);
    // count() proves that every complete 32-byte row is available.
    let bytes = &c.remaining()[..count * 32];
    for (index, row) in bytes.as_chunks::<32>().0.iter().enumerate() {
        let Some(name) = read_binding(row) else {
            c.take((index + 1) * 32)?;
            return None;
        };
        if names
            .last()
            .is_some_and(|row: &Binding| row.key >= name.key)
        {
            c.take((index + 1) * 32)?;
            return None;
        }
        names.push(name);
    }
    c.take(count * 32)?;
    Some(names)
}
