//! Exact auto-import provenance: a source spelling derives from a named base,
//! which the full auto-import resolver selected before propagation to aliases.
use crate::{number, word};
const ROW: usize = 56;
const INDEX: usize = 20;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alias {
    pub source: u128,
    pub base: u128,
    pub import: u128,
    /// False while a real source definition overrides this generated binding.
    pub owned: bool,
    /// An explicit declaration or root keeps the auto-import active without sites.
    pub pinned: bool,
}
#[derive(Clone, Copy)]
pub struct View<'a> {
    rows: &'a [u8],
    bases: &'a [u8],
}
fn key(bytes: &[u8]) -> u128 {
    u128::from_le_bytes(bytes[..16].try_into().unwrap())
}
fn read(row: &[u8]) -> Alias {
    Alias {
        source: key(row),
        base: key(&row[16..]),
        import: key(&row[32..]),
        owned: row[48] & 1 != 0,
        pinned: row[48] & 2 != 0,
    }
}
impl<'a> View<'a> {
    pub(crate) fn encoded_len(self) -> usize {
        self.rows.len() + self.bases.len()
    }
    pub(crate) fn parse(bytes: &'a [u8], start: usize, count: usize) -> Option<(Self, usize)> {
        let middle = start.checked_add(count.checked_mul(ROW)?)?;
        let end = middle.checked_add(count.checked_mul(INDEX)?)?;
        let view = Self {
            rows: bytes.get(start..middle)?,
            bases: bytes.get(middle..end)?,
        };
        let mut previous = None;
        for row in view.rows.as_chunks::<ROW>().0 {
            let alias = read(row);
            if number(row, 48)? > 3 || previous.is_some_and(|old| old >= alias.source) {
                return None;
            }
            let base = view.get(alias.base)?;
            if base.source != base.base || base.import != alias.import {
                return None;
            }
            previous = Some(alias.source);
        }
        let mut previous = None;
        for row in view.bases.as_chunks::<INDEX>().0 {
            let base = key(row);
            let index = word(row, 16)? as usize;
            if index >= count || previous.is_some_and(|old| old >= (base, index)) {
                return None;
            }
            if read(&view.rows[index * ROW..(index + 1) * ROW]).base != base {
                return None;
            }
            previous = Some((base, index));
        }
        Some((view, end))
    }
    pub fn get(self, source: u128) -> Option<Alias> {
        let rows = self.rows.as_chunks::<ROW>().0;
        let index = rows.binary_search_by_key(&source, |row| key(row)).ok()?;
        Some(read(&rows[index]))
    }
    pub fn rows(self) -> impl ExactSizeIterator<Item = Alias> + 'a {
        self.rows.as_chunks::<ROW>().0.iter().map(|row| read(row))
    }
    /// Exact generated dependents of a changed base, without scanning other
    /// aliases or decoding any runtime source-owner payload.
    pub fn for_base(self, base: u128) -> impl Iterator<Item = Alias> + 'a {
        let rows = self.bases.as_chunks::<INDEX>().0;
        let start = rows.partition_point(|row| key(row) < base);
        rows[start..]
            .iter()
            .take_while(move |row| key(*row) == base)
            .map(move |row| {
                let index = word(row, 16).unwrap() as usize;
                read(&self.rows[index * ROW..(index + 1) * ROW])
            })
    }
}
pub(crate) fn encode(aliases: &[Alias]) -> Option<Vec<u8>> {
    let mut aliases = aliases.to_vec();
    aliases.sort_unstable_by_key(|alias| alias.source);
    if aliases
        .windows(2)
        .any(|pair| pair[0].source == pair[1].source)
    {
        return None;
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(aliases.len().checked_mul(ROW + INDEX)?)
        .ok()?;
    for alias in &aliases {
        for key in [alias.source, alias.base, alias.import] {
            bytes.extend_from_slice(&key.to_le_bytes());
        }
        bytes.extend_from_slice(
            &(u64::from(alias.owned) | (u64::from(alias.pinned) << 1)).to_le_bytes(),
        );
    }
    let mut bases = aliases
        .iter()
        .enumerate()
        .map(|(i, alias)| Some((alias.base, u32::try_from(i).ok()?)))
        .collect::<Option<Vec<_>>>()?;
    bases.sort_unstable();
    for (base, index) in bases {
        bytes.extend_from_slice(&base.to_le_bytes());
        bytes.extend_from_slice(&index.to_le_bytes());
    }
    View::parse(&bytes, 0, aliases.len())?;
    Some(bytes)
}
