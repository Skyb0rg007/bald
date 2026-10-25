//! Borrow immutable PE name records, including exact full-record owners.
pub mod dynamic;
use bald_cache_codec::{Cursor, write_usize};
use bald_pe_incr_model::Resolved;

#[derive(Clone, Debug)]
enum Bytes<'a> {
    Owned(Box<[u8]>),
    Borrowed(&'a [u8]),
}
#[derive(Clone, Debug)]
pub struct Names<'a>(Bytes<'a>);
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub key: u128,
    pub resolved: Resolved,
    pub owner: Option<u32>,
}
impl Default for Names<'_> {
    fn default() -> Self {
        Self(Bytes::Borrowed(&[]))
    }
}
impl Names<'static> {
    pub fn record(entries: impl ExactSizeIterator<Item = Entry>) -> Self {
        let mut rows = Vec::<[u8; 32]>::with_capacity(entries.len());
        for entry in entries {
            let mut row = [0; 32];
            row[..16].copy_from_slice(&entry.key.to_le_bytes());
            let (mut tag, value) = match entry.resolved {
                Resolved::Defined { rva, out } => (u64::from(out) << 8, rva),
                Resolved::Absolute(value) => (1, value),
                Resolved::Address(value) => (2, value),
                Resolved::Gone => (3, 0),
            };
            if tag & 255 == 0
                && let Some(owner) = entry.owner.filter(|&o| o < 0x00ff_ffff)
            {
                tag |= (u64::from(owner) + 1) << 40;
            }
            row[16..24].copy_from_slice(&tag.to_le_bytes());
            row[24..].copy_from_slice(&value.to_le_bytes());
            rows.push(row);
        }
        Self(Bytes::Owned(rows.into_flattened().into_boxed_slice()))
    }
}
impl From<Vec<(u128, Resolved)>> for Names<'static> {
    fn from(rows: Vec<(u128, Resolved)>) -> Self {
        Self::record(rows.into_iter().map(|(key, resolved)| Entry {
            key,
            resolved,
            owner: None,
        }))
    }
}
fn number(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}
fn key(row: &[u8]) -> u128 {
    u128::from_le_bytes(row[..16].try_into().unwrap())
}
fn entry(row: &[u8]) -> (u128, Resolved) {
    let tag = number(&row[16..24]);
    let value = number(&row[24..32]);
    let resolved = match tag & 3 {
        0 => Resolved::Defined {
            rva: value,
            out: (tag >> 8) as u32,
        },
        1 => Resolved::Absolute(value),
        2 => Resolved::Address(value),
        3 => Resolved::Gone,
        _ => unreachable!("validated PE name tag"),
    };
    (key(row), resolved)
}
impl<'a> Names<'a> {
    fn bytes(&self) -> &[u8] {
        match &self.0 {
            Bytes::Owned(b) => b,
            Bytes::Borrowed(b) => b,
        }
    }
    #[inline(always)]
    pub fn parse(c: &mut Cursor<'a>) -> Option<Self> {
        let count = c.count(32)?;
        let bytes = c.take(count.checked_mul(32)?)?;
        let mut previous = None;
        for row in bytes.as_chunks::<32>().0 {
            let tag = number(&row[16..24]);
            let current = key(row);
            if tag & 0xf8 != 0
                || tag & 3 != 0 && tag & !4 > 3
                || previous.is_some_and(|old| old >= current)
            {
                return None;
            }
            previous = Some(current);
        }
        Some(Self(Bytes::Borrowed(bytes)))
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        write_usize(out, self.len());
        out.extend_from_slice(self.bytes());
    }
    pub fn len(&self) -> usize {
        self.bytes().len() / 32
    }
    pub fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }
    pub fn iter(
        &self,
    ) -> impl ExactSizeIterator<Item = (u128, Resolved)> + DoubleEndedIterator + '_ {
        self.bytes()
            .as_chunks::<32>()
            .0
            .iter()
            .map(|row| entry(row))
    }
    pub fn get(&self, index: usize) -> Option<(u128, Resolved)> {
        Some(entry(self.bytes().as_chunks::<32>().0.get(index)?))
    }
    pub fn at(&self, index: usize) -> (u128, Resolved) {
        self.get(index).expect("PE name index in range")
    }
    pub fn search(&self, wanted: u128) -> Result<usize, usize> {
        self.bytes()
            .as_chunks::<32>()
            .0
            .binary_search_by_key(&wanted, |row| key(row))
    }
    pub fn owner(&self, index: usize) -> Option<u32> {
        let row = self.bytes().as_chunks::<32>().0.get(index)?;
        let tag = number(&row[16..24]);
        if tag & 3 != 0 {
            return None;
        }
        let owner = (tag >> 40) as u32;
        owner.checked_sub(1)
    }
    /// Exact cold namespace membership, independent of address/provider class.
    pub fn strong(&self, wanted: u128) -> bool {
        self.search(wanted)
            .is_ok_and(|at| self.bytes()[at * 32 + 16] & 4 != 0)
    }
    /// Test one dirty namespace key against its exact immutable cold owner.
    pub fn owns_strong(&self, wanted: u128, owner: u32) -> bool {
        self.search(wanted)
            .is_ok_and(|at| self.owner(at) == Some(owner) && self.bytes()[at * 32 + 16] & 4 != 0)
    }
    /// Mark real definitions from owners whose complete raw strong namespace
    /// has independently been proved to equal their owner-tagged Names rows.
    /// Borrowed rows are never changed; callers must use their generic proof.
    pub fn mark_owners_strong(&mut self, selected: impl Fn(u32) -> bool) -> bool {
        let Bytes::Owned(bytes) = &mut self.0 else {
            return self.is_empty();
        };
        for row in bytes.as_chunks_mut::<32>().0 {
            let tag = number(&row[16..24]);
            if tag & 3 == 0
                && let Some(owner) = ((tag >> 40) as u32).checked_sub(1)
                && selected(owner)
            {
                row[16] |= 4;
            }
        }
        true
    }
}

// Find the next sorted key without walking every skipped wire row. Dense
// subsets still check their next row once; exponential probes bound sparse
// gaps before binary search, so the work follows log(gap), not the table size.
#[inline]
fn advance(rows: &[[u8; 32]], at: usize, wanted: u128) -> usize {
    if at == rows.len() || key(&rows[at]) >= wanted {
        return at;
    }
    let rest = &rows[at..];
    let mut width = 1usize;
    while width < rest.len() && key(&rest[width]) < wanted {
        width = width.saturating_mul(2);
    }
    // The previous probe is strictly below wanted; the final probe, when
    // present, is at least wanted. Neither needs to be read again.
    let low = width / 2 + 1;
    let high = width.min(rest.len());
    at + low + rest[low..high].partition_point(|row| key(row) < wanted)
}

impl Names<'static> {
    /// Mark an already sorted, unique subset without another key directory.
    /// Validate the whole subset before changing any immutable wire row.
    #[inline(always)]
    pub fn mark_strong(&mut self, keys: impl Iterator<Item = u128> + Clone) -> bool {
        let mut probe = keys.clone();
        let Some(first) = probe.next() else {
            return true;
        };
        let Bytes::Owned(bytes) = &mut self.0 else {
            return false;
        };
        let rows = bytes.as_chunks_mut::<32>().0;
        // A singleton has no ordering or later membership to validate. Locate
        // it once and mark it only after the exact key check succeeds.
        if probe.next().is_none() {
            let at = advance(rows, 0, first);
            if at == rows.len() || key(&rows[at]) != first {
                return false;
            }
            rows[at][16] |= 4;
            return true;
        }
        // A bounded sparse subset benefits from skipping gaps. Dense and
        // unknown-size iterators retain the original sequential walk.
        if keys
            .size_hint()
            .1
            .is_some_and(|count| count < rows.len() / 64)
        {
            mark_subset::<true>(rows, keys)
        } else {
            mark_subset::<false>(rows, keys)
        }
    }
}

#[inline(always)]
fn mark_subset<const SPARSE: bool>(
    rows: &mut [[u8; 32]],
    keys: impl Iterator<Item = u128> + Clone,
) -> bool {
    let (mut at, mut previous) = (0usize, None);
    for wanted in keys.clone() {
        if previous.is_some_and(|old| old >= wanted) {
            return false;
        }
        if SPARSE {
            at = advance(rows, at, wanted);
        } else {
            while at < rows.len() && key(&rows[at]) < wanted {
                at += 1;
            }
        }
        if at == rows.len() || key(&rows[at]) != wanted {
            return false;
        }
        previous = Some(wanted);
        at += 1;
    }
    at = 0;
    for wanted in keys {
        if SPARSE {
            at = advance(rows, at, wanted);
        } else {
            while at < rows.len() && key(&rows[at]) < wanted {
                at += 1;
            }
        }
        rows[at][16] |= 4;
        at += 1;
    }
    true
}

/// Hidden section coordinates occupy a separate hash domain from COFF names.
pub fn private_key(owner: u32, section: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0x5045_5052_0000_0000 | u64::from(owner), section)
}
