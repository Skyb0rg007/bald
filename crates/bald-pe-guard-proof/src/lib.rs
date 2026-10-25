//! Immutable, borrowed CFG contributor proofs. Decode only a changed owner's
//! rows or the target-count blocks touched by that owner's delta.
use bald_binary_read::read_u32_le;
use bald_cache_codec::{Cursor, write_blob};
use std::sync::Arc;

const MAGIC: &[u8; 8] = b"BPGUARD1";
const OWNER: usize = 32;
const BLOCK: usize = 128;

#[derive(Clone, Debug)]
pub enum Bytes<'a> {
    Shared(Arc<[u8]>),
    Borrowed(&'a [u8]),
}
impl PartialEq for Bytes<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}
impl Eq for Bytes<'_> {}
impl Bytes<'_> {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Shared(b) => b,
            Self::Borrowed(b) => b,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rows<'a> {
    pub count: u32,
    pub hash: [u8; 16],
    pub data: Bytes<'a>,
}
impl Rows<'static> {
    pub fn new(mut values: Vec<u32>) -> Self {
        values.sort_unstable();
        Self::sorted(&values)
    }
    pub fn sorted(values: &[u32]) -> Self {
        debug_assert!(values.is_sorted());
        if values.is_empty() {
            return Self::empty();
        }
        // A contiguous run uses one byte per delta; its first RVA can
        // require four additional bytes. Avoid growing at the final row.
        let mut bytes = Vec::with_capacity(values.len() + 4);
        append_values(&mut bytes, values);
        Self {
            count: u32::try_from(values.len()).expect("PE table fits u32"),
            hash: hash(&bytes),
            data: Bytes::Shared(bytes.into()),
        }
    }
}
impl Rows<'_> {
    pub fn empty() -> Self {
        Self {
            count: 0,
            hash: hash(&[]),
            data: Bytes::Borrowed(&[]),
        }
    }
    pub fn same(&self, other: &Rows<'_>) -> bool {
        self.count == other.count && self.hash == other.hash
    }
    pub fn values(&self) -> Option<Vec<u32>> {
        let bytes = self.data.bytes();
        if hash(bytes) != self.hash || self.count as usize > bytes.len() {
            return None;
        }
        let mut rest = bytes;
        let mut values = Vec::with_capacity(self.count as usize);
        let mut last = 0u32;
        for _ in 0..self.count {
            last = last.checked_add(num(&mut rest)?)?;
            values.push(last);
        }
        rest.is_empty().then_some(values)
    }
}
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}
fn append_values(out: &mut Vec<u8>, values: &[u32]) {
    let mut last = 0;
    for &value in values {
        put(out, value - last);
        last = value;
    }
}
fn put(out: &mut Vec<u8>, mut value: u32) {
    while value >= 128 {
        out.push((value as u8) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}
fn num(rest: &mut &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for shift in (0..35).step_by(7) {
        let (&byte, tail) = rest.split_first()?;
        *rest = tail;
        if shift == 28 && byte > 15 {
            return None;
        }
        value |= u32::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Some(value);
        }
    }
    None
}

/// A single input owner can reuse the generator's existing sorted counts.
/// Remove the independently sorted roots by a linear multiset difference.
fn without_roots(counts: &[(u32, u32)], roots: &[u32], capacity: usize) -> Vec<u32> {
    let mut values = Vec::with_capacity(capacity);
    let mut at = 0;
    for &(rva, count) in counts {
        let start = at;
        while roots.get(at) == Some(&rva) {
            at += 1;
        }
        let remaining = count
            .checked_sub((at - start) as u32)
            .expect("root count is bounded by targets");
        values.extend(std::iter::repeat_n(rva, remaining as usize));
    }
    assert_eq!(at, roots.len());
    assert_eq!(values.len(), capacity);
    values
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof<'a>(Bytes<'a>);
impl Default for Proof<'_> {
    fn default() -> Self {
        Self(Bytes::Borrowed(&[]))
    }
}
impl Proof<'static> {
    /// Owners are already ordered by the full link's metadata traversal.
    /// Counts come from its existing sorted, pre-deduplication target pass.
    pub fn record(owners: [&[(u32, u32)]; 5], counts: [&[(u32, u32)]; 5]) -> Self {
        let tables: [Vec<u8>; 5] = std::array::from_fn(|kind| {
            assert!(owners[kind].windows(2).all(|w| w[0].0 <= w[1].0));
            assert!(counts[kind].windows(2).all(|w| w[0].0 < w[1].0));
            let mut owner_dir = Vec::new();
            let mut owner_data = Vec::with_capacity(if owners[kind].is_empty() {
                0
            } else {
                owners[kind].len() + 4
            });
            let mut at = 0;
            let mut roots = None;
            while at < owners[kind].len() {
                let owner = owners[kind][at].0;
                let end = at + owners[kind][at..].partition_point(|row| row.0 == owner);
                let values = if at == 0 && end == owners[kind].len() {
                    without_roots(counts[kind], &[], end)
                } else if at == 0 && owners[kind][end].0 == u32::MAX {
                    let mut named: Vec<u32> = owners[kind][end..].iter().map(|row| row.1).collect();
                    named.sort_unstable();
                    let values = without_roots(counts[kind], &named, end);
                    roots = Some(named);
                    values
                } else if let Some(named) = roots.take() {
                    named
                } else {
                    let mut values: Vec<u32> =
                        owners[kind][at..end].iter().map(|row| row.1).collect();
                    values.sort_unstable();
                    values
                };
                let start = owner_data.len();
                append_values(&mut owner_data, &values);
                let count = u32::try_from(values.len()).expect("PE table fits u32");
                drop(values);
                owner_dir.extend_from_slice(&owner.to_le_bytes());
                owner_dir.extend_from_slice(&hash(&owner_data[start..]));
                owner_dir.extend_from_slice(&count.to_le_bytes());
                owner_dir.extend_from_slice(
                    &u32::try_from(start)
                        .expect("PE owner proof fits u32")
                        .to_le_bytes(),
                );
                owner_dir.extend_from_slice(
                    &u32::try_from(owner_data.len() - start)
                        .expect("PE owner proof fits u32")
                        .to_le_bytes(),
                );
                at = end;
            }
            let blocks = counts[kind].len().div_ceil(BLOCK);
            let mut block_dir = Vec::with_capacity(blocks * 8);
            let mut data = Vec::with_capacity(counts[kind].len() - blocks);
            let mut duplicates = Vec::new();
            for (index, &(rva, count)) in counts[kind].iter().enumerate() {
                assert!(count > 0);
                if index % BLOCK == 0 {
                    block_dir.extend_from_slice(&rva.to_le_bytes());
                    block_dir.extend_from_slice(
                        &u32::try_from(data.len())
                            .expect("PE target proof fits u32")
                            .to_le_bytes(),
                    );
                } else {
                    put(&mut data, rva - counts[kind][index - 1].0);
                }
                if count > 1 {
                    duplicates.extend_from_slice(&rva.to_le_bytes());
                    duplicates.extend_from_slice(&count.to_le_bytes());
                }
            }
            let mut table = Vec::with_capacity(
                48 + owner_dir.len()
                    + block_dir.len()
                    + duplicates.len()
                    + data.len()
                    + owner_data.len(),
            );
            table.extend_from_slice(&(owner_dir.len() as u32 / OWNER as u32).to_le_bytes());
            table.extend_from_slice(
                &u32::try_from(counts[kind].len())
                    .expect("PE target count fits u32")
                    .to_le_bytes(),
            );
            for piece in [&owner_dir, &block_dir, &duplicates, &data, &owner_data] {
                write_blob(&mut table, piece);
            }
            table
        });
        let mut bytes =
            Vec::with_capacity(8 + tables.iter().map(|table| 8 + table.len()).sum::<usize>());
        bytes.extend_from_slice(MAGIC);
        for table in tables {
            write_blob(&mut bytes, &table);
        }
        Self(Bytes::Shared(bytes.into()))
    }
}
impl<'a> Proof<'a> {
    pub fn borrowed(bytes: &'a [u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        if bytes.get(..8)? != MAGIC {
            return None;
        }
        let mut c = Cursor::new(&bytes[8..]);
        for _ in 0..5 {
            Table::parse(c.blob()?)?;
        }
        c.is_done().then_some(Self(Bytes::Borrowed(bytes)))
    }
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }
    pub fn table(&self, kind: usize) -> Option<Table<'_>> {
        if kind >= 5 {
            return None;
        }
        if self.bytes().is_empty() {
            return Some(Table::empty());
        }
        let mut c = Cursor::new(self.bytes().get(8..)?);
        for i in 0..5 {
            let bytes = c.blob()?;
            if i == kind {
                return Table::parse(bytes);
            }
        }
        None
    }
}

pub struct Table<'a> {
    owners: &'a [u8],
    blocks: &'a [u8],
    duplicates: &'a [u8],
    data: &'a [u8],
    owner_data: &'a [u8],
    owner_count: usize,
    count: usize,
}
impl<'a> Table<'a> {
    fn empty() -> Self {
        Self {
            owners: &[],
            blocks: &[],
            duplicates: &[],
            data: &[],
            owner_data: &[],
            owner_count: 0,
            count: 0,
        }
    }
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let mut c = Cursor::new(bytes);
        let owner_count = u32::from_le_bytes(c.array()?) as usize;
        let count = u32::from_le_bytes(c.array()?) as usize;
        let owners = c.blob()?;
        let blocks = c.blob()?;
        let duplicates = c.blob()?;
        let data = c.blob()?;
        let owner_data = c.blob()?;
        if !c.is_done()
            || owners.len() != owner_count.checked_mul(OWNER)?
            || blocks.len() != count.div_ceil(BLOCK).checked_mul(8)?
            || !duplicates.len().is_multiple_of(8)
        {
            return None;
        }
        Some(Self {
            owners,
            blocks,
            duplicates,
            data,
            owner_data,
            owner_count,
            count,
        })
    }
    pub fn owner(&self, owner: u32) -> Option<Rows<'a>> {
        let at = search(self.owners, OWNER, self.owner_count, owner)?;
        if at == self.owner_count || read_u32_le(self.owners, at * OWNER)? != owner {
            return Some(Rows::empty());
        }
        let at = at * OWNER;
        let count = read_u32_le(self.owners, at + 20)?;
        let start = read_u32_le(self.owners, at + 24)? as usize;
        let len = read_u32_le(self.owners, at + 28)? as usize;
        Some(Rows {
            count,
            hash: self.owners.get(at + 4..at + 20)?.try_into().ok()?,
            data: Bytes::Borrowed(self.owner_data.get(start..start.checked_add(len)?)?),
        })
    }
    fn block(&self, block: usize) -> Option<Vec<u32>> {
        let start = read_u32_le(self.blocks, block.checked_mul(8)?.checked_add(4)?)? as usize;
        let end = if (block + 1) * 8 < self.blocks.len() {
            read_u32_le(self.blocks, (block + 1) * 8 + 4)? as usize
        } else {
            self.data.len()
        };
        let mut rest = self.data.get(start..end)?;
        let mut last = read_u32_le(self.blocks, block * 8)?;
        let count = self
            .count
            .checked_sub(block.checked_mul(BLOCK)?)?
            .min(BLOCK);
        let mut values = vec![last];
        for _ in 1..count {
            let delta = num(&mut rest)?;
            if delta == 0 {
                return None;
            }
            last = last.checked_add(delta)?;
            values.push(last);
        }
        if !rest.is_empty() {
            return None;
        }
        if (block + 1) * 8 < self.blocks.len() && last >= read_u32_le(self.blocks, (block + 1) * 8)?
        {
            return None;
        }
        Some(values)
    }
    /// Sorted queries decode each touched target block once.
    pub fn counts(&self, wanted: &[u32]) -> Option<Vec<u32>> {
        if wanted.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        let mut result = Vec::with_capacity(wanted.len());
        let mut cached: Option<(usize, Vec<u32>)> = None;
        for &rva in wanted {
            let upper = upper(self.blocks, 8, self.count.div_ceil(BLOCK), rva)?;
            if upper == 0 {
                result.push(0);
                continue;
            }
            let block = upper - 1;
            if cached.as_ref().is_none_or(|(old, _)| *old != block) {
                cached = Some((block, self.block(block)?));
            }
            if cached.as_ref()?.1.binary_search(&rva).is_err() {
                result.push(0);
                continue;
            }
            let at = search(self.duplicates, 8, self.duplicates.len() / 8, rva)?;
            let count =
                if at < self.duplicates.len() / 8 && read_u32_le(self.duplicates, at * 8)? == rva {
                    let count = read_u32_le(self.duplicates, at * 8 + 4)?;
                    if count <= 1 {
                        return None;
                    }
                    count
                } else {
                    1
                };
            result.push(count);
        }
        Some(result)
    }
}
fn search(bytes: &[u8], width: usize, count: usize, key: u32) -> Option<usize> {
    let (mut low, mut high) = (0, count);
    while low < high {
        let mid = low + (high - low) / 2;
        if read_u32_le(bytes, mid.checked_mul(width)?)? < key {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Some(low)
}
fn upper(bytes: &[u8], width: usize, count: usize, key: u32) -> Option<usize> {
    let (mut low, mut high) = (0, count);
    while low < high {
        let mid = low + (high - low) / 2;
        if read_u32_le(bytes, mid.checked_mul(width)?)? <= key {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Some(low)
}
