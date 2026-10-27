//! Exact external-root actions, independent of ordinary object users.
use bald_cache_codec::{Cursor, write_usize};
use std::collections::{BTreeMap, BTreeSet};
pub mod order;
mod owners;
mod seeds;
mod updates;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Unknown,
    Selection,
    /// An unresolved fallback declaration carries no selected address user.
    Conditional,
    Required,
    Entry,
    Export(u32),
    Pointer(u32),
    Alias(u128),
    PrivateSection {
        owner: u32,
        section: u128,
    },
    BoundarySource {
        owner: u32,
        section: u128,
        symbol: Option<u32>,
    },
    Topology {
        owner: u32,
        output: u16,
        alignment: u32,
        shape: u128,
    },
    TopologyOutput {
        output: u32,
        alignment: u32,
    },
    SectionBoundary {
        owner: u32,
        section: u128,
        symbol: Option<u32>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub key: u128,
    pub action: Action,
}
#[derive(Clone, Debug)]
enum Bytes<'a> {
    Owned(Box<[u8]>),
    Borrowed(&'a [u8]),
}
#[derive(Clone, Debug)]
pub struct Roots<'a> {
    pub selection_order: Option<Box<order::Order>>,
    /// Transient authenticated numeric uses for managed weak bindings. Archive
    /// declarations retain their separate selection dependencies. Never encoded.
    pub numeric_users: Option<Box<BTreeMap<u128, Vec<u32>>>>,
    rows: Bytes<'a>,
    aliases: Bytes<'a>,
    private: Bytes<'a>,
    sources: Bytes<'a>,
    suppressed: BTreeSet<u128>,
    boundaries: BTreeMap<u128, (u32, u32)>,
    private_sizes: BTreeMap<u128, u32>,
    initial_boundaries: Bytes<'a>,
    initial_sizes: Bytes<'a>,
}
impl Bytes<'_> {
    fn slice(&self) -> &[u8] {
        match self {
            Self::Owned(b) => b,
            Self::Borrowed(b) => b,
        }
    }
}
impl Default for Roots<'_> {
    fn default() -> Self {
        Self {
            rows: Bytes::Borrowed(&[]),
            aliases: Bytes::Borrowed(&[]),
            private: Bytes::Borrowed(&[]),
            sources: Bytes::Borrowed(&[]),
            suppressed: BTreeSet::new(),
            numeric_users: None,
            selection_order: None,
            boundaries: BTreeMap::new(),
            private_sizes: BTreeMap::new(),
            initial_boundaries: Bytes::Borrowed(&[]),
            initial_sizes: Bytes::Borrowed(&[]),
        }
    }
}
fn key(row: &[u8]) -> u128 {
    u128::from_le_bytes(row[..16].try_into().unwrap())
}
fn index(row: &[u8]) -> u32 {
    u32::from_le_bytes(row[16..20].try_into().unwrap())
}
fn root(row: &[u8]) -> Root {
    let value = u128::from_le_bytes(row[24..40].try_into().unwrap());
    Root {
        key: key(row),
        action: match row[16] {
            0 => Action::Unknown,
            1 => Action::Selection,
            12 => Action::Conditional,
            2 => Action::Entry,
            3 => Action::Export(value as u32),
            4 => Action::Pointer(value as u32),
            5 => Action::Alias(value),
            6 => Action::Required,
            7 => Action::PrivateSection {
                owner: owners::owner(row),
                section: value,
            },
            10 => Action::Topology {
                owner: owners::owner(row),
                output: u16::from_le_bytes(row[21..23].try_into().unwrap()),
                alignment: 1u32 << row[23],
                shape: value,
            },
            11 => Action::TopologyOutput {
                output: value as u32,
                alignment: (value >> 32) as u32,
            },
            9 => Action::SectionBoundary {
                owner: owners::owner(row),
                section: value,
                symbol: owners::symbol(row),
            },
            8 => Action::BoundarySource {
                owner: owners::owner(row),
                section: value,
                symbol: owners::symbol(row),
            },
            _ => unreachable!("validated PE root action"),
        },
    }
}
impl Roots<'static> {
    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn record(roots: impl Iterator<Item = Root>) -> Self {
        let mut rows: Vec<[u8; 40]> = roots
            .map(|r| {
                let (tag, value) = match r.action {
                    Action::Unknown => (0, 0),
                    Action::Selection => (1, 0),
                    Action::Conditional => (12, 0),
                    Action::Required => (6, 0),
                    Action::Entry => (2, 0),
                    Action::Export(rva) => (3, u128::from(rva)),
                    Action::Pointer(rva) => (4, u128::from(rva)),
                    Action::Alias(target) => (5, target),
                    Action::PrivateSection { section, .. } => (7, section),
                    Action::Topology { shape, .. } => (10, shape),
                    Action::TopologyOutput { output, alignment } => {
                        (11, u128::from(output) | (u128::from(alignment) << 32))
                    }
                    Action::BoundarySource { section, .. } => (8, section),
                    Action::SectionBoundary { section, .. } => (9, section),
                };
                let mut row = [0; 40];
                row[..16].copy_from_slice(&r.key.to_le_bytes());
                row[16] = tag;
                row[24..].copy_from_slice(&value.to_le_bytes());
                match r.action {
                    Action::PrivateSection { owner, .. }
                    | Action::BoundarySource { owner, .. }
                    | Action::SectionBoundary { owner, .. }
                    | Action::Topology { owner, .. } => {
                        row[17..21].copy_from_slice(&owner.to_le_bytes())
                    }
                    _ => {}
                }
                if let Action::BoundarySource { symbol, .. }
                | Action::SectionBoundary { symbol, .. } = r.action
                    && let Some(index) = symbol.filter(|&i| i < 0xffffff)
                {
                    row[21..24].copy_from_slice(&(index + 1).to_le_bytes()[..3]);
                }
                if let Action::Topology {
                    output, alignment, ..
                } = r.action
                {
                    assert!(alignment.is_power_of_two());
                    row[21..23].copy_from_slice(&output.to_le_bytes());
                    row[23] = alignment.trailing_zeros() as u8;
                }
                row
            })
            .collect();
        rows.sort_unstable_by(|a, b| key(a).cmp(&key(b)).then_with(|| a[16..].cmp(&b[16..])));
        rows.dedup();
        let mut aliases: Vec<[u8; 20]> = rows
            .iter()
            .enumerate()
            .filter_map(|(i, row)| {
                if row[16] != 5 {
                    return None;
                }
                let mut entry = [0; 20];
                entry[..16].copy_from_slice(&row[24..40]);
                entry[16..].copy_from_slice(
                    &u32::try_from(i)
                        .expect("PE root index fits u32")
                        .to_le_bytes(),
                );
                Some(entry)
            })
            .collect();
        aliases.sort_unstable_by_key(|row| (key(row), index(row)));
        let private = owners::record(&rows, 7);
        let sources = owners::record(&rows, 8);
        let initial_boundaries = seeds::zeros(&rows, 24, |tag| matches!(tag, 8 | 9));
        let initial_sizes = seeds::zeros(&rows, 20, |tag| tag == 7);
        Self {
            initial_boundaries: Bytes::Owned(initial_boundaries),
            initial_sizes: Bytes::Owned(initial_sizes),
            private_sizes: BTreeMap::new(),
            private: Bytes::Owned(private),
            sources: Bytes::Owned(sources),
            suppressed: BTreeSet::new(),
            numeric_users: None,
            selection_order: None,
            boundaries: BTreeMap::new(),
            rows: Bytes::Owned(rows.into_iter().flatten().collect()),
            aliases: Bytes::Owned(aliases.into_iter().flatten().collect()),
        }
    }
}
impl<'a> Roots<'a> {
    fn bytes(&self) -> &[u8] {
        match &self.rows {
            Bytes::Owned(b) => b,
            Bytes::Borrowed(b) => b,
        }
    }
    fn aliases(&self) -> &[u8] {
        match &self.aliases {
            Bytes::Owned(b) => b,
            Bytes::Borrowed(b) => b,
        }
    }
    pub fn parse(c: &mut Cursor<'a>) -> Option<Self> {
        let count = c.count(40)?;
        let bytes = c.take(count.checked_mul(40)?)?;
        let mut previous = None;
        let mut counts = [0usize; 13];
        let mut alias_count = 0;
        let mut alias_source = None;
        for row in bytes.as_chunks::<40>().0 {
            let value = u128::from_le_bytes(row[24..40].try_into().unwrap());
            if ((row[16] < 7 || row[16] == 12) && row[17..24] != [0; 7])
                || (row[16] == 7 && row[21..24] != [0; 3])
                || row[16] > 12
                || row[16] == 10 && row[23] >= 32
                || row[16] == 11
                    && (row[17..24] != [0; 7]
                        || value >> 64 != 0
                        || !((value >> 32) as u32).is_power_of_two())
                || (row[16] < 3 || row[16] == 6 || row[16] == 12) && value != 0
                || matches!(row[16], 3 | 4) && value > u128::from(u32::MAX)
            {
                return None;
            }
            counts[row[16] as usize] += 1;
            if row[16] == 5 {
                alias_count += 1;
                if alias_source == Some(key(row)) {
                    return None;
                }
                alias_source = Some(key(row));
            }
            let current = (key(row), &row[16..]);
            if previous.is_some_and(|old| old >= current) {
                return None;
            }
            previous = Some(current);
        }
        let count = if alias_count == 0 { 0 } else { c.count(20)? };
        if count != alias_count {
            return None;
        }
        let aliases = c.take(count.checked_mul(20)?)?;
        let mut previous = None;
        for row in aliases.as_chunks::<20>().0 {
            let i = index(row) as usize;
            let source = bytes.as_chunks::<40>().0.get(i)?;
            let current = (key(row), i);
            if source[16] != 5
                || source[24..40] != row[..16]
                || previous.is_some_and(|old| old >= current)
            {
                return None;
            }
            previous = Some(current);
        }
        let private = owners::parse(c, bytes, 7, counts[7])?;
        let sources = owners::parse(c, bytes, 8, counts[8] + counts[9] + counts[10])?;
        let initial_boundaries = seeds::parse(c, bytes, 24, counts[8] + counts[9], |tag| {
            matches!(tag, 8 | 9)
        })?;
        let initial_sizes = seeds::parse(c, bytes, 20, counts[7], |tag| tag == 7)?;
        Some(Self {
            initial_boundaries: Bytes::Borrowed(initial_boundaries),
            initial_sizes: Bytes::Borrowed(initial_sizes),
            private: Bytes::Borrowed(private),
            sources: Bytes::Borrowed(sources),
            suppressed: BTreeSet::new(),
            numeric_users: None,
            selection_order: None,
            boundaries: BTreeMap::new(),
            private_sizes: BTreeMap::new(),
            rows: Bytes::Borrowed(bytes),
            aliases: Bytes::Borrowed(aliases),
        })
    }
    pub fn is_empty(&self) -> bool {
        self.bytes().is_empty() && self.selection_order.is_none()
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        write_usize(out, self.bytes().len() / 40);
        out.extend_from_slice(self.bytes());
        if self.has_aliases() {
            write_usize(out, self.aliases().len() / 20);
            out.extend_from_slice(self.aliases());
        }
        for directory in [&self.private, &self.sources] {
            let bytes = directory.slice();
            if !bytes.is_empty() {
                write_usize(out, bytes.len() / 8);
                out.extend_from_slice(bytes);
            }
        }
        for (seed, width) in [(&self.initial_boundaries, 24), (&self.initial_sizes, 20)] {
            if !seed.slice().is_empty() {
                write_usize(out, seed.slice().len() / width);
                out.extend_from_slice(seed.slice());
            }
        }
        if let Some(order) = &self.selection_order {
            order.write(out);
        }
    }
    #[inline]
    pub fn has_aliases(&self) -> bool {
        !self.aliases().is_empty()
    }
    pub fn aliases_for(&self, wanted: u128) -> impl Iterator<Item = Root> + '_ {
        let rows = self.aliases().as_chunks::<20>().0;
        let start = rows.partition_point(|row| key(row) < wanted);
        rows[start..]
            .iter()
            .take_while(move |row| key(*row) == wanted)
            .map(move |row| root(&self.bytes().as_chunks::<40>().0[index(row) as usize]))
            .filter(|root| !self.suppressed.contains(&root.key))
    }
    pub fn all(&self) -> impl Iterator<Item = Root> + '_ {
        self.bytes().as_chunks::<40>().0.iter().map(|row| root(row))
    }
    pub fn for_key(&self, wanted: u128) -> impl Iterator<Item = Root> + '_ {
        let rows = self.bytes().as_chunks::<40>().0;
        let start = rows.partition_point(|r| key(r) < wanted);
        rows[start..]
            .iter()
            .take_while(move |r| key(*r) == wanted)
            .map(|r| root(r))
    }
    pub fn owned_boundary(&self, key: u128) -> bool {
        self.for_key(key)
            .any(|r| matches!(r.action, Action::SectionBoundary { .. }))
    }
    /// A concrete address cell can keep using an existing short entry thunk.
    #[inline]
    pub fn address_cell(&self, wanted: u128) -> bool {
        let rows = self.bytes().as_chunks::<40>().0;
        let start = rows.partition_point(|row| key(row) < wanted);
        rows[start..]
            .iter()
            .take_while(|row| key(*row) == wanted)
            .any(|row| matches!(row[16], 2..=4))
    }
    /// Image fields and required names need replay only if their value changes.
    #[inline(always)]
    pub fn value_cell(&self, wanted: u128) -> bool {
        let rows = self.bytes().as_chunks::<40>().0;
        let start = rows.partition_point(|row| key(row) < wanted);
        rows[start..]
            .iter()
            .take_while(|row| key(*row) == wanted)
            .any(|row| matches!(row[16], 2..=4 | 6))
    }
    pub fn covered(&self, key: u128) -> bool {
        let mut rows = self.for_key(key);
        rows.next().is_some_and(|r| r.action != Action::Unknown)
            && rows.all(|r| r.action != Action::Unknown)
    }
}
