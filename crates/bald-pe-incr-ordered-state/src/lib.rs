//! Immutable, lazily read source/placement blueprints for ordered PE groups.
use bald_cache_codec::{Cursor, write_blob, write_usize};
use std::sync::Arc;

pub const TLS: usize = 0;
pub const CALLBACKS: usize = 1;
const MAGIC: &[u8; 8] = b"BPEORDRD";

pub fn group(name: &[u8]) -> Option<usize> {
    if name == b".tls" || name.starts_with(b".tls$") {
        Some(TLS)
    } else if name.starts_with(b".CRT$X") {
        // Reflow the complete CRT table, including its begin/end sentinels.
        Some(CALLBACKS)
    } else if name.contains(&b'$') {
        Some(CALLBACKS)
    } else {
        None
    }
}

/// A complete table namespace, independent of its subsection suffix.
pub fn namespace(name: &[u8]) -> &[u8] {
    name.iter().rposition(|&b| b == b'$').map_or(name, |at| &name[..at])
}
pub fn tracked_group(name: &[u8], registries: &[Vec<u8>]) -> Option<usize> {
    let id = group(name)?;
    (id == TLS
        || name.starts_with(b".CRT$X")
        || registries.binary_search_by(|n| n.as_slice().cmp(namespace(name))).is_ok())
    .then_some(id)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub owner: u32,
    pub ordinal: u32,
    pub output: u32,
    pub alignment: u32,
    pub offset: u64,
    pub len: u64,
    pub key: Vec<u8>,
    pub name: Vec<u8>,
    pub definitions: Vec<(u128, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub id: u32,
    pub groups: u8,
    pub shapes: [[u8; 16]; 2],
}

fn directory_owner(row: &[u8; 72]) -> Option<Owner> {
    let id = u32::from_le_bytes(row[..4].try_into().ok()?);
    if id == u32::MAX || row[4] == 0 || row[4] > 3 || row[5..8] != [0; 3] {
        return None;
    }
    Some(Owner { id, groups: row[4], shapes: [row[8..24].try_into().ok()?, row[24..40].try_into().ok()?] })
}

#[derive(Clone, Debug)]
enum Bytes<'a> {
    Shared(Arc<[u8]>),
    Borrowed(&'a [u8]),
}
#[derive(Clone, Debug)]
pub struct Proof<'a>(Bytes<'a>);
impl Default for Proof<'_> {
    fn default() -> Self {
        Self(Bytes::Borrowed(&[]))
    }
}
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}
impl Proof<'static> {
    pub fn record(groups: [&[Row]; 2], owners: &[Owner]) -> Self {
        if groups.iter().all(|rows| rows.is_empty()) && owners.is_empty() {
            return Self::default();
        }
        assert!(owners.windows(2).all(|w| w[0].id < w[1].id));
        let mut encoded: [Vec<u8>; 2] = std::array::from_fn(|_| Vec::new());
        let mut offsets: [std::collections::BTreeMap<u32, (u64, u64)>; 2] = std::array::from_fn(|_| Default::default());
        for id in 0..2 {
            let mut by_owner = std::collections::BTreeMap::<u32, Vec<&Row>>::new();
            for row in groups[id] {
                assert_eq!(group(&row.name), Some(id));
                by_owner.entry(row.owner).or_default().push(row);
            }
            for (owner, rows) in by_owner {
                let start = encoded[id].len() as u64;
                encoded[id].extend_from_slice(&[0; 16]);
                let data = encode_rows(rows.iter().copied(), &mut encoded[id]);
                let digest = hash(&encoded[id][data..]);
                encoded[id][start as usize..start as usize + 16].copy_from_slice(&digest);
                offsets[id].insert(owner, (start, encoded[id].len() as u64 - start));
            }
        }
        let mut directory = Vec::with_capacity(owners.len() * 72);
        for owner in owners {
            assert!(owner.id != u32::MAX && owner.groups != 0 && owner.groups <= 3);
            directory.extend_from_slice(&owner.id.to_le_bytes());
            directory.extend_from_slice(&[owner.groups, 0, 0, 0]);
            for shape in owner.shapes {
                directory.extend_from_slice(&shape);
            }
            for entries in &offsets {
                let (at, len) = entries.get(&owner.id).copied().unwrap_or_default();
                directory.extend_from_slice(&at.to_le_bytes());
                directory.extend_from_slice(&len.to_le_bytes());
            }
        }
        let mut bytes = MAGIC.to_vec();
        write_blob(&mut bytes, &directory);
        for data in encoded {
            bytes.extend_from_slice(&hash(&data));
            write_blob(&mut bytes, &data);
        }
        Self(Bytes::Shared(bytes.into()))
    }
}
impl<'a> Proof<'a> {
    /// Validate only the fixed directory here. Ordinary edits never decode or
    /// hash unrelated ordered contributions; their bytes stay borrowed.
    pub fn borrowed(bytes: &'a [u8]) -> Option<Self> {
        if !bytes.is_empty() {
            let mut c = Cursor::new(bytes.strip_prefix(MAGIC)?);
            if !c.blob()?.len().is_multiple_of(72) {
                return None;
            }
            for _ in 0..2 {
                c.array::<16>()?;
                c.blob()?;
            }
            if !c.is_done() {
                return None;
            }
        }
        Some(Self(Bytes::Borrowed(bytes)))
    }
    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            Bytes::Shared(bytes) => bytes,
            Bytes::Borrowed(bytes) => bytes,
        }
    }
    pub fn owner(&self, wanted: u32) -> Option<Option<Owner>> {
        if self.bytes().is_empty() {
            return Some(None);
        }
        let mut c = Cursor::new(self.bytes().strip_prefix(MAGIC)?);
        let directory = c.blob()?;
        let rows = directory.as_chunks::<72>().0;
        let at = rows.partition_point(|row| u32::from_le_bytes(row[..4].try_into().unwrap()) < wanted);
        let Some(row) = rows.get(at) else {
            return Some(None);
        };
        let id = u32::from_le_bytes(row[..4].try_into().ok()?);
        if id != wanted {
            return Some(None);
        }
        Some(Some(directory_owner(row)?))
    }
    pub fn rows(&self, wanted: usize) -> Option<Vec<Row>> {
        if wanted > CALLBACKS {
            return None;
        }
        if self.bytes().is_empty() {
            return Some(Vec::new());
        }
        let mut c = Cursor::new(self.bytes().strip_prefix(MAGIC)?);
        c.blob()?;
        for id in 0..2 {
            let expected = c.array::<16>()?;
            let data = c.blob()?;
            if id == wanted {
                if hash(data) != expected {
                    return None;
                }
                let mut c = Cursor::new(data);
                let mut rows = Vec::new();
                while !c.is_done() {
                    let expected = c.array::<16>()?;
                    let data = c.blob()?;
                    if hash(data) != expected {
                        return None;
                    }
                    rows.extend(decode_rows(data, id)?);
                }
                return Some(rows);
            }
        }
        None
    }
}

pub fn encode_row(row: &Row, bytes: &mut Vec<u8>) {
    for value in [row.owner, row.ordinal, row.output, row.alignment] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&row.offset.to_le_bytes());
    bytes.extend_from_slice(&row.len.to_le_bytes());
    write_blob(bytes, &row.key);
    write_blob(bytes, &row.name);
    write_usize(bytes, row.definitions.len());
    for (key, value) in &row.definitions {
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&value.to_le_bytes());
    }
}
// Append a counted row blob and fill its byte length once the rows are encoded.
fn encode_rows<'a>(rows: impl ExactSizeIterator<Item = &'a Row> + Clone, bytes: &mut Vec<u8>) -> usize {
    let size = rows
        .clone()
        .try_fold(16usize, |size, row| {
            size.checked_add(56)?
                .checked_add(row.key.len())?
                .checked_add(row.name.len())?
                .checked_add(row.definitions.len().checked_mul(20)?)
        })
        .expect("ordered row blob exceeds address space");
    bytes.reserve(size);
    let at = bytes.len();
    write_usize(bytes, 0);
    let start = bytes.len();
    write_usize(bytes, rows.len());
    for row in rows {
        encode_row(row, bytes);
    }
    let len = (bytes.len() - start) as u64;
    bytes[at..start].copy_from_slice(&len.to_le_bytes());
    start
}
pub fn decode_rows(bytes: &[u8], id: usize) -> Option<Vec<Row>> {
    if id > CALLBACKS {
        return None;
    }
    let mut c = Cursor::new(bytes);
    let mut rows = Vec::new();
    for _ in 0..c.count(48)? {
        let owner = u32::from_le_bytes(c.array()?);
        let ordinal = u32::from_le_bytes(c.array()?);
        let output = u32::from_le_bytes(c.array()?);
        let alignment = u32::from_le_bytes(c.array()?);
        let offset = u64::from_le_bytes(c.array()?);
        let len = u64::from_le_bytes(c.array()?);
        let key = c.blob()?.to_vec();
        let name = c.blob()?.to_vec();
        let count = c.count(20)?;
        let mut definitions = Vec::with_capacity(count);
        for _ in 0..count {
            definitions.push((u128::from_le_bytes(c.array()?), u32::from_le_bytes(c.array()?)));
        }
        if definitions.windows(2).any(|w| w[0].0 >= w[1].0) {
            return None;
        }
        if owner == u32::MAX
            || output >= 1 << 31
            || !alignment.is_power_of_two()
            || alignment > 8192
            || offset.checked_add(len).is_none()
            || key.is_empty()
            || group(&name) != Some(id)
        {
            return None;
        }
        rows.push(Row { owner, ordinal, output, alignment, offset, len, key, name, definitions });
    }
    c.is_done().then_some(rows)
}

/// Only owner-shape changes are durable. Current physical slots already live
/// in ordinary object details; projections are local to one transaction.
pub struct Groups<'a> {
    pub proof: Proof<'a>,
    pub updates: std::collections::BTreeMap<u32, Owner>,
    pub extents: [Option<(u32, u64, u64)>; 2],
    pub named_extents: std::collections::BTreeMap<Vec<u8>, (u32, u64, u64)>,
    pub active: u8,
    pub projected: Vec<Row>,
    pub previous: Vec<Row>,
    pub changed_rows: std::collections::BTreeMap<u32, [Vec<Row>; 2]>,
}
impl<'a> Groups<'a> {
    pub fn new(proof: Proof<'a>) -> Self {
        Self {
            proof,
            updates: std::collections::BTreeMap::new(),
            extents: [None; 2],
            named_extents: Default::default(),
            active: 0,
            projected: Vec::new(),
            previous: Vec::new(),
            changed_rows: std::collections::BTreeMap::new(),
        }
    }
    pub fn owner(&self, id: u32) -> Option<Option<Owner>> {
        if let Some(owner) = self.updates.get(&id) { Some(Some(*owner)) } else { self.proof.owner(id) }
    }
    pub fn note(&mut self, owner: Owner) -> Option<()> {
        let original = self.proof.owner(owner.id)?;
        if original == Some(owner) || original.is_none() && owner.groups == 0 {
            self.updates.remove(&owner.id);
            self.changed_rows.remove(&owner.id);
        } else {
            self.updates.insert(owner.id, owner);
        }
        Some(())
    }
    pub fn encode_updates(&self, bytes: &mut Vec<u8>) {
        for extent in self.extents {
            write_usize(bytes, usize::from(extent.is_some()));
            if let Some((output, start, capacity)) = extent {
                bytes.extend_from_slice(&output.to_le_bytes());
                bytes.extend_from_slice(&start.to_le_bytes());
                bytes.extend_from_slice(&capacity.to_le_bytes());
            }
        }
        write_usize(bytes, self.named_extents.len());
        for (name, &(output, start, capacity)) in &self.named_extents {
            write_blob(bytes, name);
            bytes.extend_from_slice(&output.to_le_bytes());
            bytes.extend_from_slice(&start.to_le_bytes());
            bytes.extend_from_slice(&capacity.to_le_bytes());
        }
        write_usize(bytes, self.updates.len());
        for owner in self.updates.values() {
            bytes.extend_from_slice(&owner.id.to_le_bytes());
            bytes.extend_from_slice(&[owner.groups, 0, 0, 0]);
            for shape in owner.shapes {
                bytes.extend_from_slice(&shape);
            }
            for id in 0..2 {
                let rows = self.changed_rows.get(&owner.id).map_or(&[][..], |r| &r[id]);
                encode_rows(rows.iter(), bytes);
            }
        }
    }
    pub fn decode_updates(proof: Proof<'a>, c: &mut Cursor<'_>, count: usize) -> Option<Self> {
        let mut this = Self::new(proof);
        for extent in &mut this.extents {
            if c.flag()? {
                let output = u32::from_le_bytes(c.array()?);
                let start = u64::from_le_bytes(c.array()?);
                let capacity = u64::from_le_bytes(c.array()?);
                if capacity == 0 || start.checked_add(capacity).is_none() {
                    return None;
                }
                *extent = Some((output, start, capacity));
            }
        }
        for _ in 0..c.count(21)? {
            let name = c.blob()?.to_vec();
            let output = u32::from_le_bytes(c.array()?);
            let start = u64::from_le_bytes(c.array()?);
            let capacity = u64::from_le_bytes(c.array()?);
            if name.is_empty()
                || capacity == 0
                || start.checked_add(capacity).is_none()
                || this.named_extents.last_key_value().is_some_and(|(old, _)| old >= &name)
            {
                return None;
            }
            this.named_extents.insert(name, (output, start, capacity));
        }
        for _ in 0..c.count(40)? {
            let id = u32::from_le_bytes(c.array()?);
            let mask = c.array::<4>()?;
            let shapes = [c.array()?, c.array()?];
            if id as usize >= count
                || mask[0] > 3
                || mask[1..] != [0; 3]
                || this.updates.last_key_value().is_some_and(|(&previous, _)| previous >= id)
            {
                return None;
            }
            let rows = [decode_rows(c.blob()?, TLS)?, decode_rows(c.blob()?, CALLBACKS)?];
            if rows.iter().flatten().any(|row| row.owner != id) {
                return None;
            }
            this.changed_rows.insert(id, rows);
            this.updates.insert(id, Owner { id, groups: mask[0], shapes });
        }
        Some(this)
    }
}

impl<'a> Groups<'a> {
    pub fn encode_option(value: Option<&Self>, bytes: &mut Vec<u8>) {
        write_usize(bytes, usize::from(value.is_some()));
        if let Some(value) = value {
            value.encode_updates(bytes);
        }
    }
    pub fn decode_option(seed: &'a [u8], c: &mut Cursor<'_>, count: usize) -> Option<Option<Box<Self>>> {
        if !c.flag()? {
            return seed.is_empty().then_some(None);
        }
        Some(Some(Box::new(Self::decode_updates(Proof::borrowed(seed)?, c, count)?)))
    }
    pub fn participants(&self, mask: u8, count: usize) -> Option<Vec<u32>> {
        let mut owners = Vec::new();
        let mut updates = self.updates.iter().peekable();
        let mut previous = None;
        if !self.proof.bytes().is_empty() {
            let mut c = Cursor::new(self.proof.bytes().strip_prefix(MAGIC)?);
            for row in c.blob()?.as_chunks::<72>().0 {
                let owner = directory_owner(row)?;
                let id = owner.id;
                if id as usize >= count || previous.is_some_and(|old| old >= id) {
                    return None;
                }
                previous = Some(id);
                let mut replacement = None;
                while let Some((&key, &changed)) = updates.next_if(|&(&key, _)| key <= id) {
                    if key == id {
                        replacement = Some(changed);
                    } else if changed.groups & mask != 0 {
                        owners.push(changed.id);
                    }
                }
                let owner = replacement.unwrap_or(owner);
                if owner.groups & mask != 0 {
                    owners.push(owner.id);
                }
            }
        }
        owners.extend(updates.filter_map(|(_, owner)| (owner.groups & mask != 0).then_some(owner.id)));
        Some(owners)
    }
}

pub fn valid_alignments(alignments: &[(u32, u16)], objects: usize) -> bool {
    alignments.iter().all(|&(oi, _)| (oi as usize) < objects) && alignments.windows(2).all(|rows| rows[0].0 < rows[1].0)
}

/// The shared stable PE incremental symbol identity.
pub fn symbol_key(name: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0x5045_494e, name)
}

impl Proof<'_> {
    /// Read only one owner's indexed contribution block on its first edit.
    pub fn owner_rows(&self, owner: u32, group: usize) -> Option<Vec<Row>> {
        if group > CALLBACKS {
            return None;
        }
        if self.bytes().is_empty() {
            return Some(Vec::new());
        }
        let mut c = Cursor::new(self.bytes().strip_prefix(MAGIC)?);
        let directory = c.blob()?.as_chunks::<72>().0;
        let at = directory.partition_point(|r| u32::from_le_bytes(r[..4].try_into().unwrap()) < owner);
        let Some(row) = directory.get(at).filter(|r| u32::from_le_bytes(r[..4].try_into().unwrap()) == owner) else {
            return Some(Vec::new());
        };
        self.owner(owner)??;
        let at = 40 + group * 16;
        let start = usize::try_from(u64::from_le_bytes(row[at..at + 8].try_into().ok()?)).ok()?;
        let len = usize::try_from(u64::from_le_bytes(row[at + 8..at + 16].try_into().ok()?)).ok()?;
        if len == 0 {
            return (start == 0).then(Vec::new);
        }
        for id in 0..2 {
            c.array::<16>()?;
            let data = c.blob()?;
            if id != group {
                continue;
            }
            let mut c = Cursor::new(data.get(start..start.checked_add(len)?)?);
            let expected = c.array::<16>()?;
            let data = c.blob()?;
            if !c.is_done() || hash(data) != expected {
                return None;
            }
            let rows = decode_rows(data, id)?;
            return rows.iter().all(|r| r.owner == owner).then_some(rows);
        }
        None
    }
}
