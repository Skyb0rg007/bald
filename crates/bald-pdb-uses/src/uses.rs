//! Use counts an incremental PDB's re-placing state keeps: per TPI record,
//! how many entries of the modules' type maps name it, and per file-scope
//! S_UDT/S_CONSTANT global record, how many entries of the modules'
//! global-reference lists name it. A re-placing patch moves the edited
//! modules' uses from their old graphs and lists to their new ones, and
//! what no module uses any more is retired.
//!
//! Each table is a file: a header naming the PDB GUID it holds for, and an
//! array that only grows at its end (a patch appends records, never moves
//! one). A patch reads the arrays where they lie, keeps what it changes
//! beside them, and writes back the header, those entries and what it
//! appended: its work follows the edited modules, not the tables.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{FIRST, Map, Space};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

const MAGIC: &[u8; 4] = b"BUSE";
const HEADER: usize = 32;
/// A count this large stays: it is never decremented, nor retired.
const SATURATED: u16 = u16::MAX;
/// Changed entries this close together are written as one run.
const GAP: usize = 64;

/// A table file's changes: writes at offsets, and its new length.
pub type FileWrites = (Vec<(u64, Vec<u8>)>, u64);

/// Each TPI record's count of type-map entries naming it, over `maps`.
pub fn count_types(maps: &[Map], len: usize) -> Vec<u16> {
    let counts: Vec<AtomicU32> = (0..len).map(|_| AtomicU32::new(0)).collect();
    maps.par_iter().for_each(|map| {
        for index in map.records.iter() {
            if index.space == Space::Type
                && index.value != u32::MAX
                && let Some(count) = counts.get((index.value - FIRST) as usize)
                // A saturated count, as a type every module uses soon is,
                // is only read: no thread contends for it any more.
                && count.load(Relaxed) < u32::from(SATURATED)
            {
                count.fetch_add(1, Relaxed);
            }
        }
    });
    counts
        .into_par_iter()
        .map(|count| count.into_inner().min(u32::from(SATURATED)) as u16)
        .collect()
}

fn header(guid: &[u8; 16], len: usize) -> Vec<u8> {
    header_with_capacity(guid, len, HEADER)
}

fn header_with_capacity(guid: &[u8; 16], len: usize, capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(guid);
    out.extend_from_slice(&(len as u64).to_le_bytes());
    out
}

/// The full link's table files: `types` from `count_types`, and the
/// modules' global-reference lists.
pub fn encode(guid: [u8; 16], types: &[u16], references: &[Vec<u32>]) -> [Vec<u8>; 2] {
    let mut offsets: Vec<u32> = references.iter().flatten().copied().collect();
    offsets.sort_unstable();
    // Count distinct offsets for an exact allocation, even when many modules
    // share globals. Serialize runs without a second table of counted pairs.
    let globals = if offsets.first() == offsets.last() {
        // Sorted endpoints prove a single run; do not rescan shared globals.
        usize::from(!offsets.is_empty())
    } else {
        1 + offsets.windows(2).filter(|pair| pair[0] != pair[1]).count()
    };
    let capacity = globals
        .checked_mul(8)
        .and_then(|bytes| bytes.checked_add(HEADER))
        .expect("PDB global use table exceeds address space");
    let mut global_file = header_with_capacity(&guid, globals, capacity);
    let mut append = |run: &[u32]| {
        // The fold preserves the original checked-overflow behavior in debug.
        let count = run.iter().fold(0u32, |count, _| count + 1);
        let record = u64::from(run[0]) | (u64::from(count) << 32);
        global_file.extend_from_slice(&record.to_le_bytes());
    };
    if globals == 1 {
        append(&offsets);
    } else {
        for run in offsets.chunk_by(|a, b| a == b) {
            append(run);
        }
    }
    // Release reference scratch before allocating the unrelated type file.
    drop(offsets);
    let mut type_file = header(&guid, types.len());
    type_file.extend(types.iter().flat_map(|count| count.to_le_bytes()));
    [type_file, global_file]
}

/// A table's entries, if `bytes` holds one for the PDB whose GUID is `guid`.
fn entries<'a, const N: usize>(bytes: &'a [u8], guid: &[u8]) -> Option<&'a [[u8; N]]> {
    let len = u64::from_le_bytes(bytes.get(24..32)?.try_into().ok()?);
    if bytes.get(..4)? != MAGIC || bytes[4..8] != 1u32.to_le_bytes() || bytes[8..24] != *guid {
        return None;
    }
    let (entries, rest) = bytes.get(HEADER..)?.as_chunks::<N>();
    (entries.len() as u64 == len && rest.is_empty()).then_some(entries)
}

/// The counts as a patch sees them: the tables as read, and its changes.
pub struct Uses<'a> {
    guid: [u8; 16],
    types: &'a [[u8; 2]],
    /// Changed type counts below the table's end, and those past it.
    changed_types: FxHashMap<usize, u16>,
    new_types: Vec<u16>,
    /// Global record offsets and counts, by offset.
    globals: &'a [[u8; 8]],
    changed_globals: FxHashMap<usize, u32>,
    new_globals: Vec<(u32, u32)>,
}

impl<'a> Uses<'a> {
    /// The counts in the table files `types` and `globals`, if they are
    /// for the PDB whose GUID is `guid`.
    pub fn decode(types: &'a [u8], globals: &'a [u8], guid: &[u8]) -> Option<Self> {
        Some(Self {
            guid: guid.try_into().ok()?,
            types: entries::<2>(types, guid)?,
            changed_types: FxHashMap::default(),
            new_types: Vec::new(),
            globals: entries::<8>(globals, guid)?,
            changed_globals: FxHashMap::default(),
            new_globals: Vec::new(),
        })
    }

    fn type_len(&self) -> usize {
        self.types.len() + self.new_types.len()
    }

    /// The count of TPI record `index`.
    pub fn type_count(&self, index: u32) -> u16 {
        let i = (index - FIRST) as usize;
        match self.changed_types.get(&i) {
            Some(&count) => count,
            None if i < self.types.len() => u16::from_le_bytes(self.types[i]),
            None => self
                .new_types
                .get(i - self.types.len())
                .copied()
                .unwrap_or(0),
        }
    }

    fn set_type(&mut self, i: usize, count: u16) {
        if i < self.types.len() {
            self.changed_types.insert(i, count);
        } else {
            self.new_types[i - self.types.len()] = count;
        }
    }

    /// Move a module's type uses from its `old` map to its `new` one in a
    /// stream of `len` TPI records; returns the indices no map names any
    /// more.
    pub fn move_types(&mut self, old: &Map, new: &Map, len: usize) -> Result<FxHashSet<u32>> {
        ensure!(len >= self.type_len(), "the TPI stream shrank");
        self.new_types.resize(len - self.types.len(), 0);
        fn slots(map: &Map) -> impl Iterator<Item = u32> + '_ {
            (map.records.iter())
                .filter(|index| index.space == Space::Type && index.value != u32::MAX)
                .map(|index| index.value)
        }
        // Old slots are revisited after additions to determine retirement. Keep
        // that compact list, but consume new slots directly without a copy.
        let old: Vec<_> = slots(old).collect();
        let end = FIRST as usize + len;
        for &index in &old {
            ensure!((index as usize) < end, "a type use is out of range");
            let count = self.type_count(index);
            if count != SATURATED {
                let count = count
                    .checked_sub(1)
                    .context("a type use count underflows")?;
                self.set_type((index - FIRST) as usize, count);
            }
        }
        for index in slots(new) {
            ensure!((index as usize) < end, "a type use is out of range");
            let count = self.type_count(index).saturating_add(1);
            self.set_type((index - FIRST) as usize, count);
        }
        Ok(old
            .into_iter()
            .filter(|&index| self.type_count(index) == 0)
            .collect())
    }

    fn global(&self, at: usize) -> (u32, u32) {
        match self.globals.get(at) {
            Some(entry) => {
                let offset = u32::from_le_bytes(entry[..4].try_into().unwrap());
                let count = u32::from_le_bytes(entry[4..].try_into().unwrap());
                let count = self.changed_globals.get(&at).copied().unwrap_or(count);
                (offset, count)
            }
            None => self.new_globals[at - self.globals.len()],
        }
    }

    fn find_global(&self, offset: u32) -> Option<usize> {
        let read = (self.globals)
            .binary_search_by_key(&offset, |e| u32::from_le_bytes(e[..4].try_into().unwrap()));
        read.ok().or_else(|| {
            let at = (self.new_globals.binary_search_by_key(&offset, |g| g.0)).ok()?;
            Some(self.globals.len() + at)
        })
    }

    fn set_global(&mut self, at: usize, count: u32) {
        if at < self.globals.len() {
            self.changed_globals.insert(at, count);
        } else {
            self.new_globals[at - self.globals.len()].1 = count;
        }
    }

    /// Move a module's global-record uses from its `old` reference list to
    /// its `new` one; returns the record offsets no list names any more.
    pub fn move_globals(&mut self, old: &[u32], new: &[u32]) -> Result<Vec<u32>> {
        for &offset in old {
            let at = (self.find_global(offset)).context("a global use is not counted")?;
            let count = self.global(at).1.checked_sub(1);
            self.set_global(at, count.context("a global use count underflows")?);
        }
        for &offset in new {
            if let Some(at) = self.find_global(offset) {
                self.set_global(at, self.global(at).1 + 1);
                continue;
            }
            // A record the patch appended follows every counted one.
            let last = self.globals.len() + self.new_globals.len();
            ensure!(
                last == 0 || self.global(last - 1).0 < offset,
                "a new global precedes counted ones"
            );
            self.new_globals.push((offset, 1));
        }
        let mut gone: Vec<u32> = (old.iter().copied())
            .filter(|&offset| {
                self.find_global(offset)
                    .is_some_and(|at| self.global(at).1 == 0)
            })
            .collect();
        gone.sort_unstable();
        gone.dedup();
        Ok(gone)
    }

    /// What to write to the table files for the counts as they are now, for
    /// the PDB whose GUID is now `guid`: the headers, runs of the entries
    /// changed below the tables' ends, and the entries past them.
    pub fn writes(&mut self, guid: [u8; 16]) -> [FileWrites; 2] {
        self.guid = guid;
        let types = runs(
            &self.guid,
            [self.types.len(), self.type_len()],
            self.changed_types.keys().copied().collect(),
            |i| self.type_count(FIRST + i as u32).to_le_bytes(),
        );
        let globals = runs(
            &self.guid,
            [
                self.globals.len(),
                self.globals.len() + self.new_globals.len(),
            ],
            self.changed_globals.keys().copied().collect(),
            |at| {
                let (offset, count) = self.global(at);
                (u64::from(offset) | (u64::from(count) << 32)).to_le_bytes()
            },
        );
        [types, globals]
    }
}

/// One table file's writes: the header for `len` entries of `N` bytes,
/// the `changed` entries below `read` in runs, and those from `read` on.
fn runs<const N: usize>(
    guid: &[u8; 16],
    [read, len]: [usize; 2],
    mut changed: Vec<usize>,
    entry: impl Fn(usize) -> [u8; N],
) -> FileWrites {
    let mut writes = vec![(0, header(guid, len))];
    changed.sort_unstable();
    let mut at = 0;
    while at < changed.len() {
        let start = changed[at];
        let mut end = start + 1;
        while at + 1 < changed.len() && changed[at + 1] < end + GAP {
            at += 1;
            end = changed[at] + 1;
        }
        at += 1;
        let bytes: Vec<u8> = (start..end).flat_map(&entry).collect();
        writes.push(((HEADER + start * N) as u64, bytes));
    }
    let tail: Vec<u8> = if read < len {
        (read..len).flat_map(&entry).collect()
    } else {
        Vec::new()
    };
    writes.push(((HEADER + read * N) as u64, tail));
    (writes, (HEADER + len * N) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_codeview_types::Index;

    fn map(values: &[u32]) -> Map {
        Map::embedded(
            values
                .iter()
                .map(|&value| Index {
                    space: Space::Type,
                    value,
                })
                .collect(),
        )
    }

    /// A table file with `writes` applied, as a patch commits them.
    fn apply(mut file: Vec<u8>, (writes, len): &FileWrites) -> Vec<u8> {
        file.resize(*len as usize, 0);
        for (at, bytes) in writes {
            file[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
        }
        file
    }

    #[test]
    fn moving_mixed_slots_preserves_duplicates_and_saturation() {
        let old = Map::embedded(vec![
            Index {
                space: Space::Type,
                value: FIRST,
            },
            Index {
                space: Space::Type,
                value: FIRST,
            },
            Index {
                space: Space::Type,
                value: FIRST + 1,
            },
            Index {
                space: Space::Id,
                value: 0,
            },
            Index {
                space: Space::Type,
                value: u32::MAX,
            },
        ]);
        let new = Map::embedded(vec![
            Index {
                space: Space::Id,
                value: u32::MAX,
            },
            Index {
                space: Space::Type,
                value: FIRST,
            },
            Index {
                space: Space::Type,
                value: FIRST + 2,
            },
            Index {
                space: Space::Type,
                value: FIRST + 2,
            },
        ]);
        let [types, globals] = encode([7; 16], &[2, u16::MAX], &[]);
        let mut uses = Uses::decode(&types, &globals, &[7; 16]).unwrap();
        assert!(uses.move_types(&old, &new, 3).unwrap().is_empty());
        assert_eq!(
            (0..3)
                .map(|i| uses.type_count(FIRST + i))
                .collect::<Vec<_>>(),
            [1, u16::MAX, 2]
        );
        assert_eq!(
            uses.move_types(&new, &Map::default(), 3).unwrap(),
            FxHashSet::from_iter([FIRST, FIRST + 2])
        );
        assert_eq!(uses.type_count(FIRST + 1), u16::MAX);
        assert!(
            uses.move_types(&Map::default(), &map(&[FIRST + 3]), 3)
                .is_err()
        );
    }

    #[test]
    fn counts_move_between_graphs_and_write_back_what_changed() {
        let (a, b) = (map(&[FIRST, FIRST + 1]), map(&[FIRST + 1, FIRST + 2]));
        let counts = count_types(&[a.clone(), b.clone()], 3);
        assert_eq!(counts, [1, 2, 1]);
        let [types, globals] = encode([7; 16], &counts, &[vec![8, 40], vec![40]]);
        let mut uses = Uses::decode(&types, &globals, &[7; 16]).unwrap();
        // `a` now names records 1 and 3 (new): record 0 is no one's.
        let a2 = map(&[FIRST + 1, FIRST + 3]);
        let gone = uses.move_types(&a, &a2, 4).unwrap();
        assert_eq!(gone, FxHashSet::from_iter([FIRST]));
        let now: Vec<u16> = (0..4).map(|i| uses.type_count(FIRST + i)).collect();
        assert_eq!(now, [0, 2, 1, 1]);
        assert_eq!(uses.move_globals(&[8, 40], &[40, 96]).unwrap(), [8]);
        // A use no count holds is an inconsistency, not a retirement.
        assert!(uses.move_types(&map(&[FIRST]), &a2, 4).is_err());
        let [type_writes, global_writes] = uses.writes([9; 16]);
        let types2 = apply(types.clone(), &type_writes);
        let globals2 = apply(globals.clone(), &global_writes);
        let [expected, mut expected_globals] = encode([9; 16], &now, &[vec![40, 40, 96]]);
        // Offset 8 keeps its entry, at count 0.
        expected_globals.splice(32..32, [8, 0, 0, 0, 0, 0, 0, 0]);
        expected_globals[24] = 3;
        assert_eq!(
            [types2.clone(), globals2.clone()],
            [expected, expected_globals]
        );
        assert!(Uses::decode(&types2, &globals2, &[7; 16]).is_none());
        assert!(Uses::decode(&types2, &globals2, &[9; 16]).is_some());
    }
}
