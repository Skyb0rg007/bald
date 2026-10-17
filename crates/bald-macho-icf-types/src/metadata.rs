//! Borrow individual LSDA records without copying exception tables.

use crate::{hash, hash_bytes};
use bald_binary_read::{read_u32_le, read_u64_le};
use bald_macho_ids::{InputSectionId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::NameId;
use bald_macho_types::{
    ARM64_RELOC_POINTER_TO_GOT, CPU_TYPE_ARM64, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_GOT,
};

#[derive(Clone, Copy)]
pub struct MetadataRange {
    pub section: InputSectionId,
    pub start: u32,
    pub end: u32,
    pub reloc_from: u32,
    pub reloc_to: u32,
    /// 0: ascending, 1: descending, 2: unordered relocation addresses.
    pub order: u8,
}

impl MetadataRange {
    #[inline]
    pub fn bytes<'a>(&self, object: &'a MachoObject) -> &'a [u8] {
        &object.section_bytes(&object.sections[self.section.index()])
            [self.start as usize..self.end as usize]
    }

    #[inline]
    pub fn relocations<'a>(
        &self,
        object: &'a MachoObject,
    ) -> impl DoubleEndedIterator<Item = &'a RelocationInfo> + 'a {
        let all = &object.sections[self.section.index()].relocs;
        let (start, end, order) = (self.start as i32, self.end as i32, self.order);
        all[self.reloc_from as usize..self.reloc_to as usize]
            .iter()
            .filter(move |r| order != 2 || (r.r_address >= start && r.r_address < end))
    }

    /// Cache relocation bounds once, instead of searching the entire LSDA
    /// section during every hash, dependency walk and equality comparison.
    pub fn set_bounds(&mut self, object: &MachoObject, previous: Option<Self>) {
        let all = &object.sections[self.section.index()].relocs;
        let (start, end) = (self.start as i32, self.end as i32);
        if let Some(prev) = previous
            && prev.section == self.section
            && prev.order == self.order
            && prev.end == self.start
        {
            if self.order == 0 {
                self.reloc_from = prev.reloc_to;
                let mut to = self.reloc_from as usize;
                while to < all.len() && all[to].r_address < end {
                    to += 1;
                }
                self.reloc_to = to as u32;
                return;
            }
            if self.order == 1 {
                self.reloc_to = prev.reloc_from;
                let mut from = self.reloc_to as usize;
                while from > 0 && all[from - 1].r_address < end {
                    from -= 1;
                }
                self.reloc_from = from as u32;
                return;
            }
        }
        let (from, to) = match self.order {
            0 => (
                all.partition_point(|r| r.r_address < start),
                all.partition_point(|r| r.r_address < end),
            ),
            1 => (
                all.partition_point(|r| r.r_address >= end),
                all.partition_point(|r| r.r_address >= start),
            ),
            _ => (0, all.len()),
        };
        self.reloc_from = from as u32;
        self.reloc_to = to as u32;
    }

    // ARM64 POINTER_TO_GOT replaces the entire field, ignoring its input
    // contents. Clang puts different in-object displacements there even
    // when two type-table entries resolve to the same GOT slot. Other
    // fields retain their implicit addends and must compare byte for byte.
    #[inline]
    fn chunks<'a>(&self, object: &'a MachoObject) -> impl Iterator<Item = &'a [u8]> + 'a {
        let bytes = self.bytes(object);
        let start = self.start as usize;
        let mask = object.cputype == CPU_TYPE_ARM64 && self.order != 2;
        let mut relocs = self.relocations(object);
        let reverse = self.order == 1;
        let mut offset = 0;
        let mut done = false;
        std::iter::from_fn(move || {
            if done {
                return None;
            }
            while let Some(r) = if reverse {
                relocs.next_back()
            } else {
                relocs.next()
            } {
                if mask && r.r_type() == ARM64_RELOC_POINTER_TO_GOT {
                    let at = r.r_address as usize - start;
                    let end = at.saturating_add(r.field_width());
                    if at >= offset && end <= bytes.len() {
                        let chunk = &bytes[offset..at];
                        offset = end;
                        return Some(chunk);
                    }
                }
            }
            done = true;
            Some(&bytes[offset..])
        })
    }

    /// Exact inline signature for clang's common one-type catch table.
    /// The final field is replaced on arm64 and keeps its addend on x86_64.
    pub fn inline_signature(&self, object: &MachoObject) -> Option<[u64; 3]> {
        let section = &object.sections[self.section.index()];
        if self.end - self.start != 20
            || self.order == 2
            || section.flags != 0
            || section.segname != "__TEXT"
            || section.sectname != "__gcc_except_tab"
        {
            return None;
        }
        let mut relocs = self.relocations(object);
        let r = relocs.next()?;
        if relocs.next().is_some()
            || r.r_address as u32 - self.start != 16
            || r.field_width() != 4
            || !r.is_extern()
            || !r.pcrel()
        {
            return None;
        }
        let arm = object.cputype == CPU_TYPE_ARM64 && r.r_type() == ARM64_RELOC_POINTER_TO_GOT;
        if !arm && !(object.cputype == CPU_TYPE_X86_64 && r.r_type() == X86_64_RELOC_GOT) {
            return None;
        }
        let bytes = self.bytes(object);
        let field = if arm {
            0
        } else {
            u64::from(read_u32_le(bytes, 16)?)
        };
        Some([
            read_u64_le(bytes, 0)?,
            read_u64_le(bytes, 8)?,
            field | (u64::from(r.r_info & 0xff00_0000) << 32),
        ])
    }

    pub fn shape(&self, object: &MachoObject) -> u64 {
        let mut seed = hash(0x7d37_c013, u64::from(self.end - self.start));
        for chunk in self.chunks(object) {
            seed = hash_bytes(seed, chunk);
        }
        for r in self.relocations(object) {
            seed = hash(
                seed,
                u64::from(r.r_info & 0xff00_0000)
                    | (((r.r_address as u32 - self.start) as u64) << 32),
            );
        }
        seed
    }

    pub fn equivalent(&self, other: &Self, a: &MachoObject, b: &MachoObject) -> bool {
        let (asec, bsec) = (
            &a.sections[self.section.index()],
            &b.sections[other.section.index()],
        );
        self.end != 0
            && other.end != 0
            && (self.order == 2) == (other.order == 2)
            && self.end - self.start == other.end - other.start
            && asec.flags == bsec.flags
            && asec.sectname == bsec.sectname
            && asec.segname == bsec.segname
            && self
                .relocations(a)
                .map(|r| (r.r_address as u32 - self.start, r.r_info & 0xff00_0000))
                .eq(other
                    .relocations(b)
                    .map(|r| (r.r_address as u32 - other.start, r.r_info & 0xff00_0000)))
            && (self.bytes(a) == other.bytes(b) || self.chunks(a).eq(other.chunks(b)))
    }
}

/// Inline tables and general borrowed tables are alternatives: keeping both
/// in each frame wasted cache space on objects with hundreds of handlers.
pub enum ExceptionTable {
    Absent(Option<SymbolId>),
    Borrowed {
        range: MetadataRange,
        personality: Option<SymbolId>,
    },
    Inline {
        words: [u64; 3],
        names: [NameId; 2],
    },
}

pub struct UnwindRecord {
    pub function: usize,
    pub offset: u64,
    pub encoding_length: u64,
    pub lsda: ExceptionTable,
}

/// Ordinary frames have no graph dependencies. Keep their exact scalar
/// identity in a dense table, avoiding a relocation-vector allocation per
/// leaf function just to store an unwind record index.
#[derive(Default, PartialEq, Eq)]
pub enum PlainFrames {
    #[default]
    Empty,
    One([u64; 2]),
    Many(Vec<[u64; 2]>),
}

impl PlainFrames {
    #[inline]
    pub fn push(&mut self, frame: [u64; 2]) {
        match self {
            Self::Empty => *self = Self::One(frame),
            Self::Many(frames) => frames.push(frame),
            Self::One(_) => {
                let Self::One(first) = std::mem::take(self) else {
                    unreachable!()
                };
                *self = Self::Many(vec![first, frame]);
            }
        }
    }
    #[inline]
    pub fn as_slice(&self) -> &[[u64; 2]] {
        match self {
            Self::Empty => &[],
            Self::One(frame) => std::slice::from_ref(frame),
            Self::Many(frames) => frames,
        }
    }
}

#[derive(Default)]
pub struct ObjectUnwind {
    pub plain: Vec<PlainFrames>,
    pub exceptions: UnwindRecords,
}

impl ObjectUnwind {
    #[inline]
    pub fn plain(&self, section: usize) -> &[[u64; 2]] {
        self.plain.get(section).map_or(&[], PlainFrames::as_slice)
    }
}

impl UnwindRecord {
    pub fn personality(&self) -> Option<SymbolId> {
        match &self.lsda {
            ExceptionTable::Absent(personality) | ExceptionTable::Borrowed { personality, .. } => {
                *personality
            }
            ExceptionTable::Inline { .. } => None,
        }
    }
    pub fn shape(&self, object: &MachoObject) -> u64 {
        let table = match &self.lsda {
            ExceptionTable::Absent(_) => 0,
            ExceptionTable::Borrowed { range, .. } => range.shape(object),
            ExceptionTable::Inline { words, names } => names
                .iter()
                .fold(words.iter().copied().fold(0x7d37_c013, hash), |h, name| {
                    hash(h, name.index() as u64)
                }),
        };
        hash(hash(self.offset, self.encoding_length), table)
    }
    pub fn equivalent(&self, other: &Self, a: &MachoObject, b: &MachoObject) -> bool {
        self.offset == other.offset
            && self.encoding_length == other.encoding_length
            && match (&self.lsda, &other.lsda) {
                (
                    ExceptionTable::Inline {
                        words: x,
                        names: xn,
                    },
                    ExceptionTable::Inline {
                        words: y,
                        names: yn,
                    },
                ) => x == y && xn == yn,
                (
                    ExceptionTable::Borrowed { range: x, .. },
                    ExceptionTable::Borrowed { range: y, .. },
                ) => x.equivalent(y, a, b),
                (ExceptionTable::Absent(_), ExceptionTable::Absent(_)) => true,
                _ => false,
            }
    }
}

/// Most input objects have one exception frame. Keep that record inline.
#[derive(Default)]
pub enum UnwindRecords {
    #[default]
    Empty,
    One(UnwindRecord),
    Many(Vec<UnwindRecord>),
}

impl UnwindRecords {
    pub fn as_slice(&self) -> &[UnwindRecord] {
        match self {
            Self::Empty => &[],
            Self::One(record) => std::slice::from_ref(record),
            Self::Many(records) => records,
        }
    }
    pub fn as_mut_slice(&mut self) -> &mut [UnwindRecord] {
        match self {
            Self::Empty => &mut [],
            Self::One(record) => std::slice::from_mut(record),
            Self::Many(records) => records,
        }
    }
    pub fn push(&mut self, record: UnwindRecord) {
        match self {
            Self::Empty => *self = Self::One(record),
            Self::Many(records) => records.push(record),
            Self::One(_) => {
                let Self::One(first) = std::mem::take(self) else {
                    unreachable!()
                };
                *self = Self::Many(vec![first, record]);
            }
        }
    }
}
