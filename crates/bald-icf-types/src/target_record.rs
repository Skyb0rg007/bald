//! Compact storage with full semantic target views and computation-local IDs.
use std::sync::{Mutex, MutexGuard};

use bald_input_types::{InputSectionId, InputSymbolId};

use crate::{CandidateId, Target, h};

/// One computation's reversible section ordinals and exact rare wide values.
/// Records must always be interpreted with the context that constructed them.
pub struct TargetContext {
    starts: Vec<u32>,
    wide: Mutex<Vec<Target>>,
}

impl TargetContext {
    pub fn new(section_counts: impl IntoIterator<Item = usize>) -> Option<Self> {
        let mut starts = vec![0u32];
        for count in section_counts {
            starts.push(starts.last()?.checked_add(u32::try_from(count).ok()?)?);
        }
        Some(Self {
            starts,
            wide: Mutex::new(Vec::new()),
        })
    }

    fn ordinal(&self, section: InputSectionId) -> Option<u32> {
        let file = section.file().index();
        let start = *self.starts.get(file)?;
        let end = *self.starts.get(file + 1)?;
        let ordinal = start.checked_add(section.section().get())?;
        (ordinal < end).then_some(ordinal)
    }

    fn section(&self, ordinal: u32) -> InputSectionId {
        let file = self.starts.partition_point(|&start| start <= ordinal) - 1;
        InputSectionId::from_usize_unchecked(file, (ordinal - self.starts[file]) as usize)
    }

    fn wide_values(&self) -> MutexGuard<'_, Vec<Target>> {
        self.wide
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cold]
    fn wide_identity(&self, index: u64) -> Target {
        self.wide_values()[usize::try_from(index).expect("live target pool index")]
    }

    #[cold]
    fn store(&self, target: Target) -> CompactTarget {
        let mut values = self.wide_values();
        let index = u64::try_from(values.len()).expect("target pool index fits u64");
        values.push(target);
        // A Vec<Target> cannot contain 2^60 entries in the address space.
        assert!(index <= u64::MAX >> 4);
        CompactTarget {
            head: (index << 4) | WIDE,
            value: 0,
        }
    }
}

/// Copy records have no element destructor. Pool indices are never identities,
/// hashes or persisted fields, so this type deliberately has no bare equality.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompactTarget {
    head: u64,
    value: u64,
}

const _: [(); 16] = [(); std::mem::size_of::<CompactTarget>()];

const WIDE: u64 = 15;
const FILE_BITS: u32 = 28;
const FILE_LIMIT: u32 = 1 << FILE_BITS;

/// Exact signed payload or a full-value pool fallback; never truncate.
#[inline]
fn signed_payload(value: u64, bits: u32) -> Option<u64> {
    let limit = 1i64 << (bits - 1);
    (-limit..limit)
        .contains(&(value as i64))
        .then_some(value & ((1u64 << bits) - 1))
}

#[inline]
fn pair(tag: u64, file: u32, item: u32) -> Option<u64> {
    (file < FILE_LIMIT).then_some(tag | (u64::from(file) << 4) | (u64::from(item) << 32))
}

#[inline]
fn file(head: u64) -> u32 {
    ((head >> 4) & u64::from(FILE_LIMIT - 1)) as u32
}

impl CompactTarget {
    #[inline(always)]
    pub fn from_view(target: Target, context: &TargetContext) -> Self {
        let (head, value) = match target {
            Target::Cand(id, offset) => ((id.index() as u64) << 4, offset),
            Target::Absolute(value, addend) => {
                let Some(addend) = signed_payload(addend, 60) else {
                    return context.store(target);
                };
                ((addend << 4) | 1, value)
            }
            Target::Global(id, addend) => ((u64::from(id) << 4) | 2, addend),
            Target::Section(id, offset) => {
                let Some(head) = pair(3, id.file().get(), id.section().get()) else {
                    return context.store(target);
                };
                (head, offset)
            }
            Target::Merge(namespace, offset, extra) => {
                let (Ok(namespace), Some(extra)) =
                    (u32::try_from(namespace), signed_payload(extra, 28))
                else {
                    return context.store(target);
                };
                (4 | (u64::from(namespace) << 4) | (extra << 36), offset)
            }
            Target::UnmappedMerge(id, offset, extra) => {
                let (Some(ordinal), Some(extra)) = (context.ordinal(id), signed_payload(extra, 28))
                else {
                    return context.store(target);
                };
                (5 | (u64::from(ordinal) << 4) | (extra << 36), offset)
            }
            Target::Indirect(id, addend) => {
                let Some(head) = pair(6, id.file.get(), id.sym.get()) else {
                    return context.store(target);
                };
                (head, addend)
            }
            Target::Lsda(offset) => (7, offset),
        };
        Self { head, value }
    }

    #[inline]
    pub fn identity(self, context: &TargetContext) -> Target {
        match self.head & 15 {
            0 => Target::Cand(
                CandidateId::from_usize_unchecked((self.head >> 4) as u32 as usize),
                self.value,
            ),
            1 => Target::Absolute(self.value, ((self.head as i64) >> 4) as u64),
            2 => Target::Global((self.head >> 4) as u32, self.value),
            3 => Target::Section(
                InputSectionId::from_u32(file(self.head), (self.head >> 32) as u32),
                self.value,
            ),
            4 => Target::Merge(
                u64::from((self.head >> 4) as u32),
                self.value,
                ((self.head as i64) >> 36) as u64,
            ),
            5 => Target::UnmappedMerge(
                context.section((self.head >> 4) as u32),
                self.value,
                ((self.head as i64) >> 36) as u64,
            ),
            6 => Target::Indirect(
                InputSymbolId::from_usize_unchecked(
                    file(self.head) as usize,
                    (self.head >> 32) as u32 as usize,
                ),
                self.value,
            ),
            7 => Target::Lsda(self.value),
            WIDE => context.wide_identity(self.head >> 4),
            _ => unreachable!("private target tag"),
        }
    }

    #[inline]
    pub fn candidate(self) -> Option<(CandidateId, u64)> {
        (self.head & 15 == 0).then(|| {
            (
                CandidateId::from_usize_unchecked((self.head >> 4) as u32 as usize),
                self.value,
            )
        })
    }

    #[inline]
    pub fn is_wide(self) -> bool {
        self.head & 15 == WIDE
    }

    #[inline]
    pub fn same_static(self, other: Self, context: &TargetContext) -> bool {
        if self.is_wide() || other.is_wide() {
            self.identity(context) == other.identity(context)
        } else {
            self.head == other.head && self.value == other.value
        }
    }

    #[inline]
    pub fn seed(self, context: &TargetContext) -> u64 {
        static_seed(self.identity(context))
    }
}

/// Encode each pushed full view immediately; never build an intermediate rich
/// target vector. The context outlives all hash, equality and persistence work.
pub struct TargetBuilder<'a> {
    values: Vec<CompactTarget>,
    context: &'a TargetContext,
}

impl<'a> TargetBuilder<'a> {
    #[inline]
    pub fn with_capacity(capacity: usize, context: &'a TargetContext) -> Self {
        Self {
            values: Vec::with_capacity(capacity),
            context,
        }
    }
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        self.values.reserve(additional);
    }
    #[inline]
    pub fn push(&mut self, target: Target) {
        self.values
            .push(CompactTarget::from_view(target, self.context));
    }
    #[inline]
    pub fn into_vec(self) -> Vec<CompactTarget> {
        self.values
    }
}

impl std::ops::Deref for TargetBuilder<'_> {
    type Target = [CompactTarget];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

#[inline]
fn static_seed(target: Target) -> u64 {
    match target {
        Target::Cand(_, offset) => h(1, offset),
        Target::Lsda(offset) => h(7, offset),
        Target::Absolute(value, addend) => h(h(2, value), addend),
        Target::Global(id, addend) => h(h(3, id as u64), addend),
        Target::Section(section, offset) => h(
            h(
                h(4, section.file().get() as u64),
                section.section().get() as u64,
            ),
            offset,
        ),
        Target::Merge(namespace, offset, extra) => h(h(h(5, namespace), offset), extra),
        Target::UnmappedMerge(section, offset, extra) => h(
            h(
                h(
                    h(8, section.file().get() as u64),
                    section.section().get() as u64,
                ),
                offset,
            ),
            extra,
        ),
        Target::Indirect(symbol, addend) => h(
            h(h(6, symbol.file.get() as u64), symbol.sym.get() as u64),
            addend,
        ),
    }
}

#[cfg(test)]
mod tests;
