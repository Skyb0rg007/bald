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
        CompactTarget {
            tag: 8,
            aux: 0,
            first: index,
            second: 0,
        }
    }
}

/// Copy records have no element destructor. Pool indices are never identities,
/// hashes or persisted fields, so this type deliberately has no bare equality.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompactTarget {
    tag: u32,
    aux: u32,
    first: u64,
    second: u64,
}

const _: [(); 24] = [(); std::mem::size_of::<CompactTarget>()];

fn pair(file: u32, item: u32) -> u64 {
    (u64::from(file) << 32) | u64::from(item)
}

impl CompactTarget {
    #[inline(always)]
    pub fn from_view(target: Target, context: &TargetContext) -> Self {
        let (tag, aux, first, second) = match target {
            Target::Cand(id, offset) => (0, id.index() as u32, offset, 0),
            Target::Absolute(value, addend) => (1, 0, value, addend),
            Target::Global(id, addend) => (2, id, addend, 0),
            Target::Section(id, offset) => {
                (3, 0, pair(id.file().get(), id.section().get()), offset)
            }
            Target::Merge(namespace, offset, extra) => {
                let Ok(namespace) = u32::try_from(namespace) else {
                    return context.store(target);
                };
                (4, namespace, offset, extra)
            }
            Target::UnmappedMerge(id, offset, extra) => {
                let Some(ordinal) = context.ordinal(id) else {
                    return context.store(target);
                };
                (5, ordinal, offset, extra)
            }
            Target::Indirect(id, addend) => (6, 0, pair(id.file.get(), id.sym.get()), addend),
            Target::Lsda(offset) => (7, 0, offset, 0),
        };
        Self {
            tag,
            aux,
            first,
            second,
        }
    }

    #[inline]
    pub fn identity(self, context: &TargetContext) -> Target {
        match self.tag {
            0 => Target::Cand(
                CandidateId::from_usize_unchecked(self.aux as usize),
                self.first,
            ),
            1 => Target::Absolute(self.first, self.second),
            2 => Target::Global(self.aux, self.first),
            3 => Target::Section(
                InputSectionId::from_usize_unchecked(
                    (self.first >> 32) as usize,
                    self.first as u32 as usize,
                ),
                self.second,
            ),
            4 => Target::Merge(u64::from(self.aux), self.first, self.second),
            5 => Target::UnmappedMerge(context.section(self.aux), self.first, self.second),
            6 => Target::Indirect(
                InputSymbolId::from_usize_unchecked(
                    (self.first >> 32) as usize,
                    self.first as u32 as usize,
                ),
                self.second,
            ),
            7 => Target::Lsda(self.first),
            8 => context.wide_identity(self.first),
            _ => unreachable!("private target tag"),
        }
    }

    #[inline]
    pub fn candidate(self) -> Option<(CandidateId, u64)> {
        (self.tag == 0).then(|| {
            (
                CandidateId::from_usize_unchecked(self.aux as usize),
                self.first,
            )
        })
    }

    #[inline]
    pub fn is_wide(self) -> bool {
        self.tag == 8
    }

    #[inline]
    pub fn same_static(self, other: Self, context: &TargetContext) -> bool {
        if self.is_wide() || other.is_wide() {
            self.identity(context) == other.identity(context)
        } else {
            self.tag == other.tag
                && self.aux == other.aux
                && self.first == other.first
                && self.second == other.second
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
