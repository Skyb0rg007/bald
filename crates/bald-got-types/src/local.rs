//! A bounded index for dense address demands from one input symbol namespace.
use crate::{GotEntry, GotTarget, NO_ADDRESS};
use bald_input_types::FileId;
#[derive(Clone)]
pub(super) struct Slots {
    file: FileId,
    first: usize,
    pub values: Vec<u64>,
}
impl Slots {
    pub fn new(sample: &[GotEntry]) -> Option<Self> {
        let GotEntry::Addr(GotTarget::Local(file, first)) = *sample.first()? else { return None };
        let (mut first, mut last) = (first.index(), first.index());
        for entry in sample {
            let GotEntry::Addr(GotTarget::Local(owner, symbol)) = *entry else { return None };
            if owner != file {
                return None;
            }
            first = first.min(symbol.index());
            last = last.max(symbol.index());
        }
        let span = last.checked_sub(first)?.checked_add(1)?;
        (span <= sample.len().saturating_mul(4)).then(|| Self { file, first, values: vec![NO_ADDRESS; span] })
    }
    #[inline(always)]
    fn index(&self, target: GotTarget) -> Option<usize> {
        let GotTarget::Local(file, symbol) = target else { return None };
        (file == self.file).then(|| symbol.index().wrapping_sub(self.first))
    }
    #[inline(always)]
    pub fn get(&self, target: GotTarget) -> Option<&u64> {
        self.values.get(self.index(target)?)
    }
    #[inline]
    pub fn get_mut(&mut self, target: GotTarget) -> Option<&mut u64> {
        let index = self.index(target)?;
        self.values.get_mut(index)
    }
}

/// Both dense namespaces share the table's existing nullable index pointer.
#[derive(Clone)]
pub(super) enum Addresses {
    Global(Vec<u64>),
    Local(Slots),
    ThreadOffsets(Vec<u64>),
}
impl Addresses {
    #[inline(always)]
    pub fn get(&self, target: GotTarget) -> Option<&u64> {
        match (self, target) {
            (Self::Global(values), GotTarget::Global(global)) => values.get(global.index()),
            (Self::Local(slots), target) => slots.get(target),
            _ => None,
        }
    }
    #[inline]
    pub fn get_mut(&mut self, target: GotTarget) -> Option<&mut u64> {
        match (self, target) {
            (Self::Global(values), GotTarget::Global(global)) => values.get_mut(global.index()),
            (Self::Local(slots), target) => slots.get_mut(target),
            _ => None,
        }
    }
    #[inline(always)]
    pub fn thread_offset(&self, global: crate::GlobalId) -> Option<&u64> {
        match self {
            Self::ThreadOffsets(values) => values.get(global.index()),
            Self::Global(_) | Self::Local(_) => None,
        }
    }
    #[inline]
    pub fn thread_offset_mut(&mut self, global: crate::GlobalId) -> Option<&mut u64> {
        match self {
            Self::ThreadOffsets(values) => values.get_mut(global.index()),
            Self::Global(_) | Self::Local(_) => None,
        }
    }
    pub fn values_mut(&mut self) -> &mut Vec<u64> {
        match self {
            Self::Global(values) | Self::ThreadOffsets(values) => values,
            Self::Local(slots) => &mut slots.values,
        }
    }
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Global(values) | Self::ThreadOffsets(values) => values.len(),
            Self::Local(slots) => slots.values.len(),
        }
    }
}
