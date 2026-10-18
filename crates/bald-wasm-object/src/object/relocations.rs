//! Parsed relocations use 16-byte records when their addends fit i32.
//! A wide addend promotes the owning object's array without narrowing values.
use super::Reloc;
use std::ops::Range;

#[derive(Clone, Copy)]
pub struct Compact {
    offset: u32,
    index: u32,
    addend: i32,
    kind: u8,
}
impl Compact {
    #[cfg(test)]
    fn encode(r: &Reloc) -> Option<Self> {
        Some(Self {
            offset: r.offset.try_into().ok()?,
            index: r.index,
            addend: r.addend.try_into().ok()?,
            kind: r.kind,
        })
    }
    #[inline]
    fn decode(self) -> Reloc {
        Reloc {
            offset: self.offset as usize,
            index: self.index,
            addend: i64::from(self.addend),
            kind: self.kind,
        }
    }
}

enum Storage {
    Compact(Vec<Compact>),
    Wide(Vec<Reloc>),
}
pub struct Relocations(Storage);
impl Default for Relocations {
    fn default() -> Self {
        Self(Storage::Compact(Vec::new()))
    }
}
impl Relocations {
    pub fn is_compact(&self) -> bool {
        matches!(self.0, Storage::Compact(_))
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn len(&self) -> usize {
        match &self.0 {
            Storage::Compact(v) => v.len(),
            Storage::Wide(v) => v.len(),
        }
    }
    #[cfg(test)]
    fn push(&mut self, r: Reloc) {
        match &mut self.0 {
            Storage::Compact(v) => {
                if let Some(compact) = Compact::encode(&r) {
                    v.push(compact);
                    return;
                }
                let mut wide = Vec::with_capacity(v.capacity().max(v.len() + 1));
                wide.extend(v.iter().map(|r| r.decode()));
                wide.push(r);
                self.0 = Storage::Wide(wide);
            }
            Storage::Wide(v) => v.push(r),
        }
    }
    /// Each relocation of `kind`: its position and index, in order.
    pub(crate) fn each_of_kind(&self, kind: u8, mut f: impl FnMut(usize, u32)) {
        match &self.0 {
            Storage::Compact(v) => (v.iter().enumerate())
                .filter(|(_, r)| r.kind == kind)
                .for_each(|(i, r)| f(i, r.index)),
            Storage::Wide(v) => (v.iter().enumerate())
                .filter(|(_, r)| r.kind == kind)
                .for_each(|(i, r)| f(i, r.index)),
        }
    }
    #[inline]
    pub(crate) fn slice(&self, range: Range<usize>) -> Relocs<'_> {
        match &self.0 {
            Storage::Compact(v) => Relocs(Slice::Compact(&v[range])),
            Storage::Wide(v) => Relocs(Slice::Wide(&v[range])),
        }
    }
}
// Instantiate the complete parser once per representation. The common loop
// then writes directly into one Vec and does not carry promotion state.
pub trait Representation {
    type Record: Clone;
    fn encode(kind: u8, offset: u32, index: u32, addend: i64) -> Option<Self::Record>;
    fn finish(records: Vec<Self::Record>) -> Relocations;
}
pub struct Narrow;
pub struct Wide;
impl Representation for Narrow {
    type Record = Compact;
    #[inline]
    fn encode(kind: u8, offset: u32, index: u32, addend: i64) -> Option<Compact> {
        Some(Compact {
            kind,
            offset,
            index,
            addend: addend.try_into().ok()?,
        })
    }
    fn finish(records: Vec<Compact>) -> Relocations {
        Relocations(Storage::Compact(records))
    }
}
impl Representation for Wide {
    type Record = Reloc;
    #[inline]
    fn encode(kind: u8, offset: u32, index: u32, addend: i64) -> Option<Reloc> {
        Some(Reloc {
            kind,
            offset: offset as usize,
            index,
            addend,
        })
    }
    fn finish(records: Vec<Reloc>) -> Relocations {
        Relocations(Storage::Wide(records))
    }
}

#[derive(Clone, Copy)]
enum Slice<'a> {
    Compact(&'a [Compact]),
    Wide(&'a [Reloc]),
}
#[derive(Clone, Copy)]
pub struct Relocs<'a>(Slice<'a>);
impl<'a> Relocs<'a> {
    pub fn iter(self) -> Iter<'a> {
        self.into_iter()
    }
    /// Visit only the indices of one kind without expanding compact records.
    pub fn each_of_kind(self, kind: u8, mut f: impl FnMut(u32)) {
        match self.0 {
            Slice::Compact(v) => v.iter().filter(|r| r.kind == kind).for_each(|r| f(r.index)),
            Slice::Wide(v) => v.iter().filter(|r| r.kind == kind).for_each(|r| f(r.index)),
        }
    }
}
impl<'a> IntoIterator for Relocs<'a> {
    type Item = Reloc;
    type IntoIter = Iter<'a>;
    fn into_iter(self) -> Iter<'a> {
        Iter(self.0)
    }
}
pub struct Iter<'a>(Slice<'a>);
impl Iterator for Iter<'_> {
    type Item = Reloc;
    #[inline]
    fn next(&mut self) -> Option<Reloc> {
        match &mut self.0 {
            Slice::Compact(v) => {
                let (r, rest) = v.split_first()?;
                *v = rest;
                Some(r.decode())
            }
            Slice::Wide(v) => {
                let (r, rest) = v.split_first()?;
                *v = rest;
                Some(r.clone())
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = match self.0 {
            Slice::Compact(v) => v.len(),
            Slice::Wide(v) => v.len(),
        };
        (len, Some(len))
    }
}
impl ExactSizeIterator for Iter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_and_promoted_arrays_preserve_values() {
        assert_eq!(std::mem::size_of::<Compact>(), 16);
        let mut actual = Relocations::default();
        let mut expected = Vec::new();
        for (i, addend) in [0, i32::MIN as i64, i32::MAX as i64, i64::MIN, i64::MAX, -1]
            .into_iter()
            .enumerate()
        {
            let r = Reloc {
                kind: i as u8,
                offset: u32::MAX as usize - i,
                index: u32::MAX - i as u32,
                addend,
            };
            actual.push(r.clone());
            expected.push(r);
            assert_eq!(matches!(actual.0, Storage::Compact(_)), i < 3);
            for kind in 0..6 {
                let mut indices = Vec::new();
                actual
                    .slice(0..actual.len())
                    .each_of_kind(kind, |index| indices.push(index));
                assert_eq!(
                    indices,
                    expected
                        .iter()
                        .filter(|r| r.kind == kind)
                        .map(|r| r.index)
                        .collect::<Vec<_>>()
                );
            }
            for (a, e) in actual.slice(0..actual.len()).into_iter().zip(&expected) {
                assert_eq!(
                    (a.kind, a.offset, a.index, a.addend),
                    (e.kind, e.offset, e.index, e.addend)
                );
            }
        }
        if usize::BITS > 32 {
            actual.push(Reloc {
                kind: 0,
                offset: u32::MAX as usize + 1,
                index: 0,
                addend: 0,
            });
            assert_eq!(
                actual.slice(6..7).into_iter().next().unwrap().offset,
                u32::MAX as usize + 1
            );
        }
    }
}
