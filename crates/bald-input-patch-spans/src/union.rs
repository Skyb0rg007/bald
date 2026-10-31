//! Explicit or compact, invocation-owned unions of relocation windows.
use crate::{PatchWindow, windows_from_union};
use std::ops::Range;

const FOUR_BYTE: usize = 1 << (usize::BITS - 1);

/// Regular disjoint four- or eight-byte windows. Construction checks arithmetic and
/// the final bound; later users still validate against their own contribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegularWindows {
    first: usize,
    stride: usize,
    count: usize,
}

const _: [(); 3 * std::mem::size_of::<usize>()] = [(); std::mem::size_of::<RegularWindows>()];

impl RegularWindows {
    pub fn new(first: usize, stride: usize, count: usize, len: usize) -> Option<Self> {
        Self::with_width(first, stride, count, 8, len)
    }

    pub fn with_width(
        first: usize,
        stride: usize,
        count: usize,
        width: usize,
        len: usize,
    ) -> Option<Self> {
        if !matches!(width, 4 | 8)
            || count & FOUR_BYTE != 0
            || stride < width
            || first
                .checked_add(stride.checked_mul(count.checked_sub(1)?)?)?
                .checked_add(width)?
                > len
        {
            return None;
        }
        Some(Self {
            first,
            stride,
            // Checked geometry bounds the count to at most len / 4, leaving
            // its high bit free without increasing the three-word payload.
            count: count | if width == 4 { FOUR_BYTE } else { 0 },
        })
    }

    #[inline]
    fn width(self) -> usize {
        if self.count & FOUR_BYTE == 0 { 8 } else { 4 }
    }

    #[inline]
    pub fn view(self) -> WindowView<'static> {
        WindowView::Regular(self)
    }
}

/// An explicit union retains its original allocation; a certified regular union
/// needs only three words. Neither form changes which bytes are protected.
#[derive(Default)]
pub enum WindowUnion {
    Explicit(Vec<PatchWindow>),
    Regular(RegularWindows),
    #[default]
    Empty,
}

impl WindowUnion {
    #[inline]
    pub fn from_pairs(pairs: Vec<(usize, usize)>) -> Self {
        Self::Explicit(windows_from_union(pairs))
    }

    #[inline]
    pub fn view(&self) -> WindowView<'_> {
        match self {
            Self::Explicit(windows) => WindowView::Explicit(windows),
            Self::Regular(windows) => WindowView::Regular(*windows),
            Self::Empty => WindowView::Explicit(&[]),
        }
    }

    /// The original allocation, when the union has explicit ranges.
    pub fn explicit(&self) -> Option<&[PatchWindow]> {
        match self {
            Self::Explicit(windows) => Some(windows),
            Self::Regular(_) | Self::Empty => None,
        }
    }

    pub fn explicit_mut(&mut self) -> Option<&mut [PatchWindow]> {
        match self {
            Self::Explicit(windows) => Some(windows),
            Self::Regular(_) | Self::Empty => None,
        }
    }

    /// Materialize only for the existing relaxation/deletion path.
    pub fn into_explicit(self) -> Vec<PatchWindow> {
        match self {
            Self::Explicit(windows) => windows,
            Self::Regular(windows) => windows.view().iter().collect(),
            Self::Empty => Vec::new(),
        }
    }
}

impl From<Vec<PatchWindow>> for WindowUnion {
    fn from(windows: Vec<PatchWindow>) -> Self {
        Self::Explicit(windows)
    }
}

impl FromIterator<PatchWindow> for WindowUnion {
    fn from_iter<T: IntoIterator<Item = PatchWindow>>(iter: T) -> Self {
        Self::Explicit(iter.into_iter().collect())
    }
}

/// A borrowed explicit union or a copy of bounded regular geometry.
#[derive(Clone, Copy)]
pub enum WindowView<'a> {
    Explicit(&'a [PatchWindow]),
    Regular(RegularWindows),
}

impl WindowView<'_> {
    #[inline]
    pub fn len(self) -> usize {
        match self {
            Self::Explicit(windows) => windows.len(),
            Self::Regular(windows) => windows.count & !FOUR_BYTE,
        }
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get(self, index: usize) -> Option<PatchWindow> {
        match self {
            Self::Explicit(windows) => windows.get(index).copied(),
            Self::Regular(windows) => (index < (windows.count & !FOUR_BYTE)).then(|| {
                let start = windows.first + index * windows.stride;
                PatchWindow {
                    start,
                    end: start + windows.width(),
                }
            }),
        }
    }

    #[inline]
    pub fn iter(self) -> impl DoubleEndedIterator<Item = PatchWindow> + ExactSizeIterator {
        (0..self.len()).map(move |index| self.get(index).unwrap())
    }

    /// A subview, with the same bounds contract as slicing an explicit union.
    pub fn slice(self, range: Range<usize>) -> Self {
        assert!(range.start <= range.end && range.end <= self.len());
        if range.is_empty() {
            return Self::Explicit(&[]);
        }
        match self {
            Self::Explicit(windows) => Self::Explicit(&windows[range]),
            Self::Regular(windows) => Self::Regular(RegularWindows {
                first: windows.first + range.start * windows.stride,
                stride: windows.stride,
                count: range.len() | (windows.count & FOUR_BYTE),
            }),
        }
    }

    pub fn partition_point(self, mut predicate: impl FnMut(PatchWindow) -> bool) -> usize {
        let (mut left, mut right) = (0, self.len());
        while left < right {
            let middle = left + (right - left) / 2;
            if predicate(self.get(middle).unwrap()) {
                left = middle + 1;
            } else {
                right = middle;
            }
        }
        left
    }
}
