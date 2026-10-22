//! Stable provider priority, including names contributed by version aliases.
use bald_resolve_scan_order::ScanOrder;
use std::num::NonZeroU32;
/// A compact optional file index for the extraction table. Encoding
/// `index + 1` lets `Option<MemberIndex>` remain four bytes without reserving
/// a valid raw index as a magic value.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemberIndex(NonZeroU32);

impl MemberIndex {
    #[inline(always)]
    /// # Safety
    /// The caller must prove `index < u32::MAX`.
    pub unsafe fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        // SAFETY: the phase-entry check proves `index + 1` is in
        // `1..=u32::MAX`, so the compact optional representation is non-zero.
        Self(unsafe { NonZeroU32::new_unchecked(index as u32 + 1) })
    }

    /// Input `index`, unless it is past what the table can index.
    pub fn new(index: usize) -> Option<Self> {
        u32::try_from(index + 1)
            .ok()
            .and_then(NonZeroU32::new)
            .map(Self)
    }

    #[inline]
    pub fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<MemberIndex>>()];

#[derive(Clone, Copy)]
pub struct Metadata {
    pub any_member: MemberIndex,
    pub real_member: Option<MemberIndex>,
}
#[derive(Clone, Copy)]
pub struct Provider {
    pub member: MemberIndex,
    pub strong: Option<MemberIndex>,
}

/// Add a provider in input order, preserving the first member of each archive.
/// The boolean records multiple providers inside one archive.
#[inline]
pub fn insert(
    order: &ScanOrder,
    list: &mut Vec<Provider>,
    member: MemberIndex,
    real: bool,
) -> bool {
    let archive = order.archive_start(member.index());
    // Ordinary construction appends archives in order. Only late aliases
    // need a search or insertion before the tail.
    let position = if let Some(last) = list.last() {
        if order.archive_start(last.member.index()) == archive {
            Ok(list.len() - 1)
        } else if member.index() > last.member.index() {
            Err(list.len())
        } else {
            list.binary_search_by_key(&archive, |p| order.archive_start(p.member.index()))
        }
    } else {
        Err(0)
    };
    match position {
        Ok(index) => {
            let prior = &mut list[index];
            let duplicate = prior.member != member;
            if member.index() < prior.member.index() {
                prior.member = member;
            }
            if real && prior.strong.is_none_or(|old| member.index() < old.index()) {
                prior.strong = Some(member);
            }
            duplicate
        }
        Err(index) => {
            list.insert(
                index,
                Provider {
                    member,
                    strong: real.then_some(member),
                },
            );
            false
        }
    }
}

pub fn metadata(list: &[Provider]) -> Metadata {
    Metadata {
        any_member: list[0].member,
        real_member: list
            .iter()
            .filter_map(|p| p.strong)
            .min_by_key(|m| m.index()),
    }
}

#[inline]
pub fn first(order: &ScanOrder, metadata: Metadata) -> Provider {
    Provider {
        member: metadata.any_member,
        strong: metadata.real_member.filter(|real| {
            order.archive_start(real.index()) == order.archive_start(metadata.any_member.index())
        }),
    }
}
