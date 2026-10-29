//! A reference queued for the archive-extraction drain, and the definition
//! states it is settled by.

pub mod order;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_providers::MemberIndex;
use bald_resolve_lazy_table::{EntryRef, LazyTable};

/// Definition states, in the order a definition overrides another.
pub const NO_DEF: u8 = 0;
pub const WEAK_DEF: u8 = 1;
pub const COMMON_DEF: u8 = 2;
pub const REAL_DEF: u8 = 3;

pub type Cause<'link> = (&'link [u8], WhyReferrer);

/// A definition or reference's exact point within an eager input. Ordinary
/// objects publish definitions at zero; DSOs retain dynsym order. The symbol
/// rank and reference marker occupy the former tuple's padding.
#[derive(Clone, Copy)]
pub struct ReadDefinition<'table> {
    pub input: usize,
    pub state: &'table std::sync::atomic::AtomicU8,
    pub symbol: u32,
    pub value: u8,
    pub reference: bool,
}
impl ReadDefinition<'_> {
    pub fn point(&self) -> (usize, u32) {
        (self.input, self.symbol)
    }
}
const _: [(); 24] = [(); std::mem::size_of::<ReadDefinition<'_>>()];

/// A queued reference, already resolved to its extraction-table entry.
/// Names absent from the table can never extract a member and are not queued.
#[derive(Clone, Copy)]
pub struct QueueEntry<'table> {
    pub entry: EntryRef<'table>,
    /// The member the reference extracts; for a common, the member whose
    /// real definition upgrades it, if there is one.
    pub member: Option<MemberIndex>,
    pub fallback: MemberIndex,
    pub upgrade_common: bool,
    /// An input read after the archive of `member` made this
    /// plain reference: a definition raised since it was queued settles it.
    pub after_provider: bool,
    /// The input shares a group with that archive, which GNU ld scans
    /// again before anything after the group.
    pub in_group: bool,
    /// A hidden, internal or protected reference: only a regular input's
    /// definition settles it.
    pub local: bool,
    /// An explicit -u reference, read before any inputs by LLD.
    pub early: bool,
    pub blocked: bool,
}

impl<'table> QueueEntry<'table> {
    pub fn new(lazy: &LazyTable, entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        let (_, any_member, real_member) = entry.state_and_members(lazy);
        Self {
            entry,
            fallback: any_member,
            member: if upgrade_common {
                real_member
            } else {
                Some(any_member)
            },
            upgrade_common,
            after_provider: false,
            in_group: false,
            local: false,
            early: false,
            blocked: false,
        }
    }

    /// A plain reference extracting `member`, as `LazyTable::pick` chose.
    #[inline]
    pub fn picked(entry: EntryRef<'table>, member: MemberIndex) -> Self {
        Self {
            entry,
            member: Some(member),
            fallback: member,
            upgrade_common: false,
            after_provider: false,
            in_group: false,
            local: false,
            early: false,
            blocked: false,
        }
    }

    /// A plain reference from the eager input at position `file`.
    #[inline]
    pub fn reference_from(lazy: &LazyTable, entry: EntryRef<'table>, file: usize) -> Self {
        let member = lazy.pick(entry, file);
        let after_provider = file > member.index();
        Self {
            after_provider,
            in_group: after_provider && !lazy.order().backward(member.index(), file),
            blocked: lazy.order().blocks(member.index(), file),
            ..Self::picked(entry, member)
        }
    }

    /// The member a plain reference extracts.
    #[inline]
    pub fn target(&self) -> usize {
        self.member.unwrap_or(self.fallback).index()
    }

    /// Whether a reference read after its provider's archive needs nothing
    /// more: a definition raised since settles it.
    #[inline]
    pub fn settled(&self, lazy: &LazyTable) -> bool {
        let state = if self.local {
            self.entry.regular_state(lazy)
        } else {
            self.entry.definition_state(lazy)
        };
        self.blocked || (self.after_provider && state != NO_DEF)
    }
}

const _: [(); 24] = [(); std::mem::size_of::<QueueEntry<'_>>()];
