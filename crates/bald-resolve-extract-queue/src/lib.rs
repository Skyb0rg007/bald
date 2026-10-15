//! A reference queued for the archive-extraction drain, and the definition
//! states it is settled by.

use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, LazyTable, MemberIndex};

pub const NO_DEF: u8 = 0;
pub const WEAK_DEF: u8 = 1;
pub const COMMON_DEF: u8 = 2;
pub const REAL_DEF: u8 = 3;

pub type Cause<'link> = (&'link [u8], WhyReferrer);

/// A queued reference, already resolved to its extraction-table entry.
/// Names absent from the table can never extract a member and are not queued.
#[derive(Clone, Copy)]
pub struct QueueEntry<'table> {
    pub entry: EntryRef<'table>,
    /// The member the reference extracts; for a common, the member whose
    /// real definition upgrades it, if there is one.
    pub member: Option<MemberIndex>,
    pub upgrade_common: bool,
    /// An input read after the archive of `member` made this
    /// plain reference: a definition raised since it was queued settles it.
    pub after_provider: bool,
    /// A hidden, internal or protected reference: only a regular input's
    /// definition settles it.
    pub local: bool,
}

impl<'table> QueueEntry<'table> {
    pub fn new(entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        let (_, any_member, real_member) = entry.state_and_members();
        Self {
            entry,
            member: if upgrade_common {
                real_member
            } else {
                Some(any_member)
            },
            upgrade_common,
            after_provider: false,
            local: false,
        }
    }

    /// A plain reference extracting `member`, as `LazyTable::pick` chose.
    #[inline]
    pub fn picked(entry: EntryRef<'table>, member: MemberIndex) -> Self {
        Self {
            entry,
            member: Some(member),
            upgrade_common: false,
            after_provider: false,
            local: false,
        }
    }

    /// A plain reference from the eager input at position `file`.
    #[inline]
    pub fn reference_from(lazy: &LazyTable, entry: EntryRef<'table>, file: usize) -> Self {
        let member = lazy.pick(entry, file);
        Self {
            after_provider: file > member.index(),
            ..Self::picked(entry, member)
        }
    }

    /// The member a plain reference extracts.
    #[inline]
    pub fn target(&self) -> usize {
        self.member
            .unwrap_or_else(|| self.entry.as_match().member)
            .index()
    }

    /// Whether a reference read after its provider's archive needs nothing
    /// more: a definition raised since settles it.
    #[inline]
    pub fn settled(&self) -> bool {
        let state = if self.local {
            self.entry.regular_state()
        } else {
            self.entry.state_and_members().0
        };
        self.after_provider && state != NO_DEF
    }

    /// Whether a seed reference still needs a provider once every
    /// definition is applied. A hidden or protected one needs a definition
    /// in the output, as in GNU ld and lld, so a shared library's does not
    /// count.
    #[inline]
    pub fn unmet(&self) -> bool {
        if self.local {
            return self.entry.regular_state() == NO_DEF;
        }
        let (state, _, _) = self.entry.state_and_members();
        if self.upgrade_common {
            state != REAL_DEF
        } else {
            state == NO_DEF
        }
    }
}
