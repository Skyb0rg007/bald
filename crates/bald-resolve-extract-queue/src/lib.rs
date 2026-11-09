//! A reference queued for the archive-extraction drain, and the definition
//! states it is settled by.

pub mod order;
pub mod repeats;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_providers::MemberIndex;
use bald_resolve_lazy_table::{Definition, EntryRef, LazyTable};

pub type Cause<'link> = (&'link [u8], WhyReferrer);

/// A definition or reference's exact point within an eager input. Ordinary
/// objects publish definitions at zero; DSOs retain dynsym order. The symbol
/// rank and reference marker occupy the former tuple's padding.
#[derive(Clone, Copy)]
pub struct ReadDefinition<'table> {
    pub input: usize,
    pub state: &'table std::sync::atomic::AtomicU8,
    pub symbol: u32,
    pub value: Definition,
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
    /// An expression read needs no archive upgrade once any definition exists.
    pub expression: bool,
    /// LLD script value reads run after undefined-glob extraction.
    pub late_expression: bool,
}

impl<'table> QueueEntry<'table> {
    pub fn new(lazy: &LazyTable, entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        let (_, any_member, real_member) = entry.state_and_members(lazy);
        Self {
            entry,
            fallback: any_member,
            member: if upgrade_common { real_member } else { Some(any_member) },
            upgrade_common,
            after_provider: false,
            in_group: false,
            local: false,
            early: false,
            blocked: false,
            expression: false,
            late_expression: false,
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
            expression: false,
            late_expression: false,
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

    /// LLD common upgrades follow the regular COMMON even when a DSO
    /// supplies the name; ordinary references still see shared definitions.
    #[inline]
    pub fn definition_state(&self, lazy: &LazyTable) -> Definition {
        if self.local || self.upgrade_common && lazy.order().is_lld() {
            self.entry.regular_state(lazy)
        } else {
            self.entry.definition_state(lazy)
        }
    }

    /// Whether a reference read after its provider's archive needs nothing
    /// more: a definition raised since settles it.
    #[inline]
    pub fn settled(&self, lazy: &LazyTable) -> bool {
        let state = self.definition_state(lazy);
        self.blocked
            || lazy.default_blocked(self.entry, self.target())
            || ((self.after_provider || self.expression) && state.is_defined())
    }
}

const _: [(); 24] = [(); std::mem::size_of::<QueueEntry<'_>>()];
