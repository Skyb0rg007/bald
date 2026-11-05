//! Zero-cost identities for entities within one Mach-O link.

bald_id::define_u32_id! { pub struct ObjectId; }
bald_id::define_u32_id! { pub struct InputSectionId; }
bald_id::define_u32_id! { pub struct SymbolId; }
bald_id::define_u32_id! { pub struct OutputSectionId; }
bald_id::define_u32_id! { pub struct GlobalId; }
bald_id::define_u32_id! { pub struct LocalGotSlotId; }
bald_id::define_u32_id! { pub struct TlvpSlotId; }
bald_id::define_u32_id! { pub struct PersonalityId; }

impl SymbolId {
    /// Decode the zero-based symbol-table index carried by an extern relocation.
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self::from_u32(raw)
    }
}

impl InputSectionId {
    /// Decode Mach-O's one-based section ordinal used by local relocations.
    #[inline]
    pub const fn from_macho_ordinal(ordinal: u32) -> Option<Self> {
        match ordinal.checked_sub(1) {
            Some(index) => Some(Self::from_u32(index)),
            None => None,
        }
    }
}

/// A Mach-O dylib bind ordinal.
///
/// Positive values are one-based `LC_LOAD_DYLIB` indices, zero names the
/// current image, and negative values select one of dyld's special namespaces.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DylibOrdinal(i64);

impl DylibOrdinal {
    pub const SELF: Self = Self(0);

    #[inline]
    pub const fn from_raw(raw: i64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_load_command_index_unchecked(index: usize) -> Self {
        debug_assert!(index < i64::MAX as usize);
        Self(index as i64 + 1)
    }

    #[inline]
    pub const fn raw(self) -> i64 {
        self.0
    }

    #[inline]
    pub const fn is_special(self) -> bool {
        self.0 < 0
    }
}

const _: [(); 8] = [(); std::mem::size_of::<DylibOrdinal>()];

/// Zero-based output segment index in Mach-O load-command order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OutputSegmentId(u8);

impl OutputSegmentId {
    #[inline]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u8::MAX as usize);
        Self(index as u8)
    }

    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 1] = [(); std::mem::size_of::<OutputSegmentId>()];

/// Zero-based index in an emitted Mach-O symbol table.
///
/// The plus-one representation keeps `Option<OutputSymbolId>` four bytes.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OutputSymbolId(std::num::NonZeroU32);

impl OutputSymbolId {
    #[inline]
    pub fn try_from_index(index: usize) -> Option<Self> {
        u32::try_from(index).ok()?.checked_add(1).and_then(std::num::NonZeroU32::new).map(Self)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0.get() - 1
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<OutputSymbolId>>()];

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AtomId {
    object: ObjectId,
    section: InputSectionId,
}

impl AtomId {
    #[inline]
    pub const fn new(object: ObjectId, section: InputSectionId) -> Self {
        Self { object, section }
    }

    #[inline]
    pub const fn from_indices_unchecked(object: usize, section: usize) -> Self {
        Self::new(ObjectId::from_usize_unchecked(object), InputSectionId::from_usize_unchecked(section))
    }

    #[inline]
    pub const fn object(self) -> ObjectId {
        self.object
    }

    #[inline]
    pub const fn section(self) -> InputSectionId {
        self.section
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InputSymbolId {
    object: ObjectId,
    symbol: SymbolId,
}

impl InputSymbolId {
    #[inline]
    pub const fn new(object: ObjectId, symbol: SymbolId) -> Self {
        Self { object, symbol }
    }

    #[inline]
    pub const fn from_indices_unchecked(object: usize, symbol: usize) -> Self {
        Self::new(ObjectId::from_usize_unchecked(object), SymbolId::from_usize_unchecked(symbol))
    }

    #[inline]
    pub const fn object(self) -> ObjectId {
        self.object
    }

    #[inline]
    pub const fn symbol(self) -> SymbolId {
        self.symbol
    }
}

const _: [(); 8] = [(); std::mem::size_of::<AtomId>()];
const _: [(); 8] = [(); std::mem::size_of::<InputSymbolId>()];

/// How the symbols naming an atom divide between a marked kind and the
/// rest, as they are noted one by one: a losing weak copy, a private name,
/// an address no table marks significant.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Naming {
    /// No symbol names it.
    #[default]
    Unnamed,
    /// Only marked symbols name it.
    Marked,
    /// Some unmarked symbol names it.
    Unmarked,
}

impl Naming {
    /// Note one more symbol naming the atom.
    pub fn note(&mut self, marked: bool) {
        *self = match (*self, marked) {
            (Self::Unnamed | Self::Marked, true) => Self::Marked,
            (Self::Unmarked, _) | (_, false) => Self::Unmarked,
        };
    }

    /// Named, and only by marked symbols.
    pub fn only_marked(self) -> bool {
        self == Self::Marked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_ids_keep_their_domains_distinct() {
        let atom = AtomId::new(ObjectId::from_usize_unchecked(3), InputSectionId::from_usize_unchecked(7));
        let symbol = InputSymbolId::new(ObjectId::from_usize_unchecked(3), SymbolId::from_usize_unchecked(7));

        assert_eq!(atom.object().index(), symbol.object().index());
        assert_eq!(atom.section().index(), 7);
        assert_eq!(symbol.symbol().index(), 7);
        assert_eq!(std::mem::size_of::<OutputSectionId>(), 4);
    }

    #[test]
    fn naming_is_marked_only_while_every_name_is() {
        let mut naming = Naming::default();
        assert!(!naming.only_marked());
        naming.note(true);
        assert!(naming.only_marked());
        naming.note(false);
        naming.note(true);
        assert_eq!(naming, Naming::Unmarked);
    }

    #[test]
    fn macho_section_ordinals_are_one_based() {
        assert_eq!(InputSectionId::from_macho_ordinal(0), None);
        assert_eq!(InputSectionId::from_macho_ordinal(1).unwrap().index(), 0);
        assert_eq!(InputSectionId::from_macho_ordinal(7).unwrap().index(), 6);
    }
}
