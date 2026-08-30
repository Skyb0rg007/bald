//! Zero-cost identities for entities within one Mach-O link.

macro_rules! entity_id {
    ($name:ident) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u32);

        impl $name {
            #[inline]
            pub const fn from_usize_unchecked(index: usize) -> Self {
                debug_assert!(index <= u32::MAX as usize);
                Self(index as u32)
            }

            #[inline]
            pub const fn raw(self) -> u32 {
                self.0
            }

            #[inline]
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        const _: [(); 4] = [(); std::mem::size_of::<$name>()];
    };
}

entity_id!(ObjectId);
entity_id!(InputSectionId);
entity_id!(SymbolId);
entity_id!(OutputSectionId);
entity_id!(GlobalId);
entity_id!(LocalGotSlotId);
entity_id!(TlvpSlotId);
entity_id!(PersonalityId);

impl SymbolId {
    /// Decode the zero-based symbol-table index carried by an extern relocation.
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }
}

impl InputSectionId {
    /// Decode Mach-O's one-based section ordinal used by local relocations.
    #[inline]
    pub const fn from_macho_ordinal(ordinal: u32) -> Option<Self> {
        match ordinal.checked_sub(1) {
            Some(index) => Some(Self(index)),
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
        u32::try_from(index)
            .ok()?
            .checked_add(1)
            .and_then(std::num::NonZeroU32::new)
            .map(Self)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0.get() - 1
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.raw() as usize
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
        Self::new(
            ObjectId::from_usize_unchecked(object),
            InputSectionId::from_usize_unchecked(section),
        )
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
        Self::new(
            ObjectId::from_usize_unchecked(object),
            SymbolId::from_usize_unchecked(symbol),
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_ids_keep_their_domains_distinct() {
        let atom = AtomId::new(
            ObjectId::from_usize_unchecked(3),
            InputSectionId::from_usize_unchecked(7),
        );
        let symbol = InputSymbolId::new(
            ObjectId::from_usize_unchecked(3),
            SymbolId::from_usize_unchecked(7),
        );

        assert_eq!(atom.object().index(), symbol.object().index());
        assert_eq!(atom.section().index(), 7);
        assert_eq!(symbol.symbol().index(), 7);
        assert_eq!(std::mem::size_of::<OutputSectionId>(), 4);
    }

    #[test]
    fn macho_section_ordinals_are_one_based() {
        assert_eq!(InputSectionId::from_macho_ordinal(0), None);
        assert_eq!(InputSectionId::from_macho_ordinal(1).unwrap().index(), 0);
        assert_eq!(InputSectionId::from_macho_ordinal(7).unwrap().index(), 6);
    }
}
