//! Zero-cost identities for entities within one Mach-O link.

macro_rules! entity_id {
    ($name:ident, $too_many:literal) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u32);

        impl $name {
            #[inline]
            pub fn from_usize(index: usize) -> Self {
                Self(u32::try_from(index).expect($too_many))
            }

            #[inline]
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        const _: [(); 4] = [(); std::mem::size_of::<$name>()];
    };
}

entity_id!(ObjectId, "too many Mach-O objects");
entity_id!(InputSectionId, "too many sections in a Mach-O object");
entity_id!(SymbolId, "too many symbols in a Mach-O object");
entity_id!(OutputSectionId, "too many Mach-O output sections");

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
    pub fn from_indices(object: usize, section: usize) -> Self {
        Self::new(
            ObjectId::from_usize(object),
            InputSectionId::from_usize(section),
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
    pub fn from_indices(object: usize, symbol: usize) -> Self {
        Self::new(ObjectId::from_usize(object), SymbolId::from_usize(symbol))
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
        let atom = AtomId::new(ObjectId::from_usize(3), InputSectionId::from_usize(7));
        let symbol = InputSymbolId::new(ObjectId::from_usize(3), SymbolId::from_usize(7));

        assert_eq!(atom.object().index(), symbol.object().index());
        assert_eq!(atom.section().index(), 7);
        assert_eq!(symbol.symbol().index(), 7);
        assert_eq!(std::mem::size_of::<OutputSectionId>(), 4);
    }
}
