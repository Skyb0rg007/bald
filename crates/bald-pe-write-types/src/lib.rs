//! Shared PE writer output records.

/// Identity of an output section within one PE link.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OutputSectionId(u32);

impl OutputSectionId {
    #[inline]
    pub fn from_usize(index: usize) -> Self {
        Self(u32::try_from(index).expect("too many PE output sections"))
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<OutputSectionId>()];

macro_rules! entity_id {
    ($name:ident, $too_many:literal) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u32);

        impl $name {
            #[inline]
            pub fn from_usize(index: usize) -> Self {
                debug_assert!(u32::try_from(index).is_ok(), $too_many);
                Self(index as u32)
            }

            #[inline]
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        const _: [(); 4] = [(); std::mem::size_of::<$name>()];
    };
}

entity_id!(ObjectId, "too many PE input objects");
entity_id!(InputSectionId, "too many sections in a PE input object");
entity_id!(RelocationId, "too many relocations in a PE input section");

/// Object-qualified identity of one COFF input section.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InputSectionRef {
    object: ObjectId,
    section: InputSectionId,
}

impl InputSectionRef {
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

const _: [(); 8] = [(); std::mem::size_of::<InputSectionRef>()];

/// Stable identity of one relocation site within the current PE link.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RelocationSite {
    input: InputSectionRef,
    relocation: RelocationId,
}

impl RelocationSite {
    #[inline]
    pub const fn new(input: InputSectionRef, relocation: RelocationId) -> Self {
        Self { input, relocation }
    }

    #[inline]
    pub fn from_indices(object: usize, section: usize, relocation: usize) -> Self {
        Self::new(
            InputSectionRef::from_indices(object, section),
            RelocationId::from_usize(relocation),
        )
    }
}

const _: [(); 12] = [(); std::mem::size_of::<RelocationSite>()];

#[derive(Clone, Debug)]
pub struct ExportSymbol {
    pub name: String,
    pub ordinal: u16,
    pub is_data: bool,
    /// Omit this export from the name-pointer table; consumers bind by ordinal.
    pub noname: bool,
    /// Keep the DLL export but omit it from generated import libraries.
    pub private: bool,
    /// Loader destination for a forwarded export (`MODULE.symbol`).
    pub forwarder: Option<String>,
}
