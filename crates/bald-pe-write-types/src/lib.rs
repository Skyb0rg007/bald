//! Shared PE writer output records.

/// Identity of an output section within one PE link.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OutputSectionId(u32);

impl OutputSectionId {
    #[inline]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<OutputSectionId>()];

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
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        const _: [(); 4] = [(); std::mem::size_of::<$name>()];
    };
}

entity_id!(ObjectId);
entity_id!(InputSectionId);
entity_id!(RelocationId);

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
    pub const fn from_indices_unchecked(object: usize, section: usize, relocation: usize) -> Self {
        Self::new(
            InputSectionRef::from_indices_unchecked(object, section),
            RelocationId::from_usize_unchecked(relocation),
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
