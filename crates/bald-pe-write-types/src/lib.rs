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
