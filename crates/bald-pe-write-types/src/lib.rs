//! Shared PE writer output records.

bald_id::define_u32_id! {
    #[derive(Default)]
    /// Identity of an output section within one PE link.
    pub struct OutputSectionId;
}
bald_id::define_u32_id! { pub struct ObjectId; }
bald_id::define_u32_id! { pub struct InputSectionId; }
bald_id::define_u32_id! { pub struct RelocationId; }

/// Object-qualified identity of one COFF input section.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InputSectionRef {
    object: ObjectId,
    section: InputSectionId,
}

impl InputSectionRef {
    #[inline]
    const fn new(object: ObjectId, section: InputSectionId) -> Self {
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
    const fn new(input: InputSectionRef, relocation: RelocationId) -> Self {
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

/// GNU ld's i386 stdcall export options.
#[derive(Clone, Copy, Debug)]
pub struct StdcallExports {
    /// `--kill-at`: export `name@N` as `name`.
    pub kill_at: bool,
    /// `--add-stdcall-alias`: export `name@N` as `name` too.
    pub add_alias: bool,
    /// `--enable-stdcall-fixup` (the default): an export of `name` may
    /// name the only `_name@N` defined.
    pub fixup: bool,
}

impl Default for StdcallExports {
    fn default() -> Self {
        Self {
            kill_at: false,
            add_alias: false,
            fixup: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExportSymbol {
    pub name: String,
    /// The local symbol it exports, unless it forwards: an i386 import
    /// library names its import by it.
    pub symbol: Option<String>,
    pub ordinal: u16,
    pub is_data: bool,
    /// Omit this export from the name-pointer table; consumers bind by ordinal.
    pub noname: bool,
    /// Keep the DLL export but omit it from generated import libraries.
    pub private: bool,
    /// Loader destination for a forwarded export (`MODULE.symbol`).
    pub forwarder: Option<String>,
}
