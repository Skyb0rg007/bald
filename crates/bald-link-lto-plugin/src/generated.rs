//! Metadata carried only by a completed LTO compilation.

#[derive(Default)]
pub struct Objects<'link> {
    pub start: usize,
    pub count: usize,
    pub metadata: Option<Box<Metadata<'link>>>,
}
#[derive(Default)]
pub struct Metadata<'link> {
    pub insertion_symbols:
        Vec<(&'link str, &'link [bald_input_types::LazySym<'link>], &'link [bald_input_types::GsymMeta])>,
    pub reads: Option<Box<bald_lto_extraction_history::reads::ReadOrder<'link>>>,
    pub ir: Option<Box<bald_lto_abi::IrFacts>>,
    /// End of the original scan, where compiler-added references are first read.
    pub library_rescan: Option<usize>,
    pub rescan_original: bool,
    pub references: Vec<String>,
    /// Original claimed positions for names queried by GNU script PROVIDEs.
    pub script_provided: Option<Vec<(Vec<u8>, usize)>>,
    pub script_symbols: Vec<(Vec<u8>, usize, bool)>,
    /// Those names no claimed IR defines.
    pub undefined: Vec<bald_script_name::Name>,
    /// Definitions checked before internalization by LLD's version scripts.
    pub version_definitions: Vec<&'link [u8]>,
}
impl<'link> Objects<'link> {
    /// Version checking without a completed plugin must not fabricate IR history.
    pub fn uncompiled(version_definitions: Vec<&'link [u8]>) -> Self {
        Self {
            metadata: (!version_definitions.is_empty())
                .then(|| Box::new(Metadata { version_definitions, ..Default::default() })),
            ..Default::default()
        }
    }

    pub fn ir(&self) -> Option<&bald_lto_abi::IrFacts> {
        // Completed metadata verifies original IR names even without settled bindings.
        static EMPTY: bald_lto_abi::IrFacts = bald_lto_abi::IrFacts::EMPTY;
        self.metadata.as_ref().map(|m| m.ir.as_deref().unwrap_or(&EMPTY))
    }
    #[inline]
    pub fn library_rescan(&self) -> Option<usize> {
        self.metadata.as_ref().and_then(|m| m.library_rescan)
    }
    pub fn rescan_original(&self) -> bool {
        self.metadata.as_ref().is_some_and(|m| m.rescan_original)
    }
    #[inline]
    pub fn references(&self) -> &[String] {
        self.metadata.as_ref().map_or(&[], |m| &m.references)
    }
    #[inline]
    pub fn undefined(&self) -> &[bald_script_name::Name] {
        self.metadata.as_ref().map_or(&[], |m| &m.undefined)
    }
    #[inline]
    pub fn version_definitions(&self) -> &[&'link [u8]] {
        self.metadata.as_ref().map_or(&[], |m| &m.version_definitions)
    }
}
