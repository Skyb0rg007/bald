// Cached symbol-wide facts and backend provenance share one byte per object.
#[derive(Clone, Copy, Default)]
pub struct SymbolFeatures(u8);
impl SymbolFeatures {
    pub const fn new(ifunc: bool, large_offset: bool) -> Self {
        Self(ifunc as u8 | ((large_offset as u8) << 1))
    }
    #[inline]
    pub fn observe(&mut self, symbol: &bald_elf_abi::Sym) {
        self.0 |= u8::from(symbol.sym_type() == bald_elf_types::STT_GNU_IFUNC)
            | (u8::from(symbol.st_value >= (1u64 << 31) - (16 << 20)) << 1)
            | (u8::from(symbol.sym_type() == bald_elf_types::STT_TLS) << 4)
            | (u8::from(symbol.is_common()) << 6);
    }
    /// Whether any symbol is COMMON, once the complete parser has walked
    /// the table (see [`SymbolFeatures::with_tls_sections`]); unknown otherwise.
    #[inline]
    pub fn commons(self) -> Option<bool> {
        (self.0 & 8 != 0).then_some(self.0 & 64 != 0)
    }
    /// Published after the complete parser walks; synthetic records stay unknown.
    #[inline]
    pub fn with_tls_sections(mut self, present: bool) -> Self {
        self.0 = (self.0 & !12) | 8 | (u8::from(present) << 2);
        self
    }
    /// Published with [`SymbolFeatures::with_tls_sections`] by the complete parser.
    #[inline]
    pub fn with_purecode_sections(mut self, present: bool) -> Self {
        self.0 = (self.0 & !128) | (u8::from(present) << 7);
        self
    }
    /// Whether any section is execute-only, once the complete parser walked them.
    #[inline]
    pub fn purecode_sections(self) -> Option<bool> {
        (self.0 & 8 != 0).then_some(self.0 & 128 != 0)
    }
    #[inline]
    pub fn tls_sections(self) -> Option<bool> {
        (self.0 & 8 != 0).then_some(self.0 & 4 != 0)
    }
    #[inline]
    pub fn tls_symbols(self) -> Option<bool> {
        (self.0 & 8 != 0).then_some(self.0 & 16 != 0)
    }
    pub fn mark_lto_generated(&mut self) {
        self.0 |= 32;
    }
    pub const fn lto_generated(self) -> bool {
        self.0 & 32 != 0
    }
    #[inline]
    pub const fn has_ifunc(self) -> bool {
        self.0 & 1 != 0
    }
    #[inline]
    pub const fn has_large_offset(self) -> bool {
        self.0 & 2 != 0
    }
}
