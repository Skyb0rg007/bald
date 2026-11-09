//! Cached symbol-wide facts sharing one byte in each object record.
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
            | (u8::from(symbol.sym_type() == bald_elf_types::STT_TLS) << 4);
    }
    /// Published after the complete parser walks; synthetic records stay unknown.
    #[inline]
    pub fn with_tls_sections(mut self, present: bool) -> Self {
        self.0 = (self.0 & !12) | 8 | (u8::from(present) << 2);
        self
    }
    #[inline]
    pub fn tls_sections(self) -> Option<bool> {
        (self.0 & 8 != 0).then_some(self.0 & 4 != 0)
    }
    #[inline]
    pub fn tls_symbols(self) -> Option<bool> {
        (self.0 & 8 != 0).then_some(self.0 & 16 != 0)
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
