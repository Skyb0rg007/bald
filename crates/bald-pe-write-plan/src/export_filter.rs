//! One automatic-export predicate shared by GC, safe ICF and export emission.
#[derive(Clone, Copy, Default)]
pub struct AutoExportFilter<'a> {
    pub symbols: &'a [String],
    pub libraries: &'a [String],
}
impl AutoExportFilter<'_> {
    pub fn is_empty(self) -> bool {
        self.symbols.is_empty() && self.libraries.is_empty()
    }
    pub fn allows(self, object: &str, symbol: &[u8]) -> bool {
        if self.symbols.iter().any(|name| name.as_bytes() == symbol)
            || !bald_pe_auto_export::default_allows(object, symbol)
        {
            return false;
        }
        if object.ends_with(')')
            && !self.libraries.is_empty()
            && let Some((archive, _)) = object.rsplit_once('(')
        {
            let basename = archive.rsplit(['/', '\\']).next().unwrap_or(archive);
            if self
                .libraries
                .iter()
                .any(|name| name == "ALL" || name == basename || name == archive)
            {
                return false;
            }
        }
        true
    }
}
