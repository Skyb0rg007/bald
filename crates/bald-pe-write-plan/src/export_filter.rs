//! One automatic-export predicate shared by GC, safe ICF and export emission.
#[derive(Clone, Copy, Debug, Default)]
pub struct AutoExportFilter<'a> {
    pub symbols: &'a [String],
    pub libraries: &'a [String],
    /// GNU ld's `--exclude-modules-for-implib`: objects, by the name the
    /// command line gave (an archive member by its own name).
    pub modules: &'a [String],
}
impl AutoExportFilter<'_> {
    pub fn is_empty(self) -> bool {
        self.symbols.is_empty() && self.libraries.is_empty() && self.modules.is_empty()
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
        if !self.modules.is_empty() && self.module(object) {
            return false;
        }
        true
    }

    /// Whether `object` is one of the modules.
    pub fn module(self, object: &str) -> bool {
        let member = object
            .strip_suffix(')')
            .and_then(|inner| inner.rsplit_once('(').map(|(_, member)| member));
        (self.modules.iter()).any(|name| name == object || Some(name.as_str()) == member)
    }
}
