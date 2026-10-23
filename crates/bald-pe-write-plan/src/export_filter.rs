//! One automatic-export predicate shared by GC, safe ICF and export emission.
#[derive(Clone, Copy, Debug, Default)]
pub struct AutoExportFilter<'a> {
    pub symbols: &'a [String],
    pub libraries: &'a [String],
    /// GNU ld's `--exclude-modules-for-implib`: objects, by the name the
    /// command line gave (an archive member by its own name).
    pub modules: &'a [String],
    /// GNU ld's `--version-script`: a name it makes local is no automatic
    /// export. GNU matches i386 names without their leading underscore.
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub i386: bool,
    /// GNU ld's `--no-default-excludes`: only imports stay unexported.
    pub no_default_excludes: bool,
}
impl AutoExportFilter<'_> {
    pub fn is_empty(self) -> bool {
        self.symbols.is_empty()
            && self.libraries.is_empty()
            && self.modules.is_empty()
            && self.version_script.is_none()
    }
    pub fn allows(self, object: &str, symbol: &[u8]) -> bool {
        let excluded = self.symbols.iter().any(|name| name.as_bytes() == symbol)
            || self.i386 && !self.symbols.is_empty() && {
                let c_name = symbol.strip_prefix(b"_").unwrap_or(symbol);
                let plain = c_name
                    .iter()
                    .rposition(|&c| c == b'@')
                    .filter(|&at| at > 0 && c_name[at + 1..].iter().all(u8::is_ascii_digit))
                    .map_or(c_name, |at| &c_name[..at]);
                self.symbols
                    .iter()
                    .any(|name| [c_name, plain].contains(&name.as_bytes()))
            };
        if excluded
            || (!self.no_default_excludes
                && !bald_pe_auto_export::default_allows(object, symbol, self.i386))
            || symbol.starts_with(b"__imp_")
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
        if let Some(script) = self.version_script {
            let name = match symbol.strip_prefix(b"_") {
                Some(name) if self.i386 => name,
                _ => symbol,
            };
            return script.classify(name).is_some();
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
