//! One automatic-export predicate shared by GC, safe ICF and export emission.
#[derive(Clone, Copy, Debug, Default)]
pub struct AutoExportFilter<'a> {
    pub lld: bool,
    pub eager_members: Option<&'a rustc_hash::FxHashSet<String>>,
    pub symbols: &'a [String],
    pub excluded_bytes: &'a [Vec<u8>],
    pub raw_symbols: Option<&'a rustc_hash::FxHashSet<Vec<u8>>>,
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
            && self.excluded_bytes.is_empty()
            && self.raw_symbols.is_none_or(|symbols| symbols.is_empty())
            && self.libraries.is_empty()
            && self.modules.is_empty()
            && self.version_script.is_none()
    }
    pub fn allows(self, object: &str, symbol: &[u8]) -> bool {
        let c_name = if self.i386 {
            symbol.strip_prefix(b"_").unwrap_or(symbol)
        } else {
            symbol
        };
        let excluded = !(self.lld && self.i386 && !symbol.starts_with(b"_"))
            && (self.symbols.iter().any(|name| name.as_bytes() == c_name)
                || self
                    .excluded_bytes
                    .iter()
                    .any(|name| name.as_slice() == c_name));
        if excluded
            || symbol.starts_with(b"__imp_")
            || self
                .raw_symbols
                .is_some_and(|symbols| symbols.contains(symbol))
        {
            return false;
        }
        if !self.no_default_excludes && !crate::default_allows(object, symbol, self.i386) {
            let eager = self.lld
                && object.ends_with(')')
                && self
                    .eager_members
                    .is_some_and(|members| members.contains(object));
            if !eager || !crate::default_allows_for(object, symbol, self.i386, true) {
                return false;
            }
        }
        if object.ends_with(')')
            && !self.libraries.is_empty()
            && let Some((archive, _)) = object.rsplit_once('(')
        {
            let basename = archive.rsplit(['/', '\\']).next().unwrap_or(archive);
            if self
                .libraries
                .iter()
                .any(|name| name == "ALL" || name == basename || self.lld && name == archive)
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

/// Eager whole-archive members have object-file export eligibility in LLD.
/// Ordinary links keep an empty set and allocate no name storage here.
pub fn eager_members(paths: &[std::path::PathBuf], lld: bool) -> rustc_hash::FxHashSet<String> {
    if !lld {
        return rustc_hash::FxHashSet::default();
    }
    paths
        .iter()
        .filter(|path| lld && path.to_str().is_some_and(|name| name.ends_with(')')))
        .map(|path| bald_input_name::stable_input_name(&path.to_string_lossy()).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::AutoExportFilter;
    #[test]
    fn gnu_excluded_libraries_compare_only_basenames() {
        let libraries = vec!["./libapi.a".to_owned()];
        let filter = AutoExportFilter {
            libraries: &libraries,
            ..Default::default()
        };
        assert!(filter.allows("./libapi.a(api.o)", b"api"));
        assert!(
            !AutoExportFilter {
                lld: true,
                ..filter
            }
            .allows("./libapi.a(api.o)", b"api")
        );
        let libraries = vec!["libapi.a".to_owned()];
        assert!(
            !AutoExportFilter {
                libraries: &libraries,
                ..filter
            }
            .allows("./libapi.a(api.o)", b"api")
        );
    }
}
