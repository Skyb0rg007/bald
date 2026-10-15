//! Imports whose name the export's symbol does not give: EXPORTAS's. A
//! member says which name the loader looks up by its name type, applied to
//! the symbol it is named for, or by an IMPORT_NAME_EXPORTAS string.

use bald_coff_archive::{IMPORT_NAME_NAME, IMPORT_NAME_NOPREFIX, IMPORT_NAME_UNDECORATE};

/// The name the loader looks up for a member named for `symbol` with
/// `name_type` (llvm's applyNameType): NOPREFIX drops a leading `?`, `@`
/// or `_`, UNDECORATE that and everything from the next `@`.
pub(crate) fn applied(name_type: u16, symbol: &str) -> &str {
    let trimmed = || symbol.strip_prefix(['?', '@', '_']).unwrap_or(symbol);
    match name_type {
        IMPORT_NAME_NOPREFIX => trimmed(),
        IMPORT_NAME_UNDECORATE => {
            let name = trimmed();
            name.split_once('@').map_or(name, |(base, _)| base)
        }
        _ => symbol,
    }
}

/// The name type that makes a member named for `symbol` import `wanted`,
/// tried in llvm's order: on i386 UNDECORATE, then NOPREFIX; then NAME.
pub(crate) fn expressed(symbol: &str, i386: bool, wanted: &str) -> Option<u16> {
    [IMPORT_NAME_UNDECORATE, IMPORT_NAME_NOPREFIX]
        .into_iter()
        .filter(|_| i386)
        .chain([IMPORT_NAME_NAME])
        .find(|&name_type| applied(name_type, symbol) == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_coff_archive::IMPORT_NAME_EXPORTAS;

    #[test]
    fn name_types_apply_as_llvm_applies_them() {
        assert_eq!(applied(IMPORT_NAME_NOPREFIX, "_foo@4"), "foo@4");
        assert_eq!(applied(IMPORT_NAME_UNDECORATE, "@foo@8"), "foo");
        assert_eq!(applied(IMPORT_NAME_UNDECORATE, "?foo@@YAXXZ"), "foo");
        assert_eq!(applied(IMPORT_NAME_EXPORTAS, "_foo"), "_foo");
        assert_eq!(expressed("_foo", true, "foo"), Some(IMPORT_NAME_UNDECORATE));
        assert_eq!(
            expressed("_foo@4", true, "foo@4"),
            Some(IMPORT_NAME_NOPREFIX)
        );
        assert_eq!(expressed("_foo", true, "_foo"), Some(IMPORT_NAME_NAME));
        assert_eq!(expressed("foo", false, "foo"), Some(IMPORT_NAME_NAME));
        assert_eq!(expressed("_foo", false, "foo"), None);
        assert_eq!(expressed("foo", true, "bar"), None);
    }
}
