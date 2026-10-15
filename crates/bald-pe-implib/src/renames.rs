//! Imports whose name the export's symbol does not give: lld-link's `.def`
//! `name == other`, EXPORTAS, and GNU ld's `name == other`. A member says
//! which name the loader looks up by its name type, applied to the symbol
//! it is named for, or by an IMPORT_NAME_EXPORTAS string; lld-link 23
//! (llvm's writeImportLibrary) also lets a weak alias stand for an import
//! another member already makes.

use bald_coff_archive::{IMPORT_NAME_NAME, IMPORT_NAME_NOPREFIX, IMPORT_NAME_UNDECORATE};
use bald_coff_types::{
    IMAGE_SCN_LNK_INFO, IMAGE_SCN_LNK_REMOVE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};

const IMAGE_WEAK_EXTERN_SEARCH_ALIAS: u8 = 3;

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

/// An object, as llvm's createWeakExternal writes it, whose `alias` is a
/// weak external standing for `target`: an empty `.drectve` section and
/// the symbols `@comp.id`, `@feat.00`, `target` and `alias`.
pub(crate) fn weak_alias(machine: u16, target: &str, alias: &str) -> Vec<u8> {
    const SYMBOLS: u32 = 5;
    let mut out = Vec::with_capacity(20 + 40 + 18 * 5 + 4 + target.len() + alias.len() + 2);
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // sections
    out.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    out.extend_from_slice(&(20u32 + 40).to_le_bytes()); // symbol table
    out.extend_from_slice(&SYMBOLS.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // optional header
    out.extend_from_slice(&0u16.to_le_bytes()); // characteristics
    out.extend_from_slice(b".drectve");
    out.extend_from_slice(&[0; 28]);
    out.extend_from_slice(&(IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE).to_le_bytes());
    let symbol = |out: &mut Vec<u8>, name: [u8; 8], section: u16, class: u8, aux: u8| {
        out.extend_from_slice(&name);
        out.extend_from_slice(&0u32.to_le_bytes()); // value
        out.extend_from_slice(&section.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // type
        out.push(class);
        out.push(aux);
    };
    let in_strings = |offset: usize| {
        let mut name = [0; 8];
        name[4..].copy_from_slice(&(offset as u32).to_le_bytes());
        name
    };
    symbol(&mut out, *b"@comp.id", 0xffff, IMAGE_SYM_CLASS_STATIC, 0);
    symbol(&mut out, *b"@feat.00", 0xffff, IMAGE_SYM_CLASS_STATIC, 0);
    symbol(&mut out, in_strings(4), 0, IMAGE_SYM_CLASS_EXTERNAL, 0);
    let alias_offset = 4 + target.len() + 1;
    symbol(
        &mut out,
        in_strings(alias_offset),
        0,
        IMAGE_SYM_CLASS_WEAK_EXTERNAL,
        1,
    );
    // The auxiliary record: the target's index (2), searched as an alias.
    let mut aux = [0u8; 18];
    aux[0] = 2;
    aux[4] = IMAGE_WEAK_EXTERN_SEARCH_ALIAS;
    out.extend_from_slice(&aux);
    let strings = (alias_offset + alias.len() + 1) as u32;
    out.extend_from_slice(&strings.to_le_bytes());
    for name in [target, alias] {
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    out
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

    #[test]
    fn weak_aliases_are_laid_out_as_llvm_writes_them() {
        let object = weak_alias(0x8664, "bar", "foo");
        assert_eq!(object.len(), 0xa2);
        assert_eq!(&object[0x96..], b"\x0c\0\0\0bar\0foo\0");
        assert_eq!(&object[0x80..0x84], b"\0\0\x69\x01");
    }
}
