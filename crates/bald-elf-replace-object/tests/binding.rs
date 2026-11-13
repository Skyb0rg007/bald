use bald_elf_replace_elf::Symbol;
use bald_elf_replace_object::identity::binding;
use bald_elf_types::{STB_GLOBAL, STB_LOCAL, STB_WEAK};

#[test]
fn hidden_localization_preserves_strong_source_binding_only() {
    let source = Symbol { info: STB_GLOBAL << 4, other: 2, ..Symbol::default() };
    let localized = Symbol { info: STB_LOCAL << 4, ..source };
    assert!(binding(source, Some(&localized), false).is_ok());
    assert!(binding(Symbol { info: STB_WEAK << 4, ..source }, Some(&localized), false).is_err());
    // Another input may supply the hidden view of a default-visible strong
    // definition. The retained image's stricter visibility remains valid.
    assert!(binding(Symbol { other: 0, ..source }, Some(&localized), false).is_ok());
    assert!(binding(Symbol { other: 3, ..source }, Some(&localized), false).is_err());
    assert!(binding(source, Some(&Symbol { info: STB_WEAK << 4, ..source }), true).is_err());
    // The records say what the image does not: a weak definition written
    // local stays weak, and one written with its visibility cleared (a GNU
    // link's) may have any.
    assert!(binding(Symbol { info: STB_WEAK << 4, ..source }, Some(&localized), true).is_ok());
    assert!(binding(source, Some(&localized), true).is_err());
    assert!(binding(source, Some(&Symbol { other: 0, ..localized }), false).is_ok());
}
