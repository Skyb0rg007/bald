use bald_elf_replace_elf::Symbol;
use bald_elf_replace_object::identity::binding;
use bald_elf_types::{STB_GLOBAL, STB_LOCAL, STB_WEAK};

#[test]
fn hidden_localization_preserves_strong_source_binding_only() {
    let source = Symbol { info: STB_GLOBAL << 4, other: 2, ..Symbol::default() };
    let localized = Symbol { info: STB_LOCAL << 4, ..source };
    assert!(binding(source, Some(&localized)).is_ok());
    assert!(binding(Symbol { info: STB_WEAK << 4, ..source }, Some(&localized)).is_err());
    assert!(binding(Symbol { other: 0, ..source }, Some(&localized)).is_err());
    assert!(binding(source, Some(&Symbol { info: STB_WEAK << 4, ..source })).is_err());
}
