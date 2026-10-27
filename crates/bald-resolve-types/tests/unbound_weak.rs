use bald_input_types::SymbolValue;
use bald_resolve_types::{Definition, DynamicSource, Global, StrongReference};

#[test]
fn waived_strong_references_never_take_weak_branch_semantics() {
    let mut symbol = Global::undefined(b"callee");
    assert!(symbol.is_unbound_weak());
    symbol.strong_ref = Some(StrongReference::Forced);
    assert!(symbol.is_undefined_weak());
    assert!(!symbol.is_unbound_weak());
    symbol.def = Definition::Dynamic {
        source: DynamicSource::UNRESOLVED,
        sym_type: 2,
        size: 0,
        weak: true,
    };
    assert!(!symbol.is_unbound_weak());
    symbol.strong_ref = None;
    assert!(symbol.is_unbound_weak());
    symbol.value = SymbolValue::resolved(0x1000);
    assert!(!symbol.is_unbound_weak());
}
