use bald_coff_types::{
    IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_WEAK_EXTERNAL, Symbol,
};
use bald_pe_resolve_target::{DiscardedLocal, ignored_local};
use bald_pe_write_plan::Placement;

#[test]
fn ignored_locals_exclude_globals_absolute_live_and_collected_symbols() {
    assert_eq!(
        std::mem::size_of::<DiscardedLocal>(),
        std::mem::size_of::<bool>()
    );
    let mut symbol = Symbol::placeholder();
    symbol.section_number = 1;
    symbol.storage_class = IMAGE_SYM_CLASS_STATIC;
    let mut placement = Placement {
        dropped: true,
        ..Placement::default()
    };
    assert!(ignored_local(&symbol, &[placement]));
    placement.collected = true;
    assert!(!ignored_local(&symbol, &[placement]));
    assert!(!ignored_local(&symbol, &[Placement::default()]));
    placement.collected = false;
    for class in [IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL] {
        symbol.storage_class = class;
        assert!(!ignored_local(&symbol, &[placement]));
    }
    symbol.storage_class = IMAGE_SYM_CLASS_STATIC;
    for section in [-2, -1, 0, 2] {
        symbol.section_number = section;
        assert!(!ignored_local(&symbol, &[placement]));
    }
}
