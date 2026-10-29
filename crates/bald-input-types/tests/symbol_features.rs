use bald_elf_abi::Sym;
use bald_elf_types::STT_GNU_IFUNC;
use bald_input_types::symbol_features::SymbolFeatures;
use bytemuck::Zeroable;
#[test]
fn ifunc_and_far_offset_facts_are_independent_and_sticky() {
    for ifunc in [false, true] {
        for value in [
            0,
            (1u64 << 31) - (16 << 20) - 1,
            (1u64 << 31) - (16 << 20),
            u64::MAX,
        ] {
            let mut symbol = Sym::zeroed();
            symbol.st_info = if ifunc { STT_GNU_IFUNC } else { 0 };
            symbol.st_value = value;
            let mut facts = SymbolFeatures::default();
            facts.observe(&symbol);
            assert_eq!(facts.has_ifunc(), ifunc);
            assert_eq!(facts.has_large_offset(), value >= (1u64 << 31) - (16 << 20));
            facts.observe(&Sym::zeroed());
            assert_eq!(facts.has_ifunc(), ifunc);
            assert_eq!(facts.has_large_offset(), value >= (1u64 << 31) - (16 << 20));
        }
    }
    assert_eq!(size_of::<SymbolFeatures>(), 1);
    assert_eq!(size_of::<bald_input_types::ObjectFile<'static>>(), 336);
}
