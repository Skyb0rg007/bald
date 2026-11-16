use bald_elf_abi::Sym;
use bald_elf_types::STT_GNU_IFUNC;
use bald_input_facts::symbol_features::SymbolFeatures;
use bytemuck::Zeroable;
#[test]
fn ifunc_and_far_offset_facts_are_independent_and_sticky() {
    for ifunc in [false, true] {
        for value in [0, (1u64 << 31) - (16 << 20) - 1, (1u64 << 31) - (16 << 20), u64::MAX] {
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
    assert_eq!(size_of::<bald_input_types::ObjectFile<'static>>(), 432);
}

#[test]
fn tls_presence_distinguishes_parsed_absence_anonymous_templates_and_unknown_objects() {
    let unknown = SymbolFeatures::default();
    assert_eq!(unknown.tls_sections(), None);
    assert_eq!(unknown.tls_symbols(), None);
    let empty = unknown.with_tls_sections(false);
    assert_eq!(empty.tls_sections(), Some(false));
    assert_eq!(empty.tls_symbols(), Some(false));
    let anonymous_template = unknown.with_tls_sections(true);
    assert_eq!(anonymous_template.tls_sections(), Some(true));
    assert_eq!(anonymous_template.tls_symbols(), Some(false));
    let mut common = unknown;
    let mut symbol = Sym::zeroed();
    symbol.st_info = bald_elf_types::STT_TLS;
    common.observe(&symbol);
    let common = common.with_tls_sections(false);
    assert_eq!(common.tls_sections(), Some(false));
    assert_eq!(common.tls_symbols(), Some(true));
    assert_eq!(size_of::<SymbolFeatures>(), 1);
    assert_eq!(size_of::<bald_input_types::ObjectFile<'static>>(), 432);
}

#[test]
fn commons_are_known_only_once_parsed_and_only_for_shn_common() {
    let mut symbol = Sym::zeroed();
    symbol.st_shndx = 0xff02; // SHN_X86_64_LCOMMON: the parser normalizes it first
    let mut facts = SymbolFeatures::default();
    facts.observe(&symbol);
    assert_eq!(facts.with_tls_sections(false).commons(), Some(false));
    symbol.st_shndx = bald_elf_types::SHN_COMMON;
    facts.observe(&symbol);
    assert_eq!(facts.commons(), None);
    let parsed = facts.with_tls_sections(false);
    assert_eq!(parsed.commons(), Some(true));
    assert_eq!(parsed.tls_symbols(), Some(false));
    assert!(!parsed.has_ifunc() && !parsed.has_large_offset() && !parsed.lto_generated());
}
