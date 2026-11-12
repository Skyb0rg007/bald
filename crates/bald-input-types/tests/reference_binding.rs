use bald_elf_types::{SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_WEAK};
use bald_input_types::GsymMeta;

#[test]
fn native_reference_metadata_preserves_binding_without_becoming_a_definition() {
    assert_eq!(std::mem::size_of::<GsymMeta>(), 24);
    for visibility in 0..4 {
        let strong = GsymMeta::replace_flags(u32::from(SHN_UNDEF), STB_GLOBAL << 4, visibility);
        let weak = GsymMeta::replace_flags(u32::from(SHN_UNDEF), STB_WEAK << 4, visibility);
        assert_eq!(strong, u32::from(visibility) << 9);
        assert_eq!(weak ^ strong, 1 << 19);
        assert_eq!(weak & (1 << 20 | GsymMeta::REPLACE_FULL_LINK), 0);
        assert_eq!(weak & GsymMeta::REFERENCE_VISIBILITY, strong);
        let definition = GsymMeta::replace_flags(1, STB_WEAK << 4, visibility);
        assert_eq!(definition & (1 << 19 | 1 << 20), 1 << 19 | 1 << 20);
    }
    assert_eq!(GsymMeta::replace_flags(u32::from(SHN_ABS), STB_WEAK << 4, 0), GsymMeta::REPLACE_FULL_LINK);
}
