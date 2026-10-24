//! Exact legacy metadata names must not swallow loaded prefix lookalikes.
use bald_coff::CoffObject;

#[test]
fn legacy_debug_is_metadata_even_when_dwarf_is_retained() {
    for (name, ignored) in [
        (b".debug".as_slice(), true),
        (b".debugme", false),
        (b".debugX", false),
        (b".debug$S", true),
    ] {
        let mut bytes = vec![0u8; 68];
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&64u32.to_le_bytes());
        bytes[20..20 + name.len()].copy_from_slice(name);
        bytes[36..40].copy_from_slice(&4u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
        bytes[56..60].copy_from_slice(&0x40100040u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&4u32.to_le_bytes());
        bytes[64..68].copy_from_slice(&4u32.to_le_bytes());
        let mut object = CoffObject::parse("names.obj", &bytes).unwrap();
        assert_eq!(object.is_droppable_section(0), ignored);
        object.keep_dwarf();
        assert_eq!(object.is_droppable_section(0), ignored);
        assert!(!object.is_kept_dwarf(0));
    }
}
