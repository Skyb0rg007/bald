use bald_coff::CoffObject;
use bald_pe_incr_boundary_proof::shape;

fn fixture() -> Vec<u8> {
    let mut bytes = vec![0; 100];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[20..25].copy_from_slice(b".data");
    bytes[60..65].copy_from_slice(b".text");
    bytes
}
#[test]
fn proofs_preserve_both_native_and_slotted_alignment_residues() {
    let bytes = fixture();
    let mut object = CoffObject::parse("residue.obj", &bytes).unwrap();
    object.sections[0].characteristics = 0x4030_0040;
    object.sections[0].size_of_raw_data = 1;
    let roles = [None, None];
    let lookup = |name: &[u8]| Some(u32::from(name != b".data"));
    let first = shape(&object, &roles, 0, 64, lookup);
    object.sections[0].size_of_raw_data = 65;
    assert_eq!(shape(&object, &roles, 0, 64, lookup), first);
    object.sections[1].size_of_raw_data = 6789;
    object.sections[1].characteristics = 0x60d0_0020;
    assert_eq!(shape(&object, &roles, 0, 64, lookup), first);
    object.sections[0].size_of_raw_data = 66;
    assert_ne!(shape(&object, &roles, 0, 64, lookup), first);
    object.sections[0].size_of_raw_data = 1;
    let first = shape(&object, &roles, 0, 4096, lookup);
    object.sections[0].size_of_raw_data = 4097;
    // Native residues agree, but the two growth slots have different residues.
    assert_ne!(shape(&object, &roles, 0, 4096, lookup), first);
}
#[test]
fn empty_contributions_and_alignment_changes_need_current_adjacency() {
    let bytes = fixture();
    let mut object = CoffObject::parse("adjacency.obj", &bytes).unwrap();
    object.sections[0].characteristics = 0x4030_0040;
    let roles = [None, None];
    let lookup = |name: &[u8]| Some(u32::from(name != b".data"));
    let empty = shape(&object, &roles, 0, 64, lookup);
    object.sections[0].size_of_raw_data = 64;
    assert_ne!(shape(&object, &roles, 0, 64, lookup), empty);
    let initialized = shape(&object, &roles, 0, 64, lookup);
    object.sections[0].characteristics = 0x4040_0040;
    assert_ne!(shape(&object, &roles, 0, 64, lookup), initialized);
}
