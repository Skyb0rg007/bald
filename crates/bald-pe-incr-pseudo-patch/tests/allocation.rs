use bald_pe_incr_model::OutputState;
use bald_pe_incr_pseudo_patch::allocation::allocate;
use bald_pe_incr_pseudo_state::Table;
fn output(cursor: u64) -> OutputState {
    OutputState {
        name: b".merged_readonly".to_vec(),
        chars: 0x40000040,
        rva: 0x3000,
        file_off: 0x400,
        size: 0x200,
        reserve: (0x40, 0x200),
        cursor,
    }
}
fn old() -> Table {
    Table {
        output: 0,
        rva: 0x3040,
        used: 1,
        capacity: 4,
    }
}
#[test]
fn renamed_output_extends_only_its_own_terminal_capacity() {
    let mut outputs = [output(0x40 + 12 + 4 * 12)];
    let next = allocate(&mut outputs, old(), 8).unwrap();
    assert_eq!(
        next,
        Table {
            used: 8,
            capacity: 8,
            ..old()
        }
    );
    assert_eq!(outputs[0].cursor, 0x40 + 12 + 8 * 12);
}
#[test]
fn later_contribution_forces_a_disjoint_tail_reservation() {
    let mut outputs = [output(0xa1)];
    let next = allocate(&mut outputs, old(), 8).unwrap();
    assert_eq!(next.rva, 0x30a4);
    assert_eq!(outputs[0].cursor, 0xa4 + 12 + 8 * 12);
}
#[test]
fn unowned_alignment_gap_is_not_an_extension_proof() {
    let mut old = old();
    old.rva = 0x3000;
    // The old extent ends at 0x3c; the reserve begins at 0x40. Those four
    // bytes are not part of either ownership proof.
    let mut outputs = [output(0x40)];
    let next = allocate(&mut outputs, old, 8).unwrap();
    assert_eq!(next.rva, 0x3040);
}
#[test]
fn exhaustion_or_bad_coordinates_never_advance_the_cursor() {
    for (rva, cursor, used) in [
        (0x3040, 0x1fc, 8),
        (0x2ff0, 0x80, 8),
        (0x3040, 0x80, u32::MAX),
    ] {
        let mut outputs = [output(cursor)];
        assert!(allocate(&mut outputs, Table { rva, ..old() }, used).is_none());
        assert_eq!(outputs[0].cursor, cursor);
    }
}
