use bald_gc_unwind::{ArmedFdeGroup, Fde, expand_live_dependents};
use bald_input_types::InputSectionId;
use std::cell::Cell;

#[test]
fn empty_edges_still_advance_a_reversed_conditional_chain() {
    let section = |index| InputSectionId::from_usize_unchecked(0, index);
    let group = ArmedFdeGroup {
        fdes: vec![
            Fde {
                func: section(1),
                lsda_start: 0,
                lsda_len: 1,
            },
            Fde {
                func: section(0),
                lsda_start: 1,
                lsda_len: 1,
            },
        ],
        lsdas: vec![section(2), section(1)],
    };
    let bits = Cell::new(1u8);
    for expected_change in [true, true, false] {
        let (ordinary, changed) = expand_live_dependents(
            &group,
            |func| bits.get() & (1 << func.section().index()) != 0,
            |target| {
                let mask = 1 << target.section().index();
                let previous = bits.replace(bits.get() | mask);
                previous & mask == 0
            },
            |_, _| {},
        );
        assert!(ordinary.is_empty());
        assert_eq!(changed, expected_change);
    }
    assert_eq!(bits.get(), 0b111);
}
