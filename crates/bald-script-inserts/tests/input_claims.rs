use bald_script_inserts::apply;
use bald_script_parse::parse;
use bald_script_sections::Place;

#[test]
fn insert_moves_outputs_without_reassigning_overlapping_inputs() {
    for lld in [false, true] {
        let mut sections = parse(
            "SECTIONS { .specific : { *(.data.special COMMON) } } INSERT AFTER .general; \
             SECTIONS { .general : { *(.data.* COMMON) } }",
        )
        .unwrap()
        .sections
        .unwrap();
        sections.lld = lld;
        apply(&mut sections).unwrap();
        assert_eq!(sections.commands()[0].output().unwrap().name.as_bytes(), b".general");
        assert!(matches!(sections.place("a.o", b".data.special", 3), Some(Place::Into { name: b".specific", .. })));
        assert!(matches!(sections.place("a.o", b".data.ordinary", 3), Some(Place::Into { name: b".general", .. })));
    }
}
