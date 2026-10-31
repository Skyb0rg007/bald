use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym, ScriptSymbols};
use bald_script_env::{Env, SectionRef, SymbolOrigin};
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
use std::cell::Cell;

#[test]
fn combined_and_legacy_queries_preserve_body_current_previous_and_self_assignment_order() {
    let dot = |id| SymbolSection::BodyDot(SectionRef::Output(id));
    let relative = |id| SymbolSection::Section(SectionRef::Output(id));
    let values = FxHashMap::from_iter([(b"current".to_vec(), 7), (b"absolute".to_vec(), 8)]);
    let sections = FxHashMap::from_iter([
        (b"current".to_vec(), dot(2)),
        (b"absolute".to_vec(), SymbolSection::Absolute),
    ]);
    let body = FxHashMap::from_iter([(b"current".to_vec(), (9, relative(1)))]);
    let previous = FxHashMap::from_iter([
        (b"forward".to_vec(), dot(3)),
        (b"priority".to_vec(), dot(4)),
    ]);
    let objects = FxHashMap::from_iter([(
        b"priority".to_vec(),
        ObjSym::Output(OutputSectionId::from_u32(5), 0),
    )]);
    let mut env = LayoutEnv {
        relocatable: false,
        assignment: None,
        defined_at: None,
        sc: &Sections::default(),
        dot: 0,
        dot_section: None,
        syms: &values,
        sym_sections: &sections,
        previous: Some(ScriptSymbols {
            values: &FxHashMap::default(),
            sections: &previous,
        }),
        asserts: None,
        body: &body,
        outsecs: &[],
        placed: &[],
        regions: &[],
        prev: &FxHashMap::default(),
        objsyms: &objects,
        relro_end: &Cell::new(None),
        dataseg: &Cell::new(None),
        headers_used: &std::cell::Cell::new(false),
        prev_relro_len: None,
        headers_size: 0,
        page: 4096,
        empty: &EmptySections::default(),
    };
    for (name, expected) in [
        (
            b"current".as_slice(),
            (Some(SectionRef::Output(1)), SymbolOrigin::Ordinary),
        ),
        (b"absolute".as_slice(), (None, SymbolOrigin::Ordinary)),
        (
            b"forward".as_slice(),
            (Some(SectionRef::Output(3)), SymbolOrigin::Dot),
        ),
        (
            b"priority".as_slice(),
            (Some(SectionRef::Output(4)), SymbolOrigin::Dot),
        ),
        (b"absent".as_slice(), (None, SymbolOrigin::Ordinary)),
    ] {
        assert_eq!(env.symbol_provenance(name), expected);
        assert_eq!(
            (
                env.symbol_section(name),
                if env.symbol_from_dot(name) {
                    SymbolOrigin::Dot
                } else {
                    SymbolOrigin::Ordinary
                }
            ),
            expected
        );
    }
    env.assignment = Some(b"priority");
    assert_eq!(
        env.symbol_provenance(b"priority"),
        (Some(SectionRef::Output(5)), SymbolOrigin::Ordinary)
    );
    let empty_objects = FxHashMap::default();
    env.objsyms = &empty_objects;
    assert_eq!(
        env.symbol_provenance(b"priority"),
        (Some(SectionRef::Output(4)), SymbolOrigin::Dot)
    );
}
