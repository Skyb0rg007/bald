use bald_input_types::LazySym;
use bald_resolve_extract_expressions::expand;
use bald_resolve_extract_types::expressions::{Plan, Provide, Read};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

struct Input {
    symbols: Vec<LazySym<'static>>,
    lazy: bool,
}
impl<'link> ExtractionInput<'link> for &'link Input {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary { name: "input", data: &[], syms: &self.symbols, meta: &[], lazy: self.lazy }
    }
}

#[test]
fn later_eager_definition_cannot_undo_a_gnu_provide_opening_or_its_archive_read() {
    let root = Input { symbols: vec![LazySym::StrongUndef(b"hook")], lazy: false };
    let archive = Input { symbols: vec![LazySym::StrongDef(b"target")], lazy: true };
    let later = Input { symbols: vec![LazySym::StrongDef(b"hook")], lazy: false };
    for lld in [false, true] {
        let plan = Plan {
            lld,
            provides: vec![Provide {
                name: "hook".into(),
                position: 1,
                unconditional: false,
                reads: vec![Read { guard: None, name: "target".into(), position: 1, scan_position: 1 }],
            }],
            ..Default::default()
        };
        let expanded = expand(&[&root, &archive, &later], &[], &plan, |reads| {
            Ok(vec![true, reads.reads.iter().any(|read| read.name.as_bytes() == b"target"), true])
        })
        .unwrap();
        assert_eq!(expanded.reads.is_empty(), lld);
        let earlier = expand(
            &[&root, &later, &archive],
            &[],
            &Plan { provides: vec![Provide { position: 2, ..plan.provides[0].clone() }], ..plan },
            |_| Ok(vec![true, true, false]),
        )
        .unwrap();
        assert!(earlier.reads.is_empty(), "an already-defined name still blocks the PROVIDE");
    }
}

#[test]
fn gnu_provide_rhs_demands_later_defaults_before_the_next_archive_scan() {
    let root = Input { symbols: vec![LazySym::StrongUndef(b"handler")], lazy: false };
    let generic = Input { symbols: vec![LazySym::StrongDef(b"generic")], lazy: true };
    let fallback = Input { symbols: vec![LazySym::StrongDef(b"fallback")], lazy: true };
    let provide = |name: &str, target: &str, position| Provide {
        name: name.into(),
        position,
        unconditional: false,
        reads: vec![Read { guard: None, name: target.into(), position, scan_position: position }],
    };
    let plan = Plan {
        provides: vec![provide("handler", "fallback", 1), provide("fallback", "generic", 1)],
        ..Default::default()
    };
    let mut calls = 0;
    let expanded = expand(&[&root, &generic, &fallback], &[], &plan, |plan| {
        calls += 1;
        let read = |name: &[u8]| plan.reads.iter().any(|read| read.name.as_bytes() == name);
        if calls == 2 {
            assert!(read(b"generic"), "activate the later PROVIDE before selecting the archive's fallback");
        }
        Ok(vec![true, read(b"generic"), read(b"fallback")])
    })
    .unwrap();
    assert!(expanded.reads.iter().any(|read| read.name.as_bytes() == b"generic"));
    assert!(expanded.reads.iter().any(|read| read.name.as_bytes() == b"fallback"));
}

#[test]
fn later_provide_rhs_does_not_reopen_an_earlier_unreferenced_default() {
    let root = Input { symbols: vec![LazySym::StrongUndef(b"handler")], lazy: false };
    let generic = Input { symbols: vec![LazySym::StrongDef(b"generic")], lazy: true };
    let fallback = Input { symbols: vec![LazySym::StrongDef(b"fallback")], lazy: true };
    let provide = |name: &str, target: &str| Provide {
        name: name.into(),
        position: 1,
        unconditional: false,
        reads: vec![Read { guard: None, name: target.into(), position: 1, scan_position: 1 }],
    };
    let plan =
        Plan { provides: vec![provide("fallback", "generic"), provide("handler", "fallback")], ..Default::default() };
    let expanded = expand(&[&root, &generic, &fallback], &[], &plan, |plan| {
        let read = |name: &[u8]| plan.reads.iter().any(|read| read.name.as_bytes() == name);
        Ok(vec![true, read(b"generic"), read(b"fallback")])
    })
    .unwrap();
    assert!(expanded.reads.iter().any(|read| read.name.as_bytes() == b"fallback"));
    assert!(!expanded.reads.iter().any(|read| read.name.as_bytes() == b"generic"));
}
