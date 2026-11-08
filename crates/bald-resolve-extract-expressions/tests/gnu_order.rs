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
