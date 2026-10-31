use bald_input_types::LazySym;
use bald_resolve_extract_types::wrap::{forces_wrapper, real_root};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

struct Input<'a>(&'a [LazySym<'a>]);
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "eager.o",
            data: &[],
            syms: self.0,
            meta: &[],
            lazy: false,
        }
    }
}
#[test]
fn lazy_wrappers_inherit_weak_binding_but_unused_lazy_originals_are_strong() {
    let weak = [LazySym::WeakUndef(b"foo")];
    let strong = [LazySym::StrongUndef(b"foo")];
    let defined_weak = [LazySym::Def(b"foo")];
    assert!(forces_wrapper::<Input<'_>>(&[], b"foo", true, false));
    assert!(!forces_wrapper::<Input<'_>>(&[], b"foo", false, false));
    assert!(!forces_wrapper(&[Input(&weak)], b"foo", true, false));
    assert!(forces_wrapper(
        &[Input(&weak), Input(&strong)],
        b"foo",
        true,
        false
    ));
    assert!(!forces_wrapper(
        &[Input(&strong), Input(&defined_weak)],
        b"foo",
        true,
        false
    ));
    assert!(!forces_wrapper(
        &[Input(&defined_weak), Input(&strong)],
        b"foo",
        false,
        false
    ));
    assert!(!real_root(&[Input(&weak)], b"foo"));
    assert!(real_root(&[Input(&defined_weak)], b"foo"));
    assert!(forces_wrapper(&[Input(&weak)], b"foo", true, true));
    assert!(!forces_wrapper(&[Input(&defined_weak)], b"foo", true, true));
}

struct LazyInput<'a>(&'a [LazySym<'a>]);
impl<'a> ExtractionInput<'a> for LazyInput<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "archive(member.o)",
            data: &[],
            syms: self.0,
            meta: &[],
            lazy: true,
        }
    }
}
#[test]
fn real_demand_waits_for_original_definitions_and_stops_after_extraction() {
    use bald_resolve_extract_types::wrap::late_roots;
    let wrap = ["foo".to_owned()];
    let reference = [LazySym::StrongUndef(b"__real_foo")];
    let provider = [LazySym::StrongDef(b"foo")];
    let files = [LazyInput(&reference), LazyInput(&provider)];
    let roots = late_roots(&files, &[true, false], &wrap);
    assert_eq!(
        roots.iter().map(|n| n.as_bytes()).collect::<Vec<_>>(),
        [b"foo"]
    );
    assert!(late_roots(&files, &[true, true], &wrap).is_empty());
    let weak = [LazySym::WeakUndef(b"__real_foo")];
    assert!(late_roots(&[Input(&weak)], &[true], &wrap).is_empty());
}
