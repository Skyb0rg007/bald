use bald_input_name::NameHashContext;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_passes::tracking::GroupTracking;
use bald_resolve_lazy_table::build_lazy_table;

struct Input(&'static str, &'static [LazySym<'static>], bool);
impl<'link> ExtractionInput<'link> for Input {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary {
            name: self.0,
            data: &[],
            syms: self.1,
            meta: &[],
            lazy: self.2,
        }
    }
    fn rank(&self) -> u32 {
        if self.2 { 4 } else { 2 }
    }
    fn archive_name_len(&self) -> u32 {
        if self.2 { 5 } else { 0 }
    }
    fn grouped(&self) -> bool {
        self.2
    }
}

#[test]
fn lone_group_revisits_a_common_promoted_from_definition_but_not_reference() {
    let weak = [LazySym::Def(b"x")];
    let common = [LazySym::Common(b"x")];
    for define_weak in [false, true] {
        let files = [
            Input("main.o", &[LazySym::WeakUndef(b"x")], false),
            Input("lib.a(weak.o)", &[LazySym::Def(b"x")], true),
            Input("lib.a(common.o)", &[LazySym::Common(b"x")], true),
        ];
        let keys = NameHashContext::default();
        let lazy = build_lazy_table(keys.keys(), &files, &[(&[][..], 0); 3]);
        assert!(!lazy.order().needs_group_tracking());
        assert!(lazy.order().grouped(1));
        let mut tracker = GroupTracking::default();
        let rename = |_: &[u8]| -> Option<&[u8]> { None };
        tracker.seed(&files, &lazy, &[], keys.keys(), &rename);
        assert!(tracker.active());
        let visit = lazy.order().read(1);
        assert!(tracker.allows(visit));
        if define_weak {
            tracker.extracted(&lazy, (1, visit), &weak, &[], &[None], &rename);
        }
        tracker.extracted(&lazy, (2, visit), &common, &[], &[None], &rename);
        assert_eq!(tracker.allows(visit.next_group_pass()), define_weak);
        assert!(!tracker.allows(visit.next_group_pass().next_group_pass()));
    }
}
