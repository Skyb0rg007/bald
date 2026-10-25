use bald_input_name::NameHashContext;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_passes::tracking::GroupTracking;
use bald_resolve_lazy_table::build_lazy_table;

struct Input {
    name: &'static str,
    rank: u32,
}

impl<'link> ExtractionInput<'link> for Input {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        const REFERENCES: [LazySym<'static>; 1] = [LazySym::StrongUndef(b"need")];
        let lazy = self.name.contains('(');
        ExtractionView::Summary {
            name: self.name,
            data: &[],
            syms: if lazy { &[] } else { &REFERENCES },
            meta: &[],
            lazy,
        }
    }
    fn rank(&self) -> u32 {
        self.rank
    }
    fn archive_name_len(&self) -> u32 {
        self.name.find('(').unwrap_or(0) as u32
    }
}

#[test]
fn an_archive_can_repeat_its_map_without_group_tracking() {
    let files = [
        Input {
            name: "main.o",
            rank: 2,
        },
        Input {
            name: "liba.a(a.o)",
            rank: 4,
        },
        Input {
            name: "liba.a(b.o)",
            rank: 4,
        },
    ];
    let keys = NameHashContext::default();
    let lazy = build_lazy_table(keys.keys(), &files, &[(&[][..], 0); 3]);
    let order = lazy.order();
    assert!(!order.needs_group_tracking());
    let visit = order.read(1);
    assert_eq!(order.next_sweep(1, (visit, 0), 2), (visit, 1));
    let mut tracker = GroupTracking::default();
    let rename = |_: &[u8]| -> Option<&[u8]> { panic!("ungrouped symbol walk") };
    tracker.seed(&files, &lazy, &["need".into()], keys.keys(), &rename);
    for target in 0..files.len() {
        for from in 0..files.len() {
            let visit = order.next_visit(target, order.read(from));
            assert_eq!(visit.group_pass().1, 0);
            assert!(tracker.allows(visit));
        }
    }
    tracker.extracted(
        &lazy,
        (1, visit),
        &[LazySym::StrongUndef(b"need")],
        &[],
        &[None],
        &rename,
    );
}

#[test]
fn group_ranks_and_ambiguous_rank_order_keep_tracking() {
    let keys = NameHashContext::default();
    for ranks in [[2, 4, 4], [2, 6, 4]] {
        let files = [
            Input {
                name: "main.o",
                rank: ranks[0],
            },
            Input {
                name: "liba.a(a.o)",
                rank: ranks[1],
            },
            Input {
                name: "libb.a(b.o)",
                rank: ranks[2],
            },
        ];
        let lazy = build_lazy_table(keys.keys(), &files, &[(&[][..], 0); 3]);
        assert!(lazy.order().needs_group_tracking());
    }
}
