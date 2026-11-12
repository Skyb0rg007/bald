use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_script::opening::Position;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::expressions::{Provide, Read};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_script_opening::{Commands, State};

struct Input<'a> {
    symbols: &'a [LazySym<'a>],
    metadata: &'a [GsymMeta],
    lazy: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary { name: "input.o", data: &[], syms: self.symbols, meta: self.metadata, lazy: self.lazy }
    }
}

#[test]
fn defsym_keeps_common_extraction_and_dso_demand_while_an_input_assignment_stays_positional() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let common = [LazySym::Common(b"hook")];
    let undefined = [LazySym::StrongUndef(b"hook")];
    let fallback = [LazySym::StrongDef(b"fallback")];
    let archive = [LazySym::StrongDef(b"hook")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"hook"), c: name_confirm(keys, b"hook"), len: 4, flags: 0 }];
    // The RHS is known before the assignment; COMMON/undefined demand and
    // the archive arrive after it. A forward RHS would leave State unready.
    let definitions = [(b"hook".to_vec(), 1, false)];
    let reads = [Read { name: "fallback".into(), guard: None, position: 1, scan_position: 1 }];
    let values = [Provide { name: "hook".into(), position: 1, unconditional: true, reads: reads.to_vec() }];
    for (tentative, command) in [(true, true), (true, false), (false, true), (false, false)] {
        let files = [
            Input { symbols: &fallback, metadata: &[], lazy: false },
            Input { symbols: if tentative { &common } else { &undefined }, metadata: &[], lazy: false },
            Input { symbols: &archive, metadata: &metadata, lazy: true },
        ];
        // Metadata is indexed by every input, including eager inputs with no
        // lazy definitions. The provider belongs to the third input.
        let lazy = build_lazy_table(keys, &files, &[(&[], 0), (&[], 0), (&metadata, 1)]);
        let entry = lazy.entry_by_name(keys, b"hook").expect("the archive's hook definition is indexed");
        assert_eq!(entry.as_match(&lazy).member.index(), 2);
        let positions =
            [Position { index: 0, start: 1, order: 2 + u64::from(!command), group: false, deferred: false }];
        let mut state = State::new(
            keys,
            &files,
            &lazy,
            &|_| None,
            Commands { definitions: &definitions, values: &values, reads: &reads, externs: &[], positions: &positions },
            std::iter::empty(),
            |_| None,
        )
        .unwrap();
        let defines_hook = state.retention(lazy.order()).iter().any(|&(name, _, defined)| name == b"hook" && defined);
        assert!(state.is_ready(b"hook"), "the preceding RHS definition makes the assignment active");
        assert_eq!(
            defines_hook,
            !tentative || !command,
            "only COMMON demand defers a command-line assignment's strong definition during library selection"
        );
        if tentative {
            let upgrade = QueueEntry::new(&lazy, entry, true);
            assert_eq!(
                state.allows(lazy.order(), &upgrade, None),
                command,
                "a command-line assignment must not hide an archive's COMMON upgrade"
            );
        } else {
            let ordinary = QueueEntry::reference_from(&lazy, entry, 1);
            assert!(!state.allows(lazy.order(), &ordinary, None), "ordinary undefineds still bind to the assignment");
        }
    }
}
