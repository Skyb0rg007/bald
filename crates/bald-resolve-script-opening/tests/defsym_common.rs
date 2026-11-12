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
    let fallback = [LazySym::StrongDef(b"fallback")];
    let archive = [LazySym::StrongDef(b"hook")];
    let metadata = [GsymMeta { h: name_bytes_hash(b"hook"), c: name_confirm(keys, b"hook"), len: 4, flags: 0 }];
    let files = [
        Input { symbols: &fallback, metadata: &[], lazy: false },
        Input { symbols: &common, metadata: &[], lazy: false },
        Input { symbols: &archive, metadata: &metadata, lazy: true },
    ];
    let definitions = [(b"hook".to_vec(), 0, false)];
    let reads = [Read { name: "fallback".into(), guard: None, position: 0, scan_position: 0 }];
    let values = [Provide { name: "hook".into(), position: 0, unconditional: true, reads: reads.to_vec() }];
    for command in [true, false] {
        let lazy = build_lazy_table(keys, &files, &[(&metadata, 1)]);
        let positions = [Position { index: 0, start: 0, order: u64::from(!command), group: false, deferred: false }];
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
        let events = state.retention(lazy.order());
        assert_eq!(
            events.iter().any(|&(name, _, defined)| name == b"hook" && defined),
            !command,
            "only an input-script assignment becomes a strong definition during library selection"
        );
        let entry = lazy.entry_by_name(keys, b"hook").unwrap();
        let common = QueueEntry::new(&lazy, entry, true);
        let ordinary = QueueEntry::new(&lazy, entry, false);
        assert_eq!(
            state.allows(lazy.order(), &common, None),
            command,
            "a command-line assignment must not hide an archive's COMMON upgrade"
        );
        assert!(!state.allows(lazy.order(), &ordinary, None), "ordinary undefineds still bind to the assignment");
    }
}
