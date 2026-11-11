use bald_input_name::{NameHashContext, NameHashKeys};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_shadows::commons::Commons;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::build_lazy_table;

struct Input {
    symbols: &'static [LazySym<'static>],
    metadata: &'static [GsymMeta],
    lazy: bool,
}
impl<'link> ExtractionInput<'link> for Input {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary { name: "input", data: &[], syms: self.symbols, meta: self.metadata, lazy: self.lazy }
    }
}
fn input(keys: &NameHashKeys, symbol: Option<LazySym<'static>>, local: bool, lazy: bool) -> Input {
    Input {
        symbols: Box::leak(symbol.into_iter().collect::<Vec<_>>().into_boxed_slice()),
        metadata: Box::leak(
            symbol
                .into_iter()
                .map(|symbol| GsymMeta {
                    len: symbol.name().len() as u32,
                    flags: if local { GsymMeta::LOCAL_REFERENCE } else { 0 },
                    h: bald_input_name::name_bytes_hash(symbol.name()),
                    c: bald_input_name::name_confirm(keys, symbol.name()),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ),
        lazy,
    }
}
#[test]
fn common_displacement_observes_visibility_at_each_archive_boundary() {
    let context = NameHashContext::default();
    let keys = context.keys();
    for (local_first, library_first) in [(false, false), (true, false), (false, true)] {
        let mut files = vec![input(keys, Some(LazySym::Common(b"var")), false, false)];
        let empty = input(keys, None, false, false);
        let local = input(keys, Some(LazySym::StrongUndef(b"var")), true, false);
        if library_first {
            files.insert(0, empty);
            files.push(local);
        } else if local_first {
            files.extend([local, empty]);
        } else {
            files.extend([empty, local]);
        }
        files.push(input(keys, Some(LazySym::Def(b"var")), false, true));
        let metadata: Vec<_> = files.iter().map(|f| (f.metadata, if f.lazy { f.symbols.len() } else { 0 })).collect();
        let table = build_lazy_table(keys, &files, &metadata);
        let key = table.entry_by_name(keys, b"var").unwrap().key();
        let mut commons = Commons::default();
        commons.define(
            key,
            if library_first {
                0
            } else if local_first {
                2
            } else {
                1
            },
            false,
        );
        commons.configure(keys, &files, &table, &[]);
        assert_eq!(commons.reopened(table.order(), key, table.order().read(3)), !local_first);
        assert!(!commons.before(table.order(), key, table.order().read(3)));
    }
}
#[test]
fn a_later_hidden_weak_definition_does_not_retroactively_reopen_an_archive() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let files = [
        input(keys, Some(LazySym::Common(b"var")), false, false),
        input(keys, None, false, false),
        input(keys, Some(LazySym::StrongDef(b"var")), false, true),
        input(keys, Some(LazySym::Def(b"var")), true, false),
    ];
    let metadata: Vec<_> = files.iter().map(|f| (f.metadata, if f.lazy { f.symbols.len() } else { 0 })).collect();
    let table = build_lazy_table(keys, &files, &metadata);
    let key = table.entry_by_name(keys, b"var").unwrap().key();
    let mut commons = Commons::default();
    commons.define(key, 1, false);
    commons.configure(keys, &files, &table, &[]);
    assert!(commons.before(table.order(), key, table.order().read(2)));
    assert!(!commons.reopened(table.order(), key, table.order().read(2)));
}

#[test]
fn conditional_shared_data_displaces_only_a_common_already_read() {
    let context = NameHashContext::default();
    let keys = context.keys();
    for earlier_common in [false, true] {
        let mut files = vec![
            input(keys, Some(LazySym::StrongDef(b"var")), false, true),
            input(keys, Some(LazySym::Common(b"var")), false, false),
            input(keys, None, false, false),
            input(keys, Some(LazySym::StrongDef(b"var")), false, true),
            input(keys, Some(LazySym::StrongUndef(b"var")), true, false),
        ];
        if !earlier_common {
            files.swap(1, 2);
        }
        let metadata: Vec<_> = files.iter().map(|f| (f.metadata, if f.lazy { f.symbols.len() } else { 0 })).collect();
        let table = build_lazy_table(keys, &files, &metadata);
        let key = table.entry_by_name(keys, b"var").unwrap().key();
        let mut commons = Commons::default();
        commons.define(key, if earlier_common { 2 } else { 1 }, true);
        commons.configure(keys, &files, &table, &[]);
        assert_eq!(commons.before(table.order(), key, table.order().read(3)), earlier_common);
        assert_eq!(commons.reopened(table.order(), key, table.order().read(4)), earlier_common);
    }
}
