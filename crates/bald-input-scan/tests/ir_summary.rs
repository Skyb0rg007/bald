use bald_input_name::NameHashContext;
use bald_input_scan::{retain_ir_summary, retain_llvm_summary, retain_summary};
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};

#[test]
fn plugin_summary_keeps_definition_and_source_facts_separate_from_native_members() {
    let storage = LinkStorage::default();
    let context = NameHashContext::default();
    let symbols = [
        LazySym::Def(b"weak"),
        LazySym::Common(b"common"),
        LazySym::StrongDef(b"strong@@V"),
        LazySym::StrongUndef(b"call"),
        LazySym::WeakUndef(b"optional"),
    ];
    let (_, ir) = retain_ir_summary(&storage, context.keys(), symbols.len(), symbols.into_iter());
    let (_, native) = retain_summary(&storage, context.keys(), symbols.len(), symbols.into_iter());
    let (_, llvm) = retain_llvm_summary(&storage, context.keys(), symbols.len(), symbols.into_iter());
    assert_ne!(ir[0].flags & GsymMeta::PLUGIN_HAS_COMMON, 0);
    assert_ne!(llvm[0].flags & GsymMeta::PLUGIN_HAS_COMMON, 0);
    assert_eq!(native[0].flags & GsymMeta::PLUGIN_HAS_COMMON, 0);
    for (index, row) in ir.iter().enumerate() {
        assert_ne!(row.flags & GsymMeta::PLUGIN_IR_SOURCE, 0);
        assert_eq!(row.flags & GsymMeta::PLUGIN_IR_DEFINITION != 0, index < 3);
        assert_eq!(row.flags & GsymMeta::DEFAULT_VERSION != 0, index == 2);
        assert_eq!((row.h, row.c, row.len), (native[index].h, native[index].c, native[index].len));
        assert_eq!(native[index].flags & (GsymMeta::PLUGIN_IR_SOURCE | GsymMeta::PLUGIN_IR_DEFINITION), 0);
        assert_ne!(llvm[index].flags & GsymMeta::PLUGIN_IR_SOURCE, 0);
        assert_eq!(llvm[index].flags & GsymMeta::PLUGIN_IR_DEFINITION, 0);
        assert_eq!(llvm[index].flags & GsymMeta::DEFAULT_VERSION != 0, index == 2);
    }
}

#[test]
fn local_llvm_rows_preserve_common_source_and_alias_metadata() {
    let storage = LinkStorage::default();
    let context = NameHashContext::default();
    let rows = [
        (LazySym::Common(b"hidden"), GsymMeta::LOCAL_REFERENCE),
        (LazySym::StrongDef(b"alias@@V"), 0),
        (LazySym::StrongUndef(b"local_ref"), GsymMeta::LOCAL_REFERENCE),
    ];
    let (symbols, metadata) =
        bald_input_scan::retain_llvm_summary_flags(&storage, context.keys(), rows.len(), rows.into_iter());
    assert_eq!(
        symbols.iter().map(LazySym::name).collect::<Vec<_>>(),
        [b"hidden".as_slice(), b"alias@@V", b"local_ref"]
    );
    assert_ne!(metadata[0].flags & GsymMeta::PLUGIN_HAS_COMMON, 0);
    for (index, row) in metadata.iter().enumerate() {
        assert_ne!(row.flags & GsymMeta::PLUGIN_IR_SOURCE, 0);
        assert_eq!(row.flags & GsymMeta::PLUGIN_IR_DEFINITION, 0);
        assert_eq!(row.flags & GsymMeta::LOCAL_REFERENCE != 0, index != 1);
        assert_eq!(row.flags & GsymMeta::DEFAULT_VERSION != 0, index == 1);
    }
}
