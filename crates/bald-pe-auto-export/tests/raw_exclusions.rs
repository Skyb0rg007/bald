use bald_pe_auto_export::filter::AutoExportFilter;

#[test]
fn raw_def_exclusions_are_used_before_export_and_gc_root_selection() {
    let excluded = [vec![b'f', 0xff]];
    for i386 in [false, true] {
        let filter = AutoExportFilter {
            excluded_bytes: &excluded,
            i386,
            ..Default::default()
        };
        assert!(!filter.is_empty());
        assert!(!filter.allows("object.o", if i386 { b"_f\xff" } else { b"f\xff" }));
        assert!(filter.allows("object.o", if i386 { b"_other" } else { b"other" }));
    }
}
