use bald_pe_auto_export::filter::AutoExportFilter;

#[test]
fn raw_def_exclusions_are_used_before_export_and_gc_root_selection() {
    let excluded = [vec![b'f', 0xff]];
    for i386 in [false, true] {
        let filter = AutoExportFilter { excluded_bytes: &excluded, i386, ..Default::default() };
        assert!(!filter.is_empty());
        assert!(!filter.allows("object.o", if i386 { b"_f\xff" } else { b"f\xff" }));
        assert!(filter.allows("object.o", if i386 { b"_other" } else { b"other" }));
    }
}

#[test]
fn current_runtime_archive_exclusions() {
    let filter = AutoExportFilter { lld: true, ..Default::default() };
    for library in ["libpthread", "libwinpthread", "libcygwin", "libmsys-2.0", "libflang_rt.runtime"] {
        assert!(!filter.allows(&format!("dir/{library}.a(member.o)"), b"user"));
    }
    for library in ["libFortran_main", "libFortranRuntime", "libFortranDecimal"] {
        assert!(filter.allows(&format!("dir/{library}.a(member.o)"), b"user"));
    }
}

#[test]
fn gnu_artificial_dot_names_follow_default_exclusion_policy() {
    for i386 in [false, true] {
        let filter = AutoExportFilter { i386, ..Default::default() };
        for name in [b".refptr.counter".as_slice(), b".weak.hook.default", b".user", b".raw\xff"] {
            assert!(!filter.allows("user.o", name));
            assert!(AutoExportFilter { no_default_excludes: true, ..filter }.allows("user.o", name));
        }
        assert!(filter.allows("user.o", b"counter"));
    }
}
