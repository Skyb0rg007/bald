use bald_pe_auto_export::filter::AutoExportFilter;
use bald_version_script::VersionScript;

#[test]
fn pe_version_scripts_match_decorated_names_without_elf_symbol_versions() {
    let script = VersionScript::parse("LIBAPI_1 { global: api_*; local: *; };").unwrap();
    let filter = AutoExportFilter { i386: true, version_script: Some(&script), ..Default::default() };
    for name in [b"_api_open@4".as_slice(), b"_api_close@4"] {
        assert!(filter.allows("api.o", name));
    }
    for name in [b"_internal_callback@4".as_slice(), b"@internal_fast@4", b"_internal_helper"] {
        assert!(!filter.allows("api.o", name));
    }
    assert!(script.classify(b"internal_callback@4").is_some());
    assert!(!AutoExportFilter { i386: false, ..filter }.allows("api.o", b"internal_callback@4"));
}

#[test]
fn pe_version_scripts_allow_explicit_stdcall_and_fastcall_spellings() {
    let script = VersionScript::parse(r#"{ global: "api_open@4"; "@api_fast@4"; local: *; };"#).unwrap();
    let filter = AutoExportFilter { i386: true, version_script: Some(&script), ..Default::default() };
    assert!(filter.allows("api.o", b"_api_open@4"));
    assert!(filter.allows("api.o", b"@api_fast@4"));
    assert!(!filter.allows("api.o", b"_api_close@4"));
}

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
