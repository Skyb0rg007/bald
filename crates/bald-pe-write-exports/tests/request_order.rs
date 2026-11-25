use bald_pe_export_request::ExportRequest;
use bald_pe_write_exports::{ExportOptions, plan};
use bald_pe_write_types::StdcallExports;
use rustc_hash::FxHashMap;

fn options(requests: &[ExportRequest], stdcall: StdcallExports) -> ExportOptions<'_> {
    ExportOptions { requests, all_symbols: false, filter: Default::default(), dll_name: b"audit.dll", stdcall }
}

fn request(name: String) -> ExportRequest {
    ExportRequest {
        target: name.clone().into(),
        name: name.into(),
        ordinal: None,
        forwarder: false,
        noname: false,
        data: false,
        private: false,
        constant: false,
        renames: None,
    }
}

#[test]
fn identical_keys_keep_the_first_request_from_the_preferred_source() {
    let first = request("same".into());
    let mut second = first.clone();
    second.data = true;
    second.private = true;
    for prefix in 0..=2 {
        let command_line = vec![request("unused".into()); 2 - prefix];
        let result = plan(
            &[],
            &[],
            &FxHashMap::default(),
            options(&command_line, StdcallExports::default()),
            false,
            vec![first.clone(), second.clone()],
            false,
        )
        .unwrap();
        assert_eq!(result.requests[0].data, prefix == 1);
        assert_eq!(result.requests[0].private, prefix == 1);
        assert!(result.warnings.is_empty());
    }
}

#[test]
fn reverse_sorted_duplicates_are_numbered_by_name_with_stdcall_renames() {
    let mut input: Vec<_> = (0..3).rev().map(|i| request(format!("f{i}@8"))).collect();
    input.extend(input.clone());
    let entries = |kill_at, add_alias| {
        let stdcall = StdcallExports { kill_at, add_alias, ..Default::default() };
        let result = plan(&[], &[], &FxHashMap::default(), options(&[], stdcall), true, input.clone(), false).unwrap();
        assert!(result.warnings.is_empty());
        assert!(result.edata.is_some());
        result.requests.into_iter().map(|r| (r.name.to_string(), r.target.to_string(), r.ordinal)).collect::<Vec<_>>()
    };
    let entry = |name: &str, target: &str, ordinal: u16| (name.to_owned(), target.to_owned(), ordinal);
    assert_eq!(entries(false, false), [entry("f0@8", "f0@8", 1), entry("f1@8", "f1@8", 2), entry("f2@8", "f2@8", 3)]);
    assert_eq!(entries(true, false), [entry("f0", "f0@8", 1), entry("f1", "f1@8", 2), entry("f2", "f2@8", 3)]);
    assert_eq!(
        entries(false, true),
        [
            entry("f0", "f0@8", 1),
            entry("f0@8", "f0@8", 2),
            entry("f1", "f1@8", 3),
            entry("f1@8", "f1@8", 4),
            entry("f2", "f2@8", 5),
            entry("f2@8", "f2@8", 6),
        ]
    );
}
