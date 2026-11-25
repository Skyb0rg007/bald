use super::*;
use bald_test_support_elf_images::lto_opts_object;

fn member<'a>(name: &'a str, data: &'a [u8], meta: &'a [GsymMeta]) -> MemberUnit<'a> {
    MemberUnit {
        grouped: Default::default(),
        has_deplibs: false,
        name,
        archive_name_len: 5,
        rank: 7,
        read_until: 7.into(),
        data,
        syms: &[],
        meta,
    }
}

#[test]
fn one_and_two_workers_preserve_selected_order_prehashes_and_pipeline_origins() {
    for workers in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
        pool.install(|| {
            for raw in [false, true] {
                for pipelined in [false, true] {
                    let storage = LinkStorage::new();
                    let bytes = lto_opts_object(false);
                    let scan = scan_elf_member(&storage, "lib.a(live.o)", &bytes).unwrap();
                    let live = member("lib.a(live.o)", &bytes, scan.metadata);
                    let dead = member("lib.a(dead.o)", b"invalid unselected object", &[]);
                    let eager = parse_object(&storage, "eager.o", &bytes).unwrap();
                    let pre = PreParsed::new(3);
                    let prepared = if pipelined {
                        pre.remember_globals(2, scan.metadata);
                        Some(pre.fill(&storage, 2, live.name, live.data, (5, 7)).unwrap())
                    } else {
                        None
                    };
                    let result = if raw {
                        materialize_selected_raw(
                            &storage,
                            vec![RawInput::Object(eager), RawInput::Member(&dead), RawInput::Member(&live)],
                            &[true, false, true],
                            pipelined.then_some(&pre),
                        )
                    } else {
                        materialize_pre_indexed(
                            &storage,
                            vec![LoadedFile::Eager(eager), LoadedFile::Lazy(&dead), LoadedFile::Lazy(&live)],
                            &[true, false, true],
                            pipelined.then_some(&pre),
                        )
                    }
                    .unwrap();
                    assert_eq!(result.file_indices, [0, 2]);
                    assert!(result.dsos.is_empty() && result.dso_indices.is_empty());
                    assert!(std::ptr::eq(result.files[0], eager));
                    let parsed = result.files[1];
                    assert_eq!(parsed.name, "lib.a(live.o)");
                    assert_eq!(parsed.origin.rank(), 7);
                    assert_eq!(parsed.origin.archive_name_len(), 5);
                    assert_eq!(parsed.origin.file_names(parsed.name), ("lib.a", Some("live.o")));
                    assert!(std::ptr::eq(parsed.gsym_meta, scan.metadata));
                    if let Some(prepared) = prepared {
                        assert!(std::ptr::eq(parsed, prepared));
                    }
                }
            }
        });
    }
}

#[test]
fn malformed_members_report_first_selected_error_in_both_collection_modes() {
    for workers in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
        pool.install(|| {
            for raw in [false, true] {
                for pipelined in [false, true] {
                    let storage = LinkStorage::new();
                    let first = member("lib.a(first.o)", b"first malformed ELF", &[]);
                    let second = member("lib.a(second.o)", b"second malformed ELF", &[]);
                    let pre = PreParsed::new(2);
                    if pipelined {
                        assert!(pre.fill(&storage, 0, first.name, first.data, (5, 7)).is_none());
                        assert!(pre.fill(&storage, 1, second.name, second.data, (5, 7)).is_none());
                    }
                    let result = if raw {
                        materialize_selected_raw(
                            &storage,
                            vec![RawInput::Member(&first), RawInput::Member(&second)],
                            &[true, true],
                            pipelined.then_some(&pre),
                        )
                    } else {
                        materialize_pre_indexed(
                            &storage,
                            vec![LoadedFile::Lazy(&first), LoadedFile::Lazy(&second)],
                            &[true, true],
                            pipelined.then_some(&pre),
                        )
                    };
                    let error = result.err().expect("invalid selected member must fail");
                    let display = format!("{error:#}");
                    assert!(display.contains(first.name), "{display}");
                    assert!(!display.contains(second.name), "{display}");
                }
            }
        });
    }
}
