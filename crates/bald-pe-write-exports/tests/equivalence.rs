use bald_pe_export::Edata;
use bald_pe_export_request::{AssignedExport, ExportRequest};
use bald_pe_write_exports::{ExportOptions, plan};
use bald_pe_write_types::{ExportRenames, StdcallExports};
use bstr::{BString, ByteSlice};
use rustc_hash::FxHashMap;

#[allow(dead_code)]
mod reference;

type Entry = (BString, BString, u16, [bool; 6], Option<Box<ExportRenames>>);
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    entries: Vec<Entry>,
    edata: Option<Vec<u8>>,
    warnings: Vec<String>,
    dropped: Vec<(BString, BString)>,
}

fn snapshot(
    requests: Vec<AssignedExport>,
    edata: Option<Edata>,
    warnings: Vec<String>,
    dropped: Vec<(BString, BString)>,
    rvas: &FxHashMap<BString, u64>,
) -> Snapshot {
    Snapshot {
        entries: requests
            .into_iter()
            .map(|r| {
                (
                    r.name,
                    r.target,
                    r.ordinal,
                    [
                        r.forwarder,
                        r.explicit_ordinal,
                        r.noname,
                        r.data,
                        r.private,
                        r.constant,
                    ],
                    // Import-library naming annotations do not change the
                    // export table or the original merge-policy contract.
                    r.renames
                        .map(|mut renames| {
                            renames.killed = false;
                            renames
                        })
                        .filter(|renames| **renames != ExportRenames::default()),
                )
            })
            .collect(),
        edata: edata.map(|edata| bald_pe_export::write(&edata, 0x1000, rvas).unwrap()),
        warnings,
        dropped,
    }
}

fn compare(
    input: &[ExportRequest],
    prefix: usize,
    stdcall: StdcallExports,
    i386: bool,
    literal: bool,
) -> bool {
    let command_line = vec![request("unused".into()); input.len() - prefix];
    let opts = ExportOptions {
        requests: &command_line,
        all_symbols: false,
        filter: Default::default(),
        dll_name: b"audit.dll",
        stdcall,
    };
    let rvas: FxHashMap<BString, u64> = input
        .iter()
        .flat_map(|r| [&r.name, &r.target])
        .map(|name| {
            let hash = name.bytes().fold(0u32, |hash, b| {
                hash.wrapping_mul(31).wrapping_add(u32::from(b))
            });
            (name.clone(), 0x2000 + u64::from(hash & 0x0fff_ffff))
        })
        .collect();
    let commons = FxHashMap::default();
    let actual = plan(&[], &[], &commons, opts, i386, input.to_vec(), literal)
        .map(|p| snapshot(p.requests, p.edata, p.warnings, p.dropped, &rvas))
        .map_err(|error| format!("{error:#}"));
    let expected = reference::plan(
        &[],
        &[],
        &commons,
        reference::ExportOptions {
            requests: &command_line,
            all_symbols: false,
            filter: Default::default(),
            dll_name: "audit.dll",
            stdcall,
        },
        i386,
        input.to_vec(),
        literal,
    )
    .map(|p| snapshot(p.requests, p.edata, p.warnings, p.dropped, &rvas))
    .map_err(|error| format!("{error:#}"));
    let success = actual.is_ok();
    assert_eq!(
        actual, expected,
        "prefix {prefix}, {stdcall:?}, i386 {i386}, literal {literal}"
    );
    success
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
        compare(
            &[first.clone(), second.clone()],
            prefix,
            StdcallExports::default(),
            false,
            false,
        );
        let command_line = vec![request("unused".into()); 2 - prefix];
        let result = plan(
            &[],
            &[],
            &FxHashMap::default(),
            ExportOptions {
                requests: &command_line,
                all_symbols: false,
                filter: Default::default(),
                dll_name: b"audit.dll",
                stdcall: StdcallExports::default(),
            },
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
fn keys_flags_diagnostics_and_encoded_tables_match_original() {
    let mut state = 0x123456789abcdef0u64;
    let mut successes = 0usize;
    for seed in 0..512 {
        let input: Vec<_> = (0..seed % 48)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let value = state;
                let mut r = request(format!("export_{}", value % 11));
                if value & 1 != 0 {
                    r.target = format!("target_{}", value % 5).into();
                }
                if value & 2 != 0 {
                    r.ordinal = Some((value % 17 + 1) as u16);
                }
                if seed & 1 == 0 {
                    r.ordinal = None;
                }
                r.forwarder = value & 4 != 0;
                if r.forwarder {
                    r.target = format!("other.function_{}", value % 7).into();
                }
                r.noname = value & 8 != 0;
                r.data = value & 16 != 0;
                r.private = value & 32 != 0;
                r.constant = value & 64 != 0;
                if value & 128 != 0 {
                    r.renames = Some(Box::new(ExportRenames {
                        export_as: (value & 256 != 0)
                            .then(|| format!("listed_{}", value % 7).into()),
                        import_name: (value & 512 != 0)
                            .then(|| format!("import_{}", value % 3).into()),
                        mangled_from: None,
                        killed: false,
                        unprefixed: value & 1024 != 0,
                    }));
                }
                r
            })
            .collect();
        for prefix in [0, input.len() / 2, input.len()] {
            for msvc in [false, true] {
                for warn_duplicates in [false, true] {
                    for literal in [false, true] {
                        successes += usize::from(compare(
                            &input,
                            prefix,
                            StdcallExports {
                                msvc,
                                warn_duplicates,
                                ..Default::default()
                            },
                            false,
                            literal,
                        ));
                    }
                }
            }
        }
    }
    assert!(
        successes > 1000 && successes < 11288,
        "successes: {successes}"
    );
    println!(
        "random comparisons: {successes} complete plans, {} matching errors",
        12288 - successes
    );
}

#[test]
fn stdcall_renames_and_large_reverse_sorted_lists_match_original() {
    let mut input: Vec<_> = (0..4096)
        .rev()
        .map(|i| {
            let mut r = request(format!("function_{i:08}_{}@8", "x".repeat(192)));
            if i % 8 == 0 {
                r.renames = Some(Box::new(ExportRenames {
                    export_as: Some(format!("listed_{i:08}").into()),
                    ..Default::default()
                }));
            }
            r
        })
        .collect();
    input.extend(input.clone());
    for prefix in [0, input.len() / 2, input.len()] {
        for (kill_at, add_alias) in [(false, false), (true, false), (false, true)] {
            compare(
                &input,
                prefix,
                StdcallExports {
                    kill_at,
                    add_alias,
                    ..Default::default()
                },
                true,
                false,
            );
        }
    }
}
