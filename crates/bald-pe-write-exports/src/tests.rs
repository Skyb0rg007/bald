use super::assign_ordinals;
use bald_pe_export_request::ExportRequest;
use bstr::ByteSlice;
use rustc_hash::FxHashMap;

fn request(name: String, ordinal: Option<u16>) -> ExportRequest {
    ExportRequest {
        target: name.clone().into(),
        name: name.into(),
        ordinal,
        forwarder: false,
        noname: false,
        data: false,
        private: false,
        constant: false,
        renames: None,
    }
}

#[test]
fn explicit_ordinals_and_implicit_policies_preserve_name_order() {
    for gnu in [false, true] {
        let requests = [
            request("a".into(), Some(7)),
            request("b".into(), None),
            request("c".into(), Some(9)),
            request("d".into(), None),
        ];
        let map = requests.into_iter().map(|r| (r.name.clone(), r)).collect();
        let assigned = assign_ordinals(map, gnu).unwrap();
        let actual: Vec<_> = assigned
            .iter()
            .map(|e| (e.name.to_str().unwrap(), e.ordinal, e.explicit_ordinal))
            .collect();
        assert_eq!(
            actual,
            if gnu {
                vec![
                    ("a", 7, true),
                    ("b", 6, false),
                    ("c", 9, true),
                    ("d", 8, false),
                ]
            } else {
                vec![
                    ("a", 7, true),
                    ("b", 10, false),
                    ("c", 9, true),
                    ("d", 11, false),
                ]
            }
        );
    }
}

#[test]
fn renamed_exports_number_listed_names_with_source_name_ties() {
    // GNU ld 2.44: `zz == aaa`, `bar`, `foo == bar`, `corge`.
    for gnu in [true, false] {
        let requests = ["zz,EXPORTAS,aaa", "bar", "foo,EXPORTAS,bar", "corge"];
        let map = requests
            .into_iter()
            .map(|value| {
                let request =
                    bald_pe_export_request::parse_export(value.as_bytes(), "test").unwrap();
                (request.name.clone(), request)
            })
            .collect();
        let assigned = assign_ordinals(map, gnu).unwrap();
        let actual: Vec<_> = assigned
            .iter()
            .map(|request| {
                (
                    request.table_name().to_str().unwrap(),
                    request.name.to_str().unwrap(),
                    request.ordinal,
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("aaa", "zz", 1),
                ("bar", "bar", 2),
                ("bar", "foo", 3),
                ("corge", "corge", 4)
            ]
        );
    }
}

#[test]
fn duplicate_ordinal_names_and_exhaustion_are_reported() {
    let map = [
        request("alpha".into(), Some(7)),
        request("beta".into(), Some(7)),
    ]
    .into_iter()
    .map(|r| (r.name.clone(), r))
    .collect();
    let error = assign_ordinals(map, false).err().unwrap().to_string();
    assert_eq!(
        error,
        "exported names `alpha` and `beta` both request ordinal 7"
    );
    let map = [
        request("alpha".into(), Some(u16::MAX)),
        request("beta".into(), None),
    ]
    .into_iter()
    .map(|r| (r.name.clone(), r))
    .collect();
    assert!(assign_ordinals(map, false).is_err());
}

#[test]
#[ignore = "component performance measurement"]
fn benchmark_assign_ordinals() {
    use std::{hint::black_box, time::Instant};
    for (size, count, iterations) in [
        ("empty", 0, 10000),
        ("single", 1, 10000),
        ("small", 32, 1000),
        ("medium", 16384, 20),
    ] {
        for shape in ["explicit", "mixed", "implicit"] {
            for length in [16, 256] {
                let input: Vec<_> = (0..count)
                    .map(|i| {
                        let name = format!("{}_{:08x}", "X".repeat(length - 9), i);
                        let ordinal = (shape == "explicit" || (shape == "mixed" && i % 2 == 0))
                            .then_some((i + 1) as u16);
                        request(name, ordinal)
                    })
                    .collect();
                let mut elapsed = 0;
                let mut fingerprint = None;
                for _ in 0..iterations {
                    let map: FxHashMap<_, _> =
                        input.iter().cloned().map(|r| (r.name.clone(), r)).collect();
                    let start = Instant::now();
                    let output = assign_ordinals(black_box(map), false).unwrap();
                    elapsed += start.elapsed().as_nanos();
                    let hash = output.iter().fold(0u64, |h, e| {
                        e.name
                            .bytes()
                            .fold(h, |h, b| h.wrapping_mul(31).wrapping_add(b.into()))
                            .wrapping_mul(31)
                            .wrapping_add(e.ordinal.into())
                    });
                    assert_eq!(*fingerprint.get_or_insert(hash), hash);
                }
                let fingerprint = fingerprint.unwrap();
                println!(
                    "BENCH {{\"case\":\"{size}-{shape}-{length}\",\"iterations\":{iterations},\"ns\":{elapsed},\"records\":{count},\"fingerprint\":{fingerprint}}}"
                );
            }
        }
    }
}

#[test]
fn vectorcall_stdcall_alias_keeps_the_original_target() {
    let original = request("vfa@@4".into(), None);
    let mut requests: FxHashMap<_, _> = [(original.name.clone(), original)].into_iter().collect();
    super::stdcall_names(
        &mut requests,
        bald_pe_write_types::StdcallExports {
            add_alias: true,
            ..Default::default()
        },
    );
    assert!(requests.contains_key(b"vfa".as_slice()));
    assert!(!requests.contains_key(b"vfa@".as_slice()));
    assert_eq!(requests[b"vfa".as_slice()].target, "vfa@@4");
}

#[test]
fn gnu_export_renaming_uses_last_at_for_kill_and_first_for_alias() {
    for (name, killed, alias) in [
        ("sf@8", "sf", "sf"),
        ("vf@@16", "vf@", "vf"),
        ("@fast@8", "fast", "fast"),
        ("cpp@x", "cpp", "cpp"),
    ] {
        for kill in [false, true] {
            let original = request(name.into(), None);
            let mut requests: FxHashMap<_, _> =
                [(original.name.clone(), original)].into_iter().collect();
            super::stdcall_names(
                &mut requests,
                bald_pe_write_types::StdcallExports {
                    kill_at: kill,
                    add_alias: !kill,
                    ..Default::default()
                },
            );
            assert!(requests.contains_key(if kill { killed } else { alias }.as_bytes()));
            assert_eq!(requests.len(), if kill { 1 } else { 2 });
        }
    }
}

#[test]
fn gnu_aliases_are_plain_and_precede_kill_at() {
    for kill_at in [false, true] {
        let mut original = request("vf@@16".into(), Some(3));
        original.noname = true;
        original.private = true;
        original.data = true;
        original.constant = true;
        let mut requests: FxHashMap<_, _> =
            [(original.name.clone(), original)].into_iter().collect();
        super::stdcall_names(
            &mut requests,
            bald_pe_write_types::StdcallExports {
                kill_at,
                add_alias: true,
                ..Default::default()
            },
        );
        let alias = &requests[b"vf".as_slice()];
        assert_eq!(alias.target, "vf@@16");
        assert_eq!(alias.ordinal, None);
        assert!(!alias.noname && !alias.private && !alias.data && !alias.constant);
        assert!(requests.contains_key(if kill_at {
            b"vf@".as_slice()
        } else {
            b"vf@@16".as_slice()
        }));
    }
}

#[test]
fn killed_alias_preserves_explicit_export_metadata() {
    for name in ["sf@8", "@ff@8"] {
        let mut original = request(name.into(), Some(7));
        original.noname = true;
        original.private = true;
        original.data = true;
        original.constant = true;
        let mut requests: FxHashMap<_, _> =
            [(original.name.clone(), original)].into_iter().collect();
        super::stdcall_names(
            &mut requests,
            bald_pe_write_types::StdcallExports {
                kill_at: true,
                add_alias: true,
                ..Default::default()
            },
        );
        let export = requests.values().next().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(export.ordinal, Some(7));
        assert!(export.noname && export.private && export.data && export.constant);
        assert_eq!(export.target, name);
    }
}
