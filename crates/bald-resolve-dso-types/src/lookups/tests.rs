use super::collect;
use bald_dynamic::{DsoRef, DsoRefKind, SharedObject, export_candidate_names};
use bald_input_storage::LinkStorage;
use bald_input_types::GlobalId;
use std::sync::Mutex;

fn image() -> Vec<u8> {
    let strings = b"\0first\0second\0";
    let symbols = (256 + strings.len()).next_multiple_of(8);
    let mut data = vec![0; symbols + 72];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&3u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&3u16.to_le_bytes());
    data[256..256 + strings.len()].copy_from_slice(strings);
    for (section, kind, offset, len, link, first, entry) in
        [(1, 3u32, 256, strings.len(), 0u32, 0u32, 0u64), (2, 11, symbols, 72, 1, 1, 24)]
    {
        let at = 64 + section * 64;
        data[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        data[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        data[at + 32..at + 40].copy_from_slice(&(len as u64).to_le_bytes());
        data[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        data[at + 44..at + 48].copy_from_slice(&first.to_le_bytes());
        data[at + 48..at + 56].copy_from_slice(&8u64.to_le_bytes());
        data[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    for (index, name) in [(1, 1u32), (2, 7)] {
        let at = symbols + index * 24;
        data[at..at + 4].copy_from_slice(&name.to_le_bytes());
        data[at + 4] = 0x11;
        data[at + 6..at + 8].copy_from_slice(&0xfff1u16.to_le_bytes());
    }
    data
}

fn reference(name: &'static [u8], kind: DsoRefKind) -> DsoRef<'static> {
    DsoRef { variant_cc: false, name, kind, sym_type: 0, versioned: name.contains(&b'@'), symbol_index: 0 }
}

#[test]
fn one_and_two_workers_keep_definition_reference_and_needed_slots() {
    let storage = LinkStorage::new();
    let bytes = image();
    let mut dsos: Vec<_> = ["first.so", "second.so", "needed.so"]
        .into_iter()
        .map(|name| SharedObject::parse(&storage, name.into(), name, &bytes, false).unwrap())
        .collect();
    assert!(dsos.iter().all(|dso| dso.defs.len() == 2));
    for dso in &mut dsos {
        dso.refs = vec![
            reference(b"strong", DsoRefKind::Strong),
            reference(b"libdependency.so", DsoRefKind::Needed),
            reference(b"first", DsoRefKind::Weak),
            reference(b"versioned@V1", DsoRefKind::Strong),
            reference(b"missing", DsoRefKind::Weak),
        ];
    }
    let context = bald_input_name::NameHashContext::default();
    let (direct, needed) = dsos.split_at(2);
    let lookup = |name: &[u8]| match name {
        b"first" => Some(GlobalId::from_usize_unchecked(0)),
        b"second" => Some(GlobalId::from_usize_unchecked(1)),
        b"strong" => Some(GlobalId::from_usize_unchecked(2)),
        b"versioned@V1" => Some(GlobalId::from_usize_unchecked(3)),
        _ => None,
    };
    for workers in [1, 2] {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
        pool.install(|| {
            for (direct, needed) in [(direct, needed), (&[][..], &[][..])] {
                let expected_names = export_candidate_names(direct, needed);
                let expected: Vec<_> = expected_names.iter().map(|name| lookup(name)).collect();
                for mode in 0..3 {
                    let calls = Mutex::new(Vec::new());
                    let native = |id: GlobalId| mode == 2 || mode == 1 && id.index() == 3;
                    let (found, regular) = collect(
                        direct,
                        needed,
                        (context.keys(), |name: &[u8], confirm: Option<u64>| {
                            assert!(confirm.is_none_or(|c| c == bald_input_name::name_confirm(context.keys(), name)));
                            calls.lock().unwrap().push(name.to_vec());
                            lookup(name)
                        }),
                        native,
                        None,
                    );
                    assert_eq!(found, expected);
                    assert_eq!(regular, expected.iter().copied().flatten().any(native));
                    let mut seen = calls.into_inner().unwrap();
                    let mut names: Vec<_> = expected_names.iter().map(|name| name.to_vec()).collect();
                    if workers != 1 {
                        seen.sort();
                        names.sort();
                    }
                    assert_eq!(seen, names, "each name looked up once, including misses and duplicates");
                }
            }
        });
    }
}
