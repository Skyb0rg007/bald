use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::DsoId;
use bald_layout_dyn_strings::strings::{LoaderStrings, append_loader_strings};
use rustc_hash::FxHashSet;

// A shared object with only the mandatory null dynamic symbol. Loader metadata
// is supplied below so the test exercises direct and transitive provenance.
fn empty_dso() -> Vec<u8> {
    let mut bytes = vec![0; 288];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    for (index, kind, offset, size, link, entsize) in [(1, 3u32, 256u64, 1u64, 0u32, 0u64), (2, 11, 264, 24, 1, 24)] {
        let at = 64 + index * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&entsize.to_le_bytes());
    }
    bytes
}

fn options(depaudit: Option<&str>) -> LoaderStrings<'_> {
    LoaderStrings {
        archive_order: None,
        shared: false,
        soname: None,
        rpath: None,
        audit: None,
        depaudit,
        filter: &[],
        auxiliary: &[],
    }
}

#[test]
fn audits_follow_command_line_provenance_including_dropped_as_needed() {
    let storage = LinkStorage::new();
    let bytes = empty_dso();
    let mut dsos = ["direct.so", "transitive.so", "dropped.so"]
        .map(|name| SharedObject::parse(&storage, name.into(), name, &bytes, false).unwrap());
    dsos[0].audit = vec![b"A::dup"];
    dsos[1].indirect = true;
    dsos[1].audit = vec![b"B"];
    dsos[2].as_needed = true;
    dsos[2].audit = vec![b"dup:C"];
    let ids: Vec<_> = (0..3).map(DsoId::from_usize_unchecked).collect();
    let mut strings = vec![0];
    let metadata =
        append_loader_strings(&mut strings, &dsos, &FxHashSet::default(), &ids, options(Some("E:A"))).unwrap();
    assert_eq!(metadata.needed.len(), 1);
    let offset = metadata.depaudit.unwrap().index();
    assert_eq!(&strings[offset..], b"E:A:dup:C\0");
}

#[test]
fn transitive_audits_do_not_create_or_normalize_depaudit() {
    let storage = LinkStorage::new();
    let bytes = empty_dso();
    let mut dso = SharedObject::parse(&storage, "indirect.so".into(), "indirect.so", &bytes, false).unwrap();
    dso.indirect = true;
    dso.audit = vec![b"transitive"];
    for explicit in [None, Some("A::A")] {
        let mut strings = vec![0];
        let metadata = append_loader_strings(
            &mut strings,
            std::slice::from_ref(&dso),
            &FxHashSet::default(),
            &[DsoId::from_usize_unchecked(0)],
            options(explicit),
        )
        .unwrap();
        assert!(metadata.needed.is_empty());
        assert_eq!(
            metadata.depaudit.map(|offset| &strings[offset.index()..strings.len() - 1]),
            explicit.map(str::as_bytes)
        );
    }
}
