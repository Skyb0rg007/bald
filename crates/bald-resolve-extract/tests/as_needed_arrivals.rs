use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LtoUnit, RawInput};
use bald_resolve_extract::select_raw_recorded;
use bald_resolve_extract_types::Roots;
use bald_resolve_types::{name_confirm, name_hash};

#[test]
fn needed_dso_answers_later_reference_without_backward_archive_member() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let symbols = [
        vec![LazySym::StrongUndef(b"g0")],
        vec![LazySym::StrongDef(b"g0")],
        vec![LazySym::StrongDef(b"f3"), LazySym::StrongDef(b"f1")],
        vec![LazySym::StrongUndef(b"f3")],
        vec![LazySym::StrongUndef(b"f1")],
    ];
    let meta: Vec<Vec<GsymMeta>> = symbols
        .iter()
        .map(|syms| {
            syms.iter()
                .map(|symbol| {
                    let name = match symbol {
                        LazySym::StrongUndef(n) | LazySym::StrongDef(n) => *n,
                        LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::Common(_) => unreachable!(),
                    };
                    GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) }
                })
                .collect()
        })
        .collect();
    let units: Vec<LtoUnit<'_>> = (0..5)
        .map(|i| LtoUnit {
            read_until: 0,
            has_object_only: false,
            grouped: false.into(),
            name: ["a.o", "early.a(m0.o)", "early.a(m1.o)", "main.o", "late.o"][i],
            archive_name_len: if i == 1 || i == 2 { 7 } else { 0 },
            archive_offset: None,
            rank: [0, 1, 1, 2, 4][i],
            data: &[],
            syms: Some(&symbols[i]),
            meta: &meta[i],
            lazy: i == 1 || i == 2,
        })
        .collect();
    let image = shared_image();
    let mut dso = SharedObject::parse(&storage, "libd.so".into(), "libd.so", &image, true).unwrap();
    dso.rank = 3;
    let raw = [
        RawInput::Lto(&units[0]),
        RawInput::Lto(&units[1]),
        RawInput::Lto(&units[2]),
        RawInput::Lto(&units[3]),
        RawInput::Dso(Box::new(dso)),
        RawInput::Lto(&units[4]),
    ];
    for record in [false, true] {
        let mut why = Vec::new();
        let selection =
            select_raw_recorded(&storage, &raw, Roots::default(), record.then_some(&mut why)).unwrap().unwrap();
        assert!(!selection.live[2], "unexpected member: record={record}, load_at={:?}", selection.load_at);
    }
}

// Minimal ELF64 shared definition table: f3 and f1 are ordinary functions.
fn shared_image() -> Vec<u8> {
    let strings = b"\0f3\0f1\0";
    let symbols = 320 + strings.len();
    let text = symbols + 72;
    let mut image = vec![0; text + 2];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[40..48].copy_from_slice(&64u64.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    image[60..62].copy_from_slice(&4u16.to_le_bytes());
    image[320..symbols].copy_from_slice(strings);
    for (section, kind, flags, offset, size, link, entry) in
        [(1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64), (2, 11, 2, symbols, 72, 1, 24), (3, 1, 6, text, 2, 0, 0)]
    {
        let at = 64 + section * 64;
        image[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        image[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        image[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        image[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
        image[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        image[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
        image[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    for (symbol, name) in [(1, 1u32), (2, 4u32)] {
        let at = symbols + symbol * 24;
        image[at..at + 4].copy_from_slice(&name.to_le_bytes());
        image[at + 4] = 0x12;
        image[at + 6..at + 8].copy_from_slice(&3u16.to_le_bytes());
        image[at + 16..at + 24].copy_from_slice(&1u64.to_le_bytes());
    }
    image[text..].copy_from_slice(&[0xc3, 0xc3]);
    image
}
