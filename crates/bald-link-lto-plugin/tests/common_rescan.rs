use bald_dynamic::SharedObject;
use bald_input_load::InputContext;
use bald_input_parse::parse_object;
use bald_input_scan::{retain_plugin_summary, retain_summary};
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LtoUnit, MemberUnit, RawInput};
use bald_link_lto_plugin::runtime::select;
use bald_resolve_extract_types::Roots;

#[test]
fn common_rescan_preserves_a_library_already_needed_before_late_member_references() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let symbols = [
        vec![LazySym::WeakUndef(b"f3")],
        vec![LazySym::StrongDef(b"f3")],
        vec![LazySym::StrongDef(b"f1"), LazySym::StrongUndef(b"f3")],
        vec![LazySym::Common(b"f1")],
        vec![LazySym::StrongUndef(b"f3")],
    ];
    let retained: Vec<_> = symbols
        .into_iter()
        .enumerate()
        .map(|(index, s)| {
            if index == 2 || index == 4 {
                retain_summary(&storage, keys, s.len(), s.into_iter())
            } else {
                retain_plugin_summary(&storage, keys, s.len(), s.into_iter())
            }
        })
        .collect();
    let units: Vec<_> = (0..5)
        .map(|i| LtoUnit {
            read_until: 0,
            has_object_only: i == 4,
            grouped: false.into(),
            name: ["weak.o", "lib.a(ir.o)", "unused", "common.o", "native.o"][i],
            archive_name_len: if i == 1 { 5 } else { 0 },
            archive_offset: None,
            rank: [2, 4, 4, 6, 8][i],
            data: &[],
            syms: Some(retained[i].0),
            meta: retained[i].1,
            lazy: i == 1,
        })
        .collect();
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "lib.a(native.o)",
        archive_name_len: 5,
        rank: 4,
        read_until: Default::default(),
        data: &[],
        syms: retained[2].0,
        meta: retained[2].1,
    };
    let native_image = object_bytes(&[(b"f3", true)]);
    let native = parse_object(&storage, "native.o", &native_image).unwrap();
    let image = shared_image();
    let mut library = SharedObject::parse(&storage, "libd.so".into(), "libd.so", &image, true).unwrap();
    library.defs.map_mut().remove(b"f1".as_slice());
    library.rank = 10;
    let raw = [
        RawInput::Lto(&units[0]),
        RawInput::Lto(&units[1]),
        RawInput::Member(&member),
        RawInput::Lto(&units[3]),
        RawInput::Object(native),
        RawInput::Dso(Box::new(library)),
    ];
    let context = InputContext::new(&storage, Default::default(), false, false, None);
    let selected = select(&context, &raw, Roots::default(), None, false, None).unwrap().unwrap();
    assert!(selected.selection.live[2], "COMMON must fetch its native strong upgrade");
    assert!(!selected.selection.live[1], "the late native reference must use the already retained DSO");
    assert!(selected.after_plugin.contains(&2));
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

fn object_bytes(symbols: &[(&[u8], bool)]) -> Vec<u8> {
    let sections = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut strings = vec![0];
    let offsets: Vec<_> = symbols
        .iter()
        .map(|(name, _)| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name);
            strings.push(0);
            offset
        })
        .collect();
    let sym_size = (symbols.len() + 1) * 24;
    let str_at = 392 + sym_size;
    let names_at = str_at + strings.len();
    let mut bytes = vec![0; names_at + sections.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 5), (62, 4)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, name, kind, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, sym_size as u64, 8),
        (3, 15, 3, str_at as u64, strings.len() as u64, 1),
        (4, 23, 3, names_at as u64, sections.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
    }
    bytes[136..144].copy_from_slice(&6u64.to_le_bytes());
    bytes[232..236].copy_from_slice(&3u32.to_le_bytes());
    bytes[236..240].copy_from_slice(&1u32.to_le_bytes());
    bytes[248..256].copy_from_slice(&24u64.to_le_bytes());
    for (i, ((_, undefined), offset)) in symbols.iter().zip(offsets).enumerate() {
        let at = 392 + (i + 1) * 24;
        bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 4] = 0x10;
        bytes[at + 6..at + 8].copy_from_slice(&u16::from(!undefined).to_le_bytes());
    }
    bytes[str_at..names_at].copy_from_slice(&strings);
    bytes[names_at..].copy_from_slice(sections);
    bytes
}
