use bald_elf_types::{SHF_EXCLUDE, SHT_GNU_OBJECT_ONLY};
use bald_input_parse::{object_only, parse_object};
use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn object(symbol: &str, ir: bool, payload: Option<&[u8]>) -> Vec<u8> {
    let mut names = b"\0.shstrtab\0.strtab\0.symtab\0.text\0".to_vec();
    let ir_name = names.len();
    names.extend_from_slice(b".gnu.lto_.symtab.mock\0");
    let payload_name = names.len();
    names.extend_from_slice(b".gnu_object_only\0");
    let mut strings = vec![0];
    strings.extend_from_slice(symbol.as_bytes());
    strings.push(0);
    let mut symbols = vec![0; 48];
    put32(&mut symbols, 24, 1);
    symbols[28] = 0x12;
    put16(&mut symbols, 30, 4);
    put64(&mut symbols, 40, 1);
    let mut record = b"ir_part\0\0\0".to_vec();
    record.extend_from_slice(&[0; 13]);
    let mut sections =
        vec![(0, 0, 0, vec![]), (1, 3, 0, names), (11, 3, 0, strings), (19, 2, 0, symbols), (27, 1, 6, vec![0xc3])];
    if ir {
        sections.push((ir_name, 1, SHF_EXCLUDE, record));
    }
    if let Some(payload) = payload {
        sections.push((payload_name, SHT_GNU_OBJECT_ONLY, SHF_EXCLUDE, payload.to_vec()));
    }
    let mut bytes = vec![0; 64 + 64 * sections.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, 1);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 40, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 58, 64);
    put16(&mut bytes, 60, sections.len() as u16);
    put16(&mut bytes, 62, 1);
    for (index, (name, kind, flags, content)) in sections.into_iter().enumerate().skip(1) {
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let offset = bytes.len();
        bytes.extend_from_slice(&content);
        let at = 64 + 64 * index;
        put32(&mut bytes, at, name as u32);
        put32(&mut bytes, at + 4, kind);
        put64(&mut bytes, at + 8, flags);
        put64(&mut bytes, at + 24, offset as u64);
        put64(&mut bytes, at + 32, content.len() as u64);
        put64(&mut bytes, at + 48, 1);
        if index == 3 {
            put32(&mut bytes, at + 40, 2);
            put32(&mut bytes, at + 44, 1);
            put64(&mut bytes, at + 56, 24);
        }
    }
    bytes
}

#[test]
fn native_summary_and_materialization_preserve_distinct_ownership() {
    let storage = LinkStorage::new();
    let native = object("native_part", false, None);
    let outer = object("fat_fallback", true, Some(&native));
    let scan = scan_member_retained(&storage, "lib.a(combined.o)", &outer).unwrap();
    assert!(scan.is_lto && scan.summary_known && scan.has_object_only);
    assert_eq!(scan.symbols.len(), 2);
    assert!(matches!(scan.symbols[0], LazySym::StrongDef(b"ir_part")));
    assert!(matches!(scan.symbols[1], LazySym::StrongDef(b"native_part")));
    assert_ne!(scan.metadata[0].flags & GsymMeta::PLUGIN_IR_DEFINITION, 0);
    assert_eq!(scan.metadata[1].flags & GsymMeta::PLUGIN_IR_DEFINITION, 0);
    assert_eq!(scan.metadata[0].flags & GsymMeta::PLAIN_NATIVE_MEMBER, 0);
    assert_ne!(scan.metadata[0].flags & GsymMeta::NATIVE_PLUGIN_SUMMARY, 0);
    let loaded = object_only::load(&storage, "lib.a(combined.o)", &outer, (5, 17)).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].origin.archive_name_len(), 5);
    assert_eq!(loaded[0].origin.rank(), 17);
    assert_ne!(loaded[0].gsym_meta[0].flags & GsymMeta::NATIVE_PLUGIN_OBJECT, 0);
    let reparsed = parse_object(&storage, "rewritten.o", &native).unwrap();
    assert_eq!(reparsed.gsym_meta[0].flags & GsymMeta::NATIVE_PLUGIN_OBJECT, 0);
    object_only::preserve_native_payload(reparsed, loaded[0]);
    assert_ne!(reparsed.gsym_meta[0].flags & GsymMeta::NATIVE_PLUGIN_OBJECT, 0);
    let names: Vec<_> = loaded[0].symbols[loaded[0].first_global..].iter().map(|s| loaded[0].sym_name(s)).collect();
    assert_eq!(names, [b"native_part".as_slice()]);
}

#[test]
fn malformed_and_recursive_native_payloads_are_rejected() {
    let storage = LinkStorage::new();
    let nested = object("bad", true, None);
    let outer = object("fallback", true, Some(&nested));
    assert!(scan_member_retained(&storage, "nested.o", &outer).is_err());
    assert!(object_only::load(&storage, "nested.o", &outer, (0, 0)).is_err());
    let native = object("native", false, None);
    let mut outer = object("fallback", true, Some(&native));
    put64(&mut outer, 64 + 6 * 64 + 24, u64::MAX);
    assert!(scan_member_retained(&storage, "truncated.o", &outer).is_err());
    assert!(object_only::load(&storage, "truncated.o", &outer, (0, 0)).is_err());
}

#[test]
fn native_subset_excludes_fat_fallback_and_keeps_native_order() {
    let storage = LinkStorage::new();
    let native_bytes = object("native", false, None);
    let ir_bytes = object("fat", true, None);
    let first = parse_object(&storage, "native.o", &native_bytes).unwrap();
    let ir = parse_object(&storage, "fat.o", &ir_bytes).unwrap();
    let files = [&*ir, &*first];
    let subset = object_only::native_inputs(&storage, &files, &[1, 0], &[1]).unwrap().unwrap();
    assert_eq!(subset.len(), 1);
    assert_eq!(subset[0].name, "native.o");
    assert!(object_only::native_inputs(&storage, &[&*first], &[0], &[9]).unwrap().is_none());
    assert!(object_only::native_inputs(&storage, &[&*ir], &[0], &[0]).unwrap().is_none());
    let plain = scan_member_retained(&storage, "native.o", &native_bytes).unwrap();
    assert!(!plain.has_object_only);
    assert_eq!(std::mem::size_of_val(&plain), 40);
}

#[test]
fn repeated_archive_member_names_do_not_hide_distinct_native_inputs() {
    let storage = LinkStorage::new();
    let native_bytes = object("native", false, None);
    let ir_bytes = object("fat", true, None);
    let native = parse_object(&storage, "lib.a(same.o)", &native_bytes).unwrap();
    let ir = parse_object(&storage, "lib.a(same.o)", &ir_bytes).unwrap();
    native.origin = native.origin.with_archive_name_len(5);
    ir.origin = ir.origin.with_archive_name_len(5);
    let subset = object_only::native_inputs(&storage, &[&*ir, &*native], &[1, 0], &[1]).unwrap().unwrap();
    assert_eq!(subset.len(), 1);
    assert!(std::ptr::eq(subset[0], &*native));
}

#[test]
fn renamed_native_metadata_is_not_a_second_plugin_input() {
    let storage = LinkStorage::new();
    let native = object("native_part", false, None);
    let mut renamed = object("fat_fallback", true, Some(&native));
    let old_name = b".gnu_object_only\0";
    let offset = renamed.windows(old_name.len()).position(|row| row == old_name).unwrap();
    renamed[offset..offset + old_name.len()].copy_from_slice(b".renamed_payload\0");
    let summary = scan_member_retained(&storage, "renamed.o", &renamed).unwrap();
    assert!(summary.is_lto && !summary.has_object_only);
    assert_eq!(summary.symbols.len(), 1);
    assert!(matches!(summary.symbols[0], LazySym::StrongDef(b"ir_part")));
    assert!(object_only::load(&storage, "renamed.o", &renamed, (0, 0)).unwrap().is_empty());
    // The original canonical name still selects the native container.
    let combined = object("fat_fallback", true, Some(&native));
    let loaded = object_only::load(&storage, "combined.o", &combined, (0, 0)).unwrap();
    assert_eq!(loaded.len(), 1);
}

#[test]
fn native_subset_owns_weak_selection_without_outer_archive_arrival_ranks() {
    let storage = LinkStorage::new();
    let mut native_bytes = object("choice", false, None);
    let symbol_header = 64 + 3 * 64;
    let symbols = u64::from_le_bytes(native_bytes[symbol_header + 24..symbol_header + 32].try_into().unwrap()) as usize;
    native_bytes[symbols + 28] = 0x22; // STB_WEAK, STT_FUNC.
    let ir_bytes = object("fat", true, None);
    let archived = parse_object(&storage, "lib.a(member.o)", &native_bytes).unwrap();
    archived.origin = archived.origin.with_archive_name_len(5).with_rank(1).with_load_order(1, true);
    let ir = parse_object(&storage, "fat.o", &ir_bytes).unwrap();
    let plain = parse_object(&storage, "plain.o", &native_bytes).unwrap();
    plain.origin = plain.origin.with_rank(3).with_load_order(3, false);
    assert!(archived.origin.loaded_before(plain.origin));
    let subset = object_only::native_inputs(&storage, &[&*archived, &*ir, &*plain], &[0, 1, 2], &[1]).unwrap().unwrap();
    assert_eq!(subset.iter().map(|file| file.name).collect::<Vec<_>>(), ["plain.o", "lib.a(member.o)"]);
    assert!(!subset[1].origin.loaded_before(subset[0].origin), "inner order must select the plain weak definition");
    assert_eq!(subset[0].origin.load_order(), 0);
    assert_eq!(subset[1].origin.extraction_order(), 0);
    assert_eq!(subset[1].origin.archive_name_len(), 5);
    assert_eq!(subset[1].origin.rank(), 1);
    assert_eq!(subset[0].origin.rank(), 3);
    assert_eq!(archived.origin.load_order(), 1, "the outer link keeps its original archive ownership");
    assert_eq!(archived.origin.extraction_order(), 1);
    assert_eq!(plain.origin.load_order(), 3);
    assert!(!std::ptr::eq(subset[0], &*plain));
    assert!(!std::ptr::eq(subset[1], &*archived));
}
