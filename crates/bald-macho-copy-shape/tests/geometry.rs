use bald_macho_copy_shape::body;
use bald_macho_types::{CPU_TYPE_ARM64, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT};

fn object(size: usize) -> Vec<u8> {
    let mut data = vec![0; 208 + size + 48];
    for (at, word) in [
        (0, MH_MAGIC_64),
        (4, CPU_TYPE_ARM64 as u32),
        (12, MH_OBJECT),
        (16, 2),
        (20, 176),
        (32, LC_SEGMENT_64),
        (36, 152),
        (96, 1),
        (152, 208),
        (184, LC_SYMTAB),
        (188, 24),
        (192, (208 + size) as u32),
        (196, 1),
        (200, (224 + size) as u32),
        (204, 32),
    ] {
        data[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    data[40..46].copy_from_slice(b"__DATA");
    data[104..110].copy_from_slice(b"__data");
    data[120..126].copy_from_slice(b"__DATA");
    data[144..152].copy_from_slice(&(size as u64).to_le_bytes());
    data[208..208 + size].fill(37);
    let symbol = 208 + size;
    data[symbol..symbol + 4].copy_from_slice(&1u32.to_le_bytes());
    data[symbol + 4] = 0xf;
    data[symbol + 5] = 1;
    data[symbol + 17..symbol + 26].copy_from_slice(b"_payload\0");
    data
}
fn entry(name: &str, data: &[u8], bsd: bool) -> Vec<u8> {
    let field = if name == "/" {
        "/".to_owned()
    } else if bsd {
        format!("#1/{}", name.len())
    } else {
        format!("{name}/")
    };
    let size = data.len() + if bsd { name.len() } else { 0 };
    let mut bytes =
        format!("{field:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 0).into_bytes();
    if bsd {
        bytes.extend_from_slice(name.as_bytes());
    }
    bytes.extend_from_slice(data);
    if !bytes.len().is_multiple_of(2) {
        bytes.push(b'\n');
    }
    bytes
}
#[test]
fn plain_body_has_start_aliases_and_disjoint_metadata() {
    let bytes = object((4 << 20) + 13);
    assert_eq!(body(&bytes), Some(208..bytes.len() - 48));
    for (at, value) in [(192, 216u32), (200, 216), (164, 1), (196, 2), (32, 0x29)] {
        let mut invalid = bytes.clone();
        invalid[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(body(&invalid).is_none(), "field={at}");
    }
    let mut shifted = bytes.clone();
    let symbol = shifted.len() - 48;
    shifted[symbol + 8..symbol + 16].copy_from_slice(&1u64.to_le_bytes());
    assert!(body(&shifted).is_none());
}
#[test]
fn bsd_archives_require_one_payload_and_real_index_offsets() {
    let object = object((4 << 20) + 13);
    for bsd in [false, true] {
        let mut index = [0; 25];
        index[..4].copy_from_slice(&8u32.to_le_bytes());
        index[12..16].copy_from_slice(&9u32.to_le_bytes());
        index[16..].copy_from_slice(b"_payload\0");
        let first = entry("__.SYMDEF", &index, true);
        let header = 8 + first.len();
        index[8..12].copy_from_slice(&(header as u32).to_le_bytes());
        let assemble = |index: &[u8]| {
            let mut archive = b"!<arch>\n".to_vec();
            archive.extend(entry("__.SYMDEF", index, true));
            archive.extend(entry("part.o", &object, bsd));
            archive
        };
        let mut archive = assemble(&index);
        let expected = header + 60 + if bsd { 6 } else { 0 } + 208;
        assert_eq!(body(&archive), Some(expected..expected + (4 << 20) + 13));
        archive.extend(entry("second.o", &object, bsd));
        assert!(body(&archive).is_none());
        index[8..12].copy_from_slice(&((expected + 100) as u32).to_le_bytes());
        assert!(body(&assemble(&index)).is_none());
    }
}

#[test]
fn gnu_indexes_cannot_interpret_data_bytes_as_member_headers() {
    let object = object((4 << 20) + 13);
    let mut index = [0; 17];
    index[..4].copy_from_slice(&1u32.to_be_bytes());
    index[8..].copy_from_slice(b"_payload\0");
    let header = 8 + entry("/", &index, false).len();
    index[4..8].copy_from_slice(&(header as u32).to_be_bytes());
    let assemble = |index: &[u8]| {
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend(entry("/", index, false));
        archive.extend(entry("part.o", &object, false));
        archive
    };
    assert!(body(&assemble(&index)).is_some());
    index[4..8].copy_from_slice(&((header + 512) as u32).to_be_bytes());
    assert!(body(&assemble(&index)).is_none());
}
