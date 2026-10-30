use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::build;
use std::path::PathBuf;

fn stream(entries: &[(&[u16], u16, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0; 32];
    bytes[4] = 32;
    bytes[8..10].copy_from_slice(&0xffffu16.to_le_bytes());
    bytes[12..14].copy_from_slice(&0xffffu16.to_le_bytes());
    for &(name, language, data) in entries {
        let mut header = vec![0; 8];
        header.extend_from_slice(&0xffffu16.to_le_bytes());
        header.extend_from_slice(&10u16.to_le_bytes());
        for &ch in name.iter().chain(std::iter::once(&0)) {
            header.extend_from_slice(&ch.to_le_bytes());
        }
        header.resize(header.len().next_multiple_of(4), 0);
        header.extend_from_slice(&[0; 6]);
        header.extend_from_slice(&language.to_le_bytes());
        header.extend_from_slice(&[0; 8]);
        let len = header.len() as u32;
        header[..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        header[4..8].copy_from_slice(&len.to_le_bytes());
        bytes.extend(header);
        bytes.extend(data);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    bytes
}
fn emit(files: &[PathBuf], machine: u16) -> (Vec<u8>, Vec<String>) {
    let opts = PeArgs {
        force_multiple_res: true,
        timestamp: 0x12345678,
        ..Default::default()
    };
    let mut warnings = Vec::new();
    let object = build(
        files,
        &mut [],
        &opts,
        machine,
        (false, false),
        CacheRecorder::default(),
        &mut warnings,
    )
    .unwrap()
    .unwrap();
    (object, warnings)
}
fn leaves(bytes: &[u8]) -> Vec<(Vec<u16>, u16, Vec<u8>)> {
    let object = CoffObject::parse("r.obj", bytes).unwrap();
    let tree = object.section_data(&object.sections[0]);
    let word = |at| u32::from_le_bytes(tree[at..at + 4].try_into().unwrap()) as usize;
    let half = |at| u16::from_le_bytes(tree[at..at + 2].try_into().unwrap());
    assert_eq!(word(16), 10);
    let names = word(20) & 0x7fff_ffff;
    (0..usize::from(half(names + 12)) + usize::from(half(names + 14)))
        .flat_map(|i| {
            let at = word(names + 16 + i * 8) & 0x7fff_ffff;
            let name: Vec<_> = (0..usize::from(half(at)))
                .map(|i| half(at + 2 + i * 2))
                .collect();
            let languages = word(names + 20 + i * 8) & 0x7fff_ffff;
            (0..usize::from(half(languages + 14))).map(move |j| {
                let lang = word(languages + 16 + j * 8) as u16;
                let entry = word(languages + 20 + j * 8);
                let start = word(entry);
                assert_eq!(start % 8, 0);
                assert_eq!(word(entry + 8), 0);
                (
                    name.clone(),
                    lang,
                    tree[start..start + word(entry + 4)].to_vec(),
                )
            })
        })
        .collect()
}
#[test]
fn ordinary_sources_keep_first_payload_and_diagnostic_order() {
    let dir = tempfile::tempdir().unwrap();
    let alpha: Vec<_> = "alpha".encode_utf16().collect();
    let beta: Vec<_> = "beta".encode_utf16().collect();
    let files: Vec<_> = ["first.res", "second.res", "third.res"]
        .map(|f| dir.path().join(f))
        .into();
    for (path, records) in files.iter().zip([
        vec![(alpha.as_slice(), 0x409, b"first-a".as_slice())],
        vec![(beta.as_slice(), 0x409, b"first-b".as_slice())],
        vec![
            (alpha.as_slice(), 0x409, b"discard-a".as_slice()),
            (beta.as_slice(), 0x409, b"discard-b".as_slice()),
        ],
    ]) {
        std::fs::write(path, stream(&records)).unwrap();
    }
    let (bytes, warnings) = emit(&files, 0x8664);
    assert_eq!(
        leaves(&bytes),
        vec![
            (alpha, 0x409, b"first-a".to_vec()),
            (beta, 0x409, b"first-b".to_vec())
        ]
    );
    assert_eq!(warnings, ["alpha", "beta"].into_iter().enumerate().map(|(i, name)| format!(
        "duplicate resource: type RCDATA (ID 10)/name \"{name}\"/language 1033, in {} and in {}", files[i].display(), files[2].display())).collect::<Vec<_>>());
}
#[test]
fn unicode_case_languages_and_machine_fields_remain_intact() {
    let dir = tempfile::tempdir().unwrap();
    let files = [dir.path().join("unicode.res")];
    let names: Vec<Vec<_>> = ["Alpha", "alpha", "λ_日本語_🦀"]
        .map(|n| n.encode_utf16().collect())
        .into();
    let records: Vec<_> = names
        .iter()
        .flat_map(|n| {
            [
                (n.as_slice(), 0x409, b"payload".as_slice()),
                (n.as_slice(), 0x411, b"".as_slice()),
            ]
        })
        .collect();
    std::fs::write(&files[0], stream(&records)).unwrap();
    let mut expected: Vec<_> = records
        .iter()
        .map(|&(n, l, d)| (n.to_vec(), l, d.to_vec()))
        .collect();
    expected.sort();
    for machine in [0x8664, 0xaa64, 0x14c] {
        let (bytes, warnings) = emit(&files, machine);
        assert!(warnings.is_empty());
        assert_eq!(u16::from_le_bytes(bytes[..2].try_into().unwrap()), machine);
        assert_eq!(
            u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            0x12345678
        );
        assert_eq!(leaves(&bytes), expected);
    }
}

#[test]
fn numeric_type_boundaries_and_numeric_names_keep_their_labels() {
    let types: [(u16, &str); 11] = [
        (0, "ID 0"),
        (1, "CURSOR (ID 1)"),
        (12, "GROUP_CURSOR (ID 12)"),
        (13, "ID 13"),
        (14, "GROUP_ICON (ID 14)"),
        (15, "ID 15"),
        (16, "VERSIONINFO (ID 16)"),
        (18, "ID 18"),
        (24, "MANIFEST (ID 24)"),
        (25, "ID 25"),
        (65535, "ID 65535"),
    ];
    let mut bytes = stream(&[]);
    for &(typ, _) in &types {
        let mut record = [0u8; 32];
        record[4] = 32;
        record[8..10].copy_from_slice(&0xffffu16.to_le_bytes());
        record[10..12].copy_from_slice(&typ.to_le_bytes());
        record[12..14].copy_from_slice(&0xffffu16.to_le_bytes());
        record[14..16].copy_from_slice(&65535u16.to_le_bytes());
        record[22..24].copy_from_slice(&0x409u16.to_le_bytes());
        bytes.extend(record);
    }
    let dir = tempfile::tempdir().unwrap();
    let files = [dir.path().join("first.res"), dir.path().join("second.res")];
    for file in &files {
        std::fs::write(file, &bytes).unwrap();
    }
    let (object, warnings) = emit(&files, 0x8664);
    assert_eq!(
        CoffObject::parse("r.obj", &object)
            .unwrap()
            .relocs(0)
            .count(),
        types.len()
    );
    assert_eq!(
        warnings,
        types
            .iter()
            .map(|&(_, label)| format!(
                "duplicate resource: type {label}/name ID 65535/language 1033, in {} and in {}",
                files[0].display(),
                files[1].display()
            ))
            .collect::<Vec<_>>()
    );
}

#[test]
fn precompiled_resources_round_trip_and_leave_the_original_image() {
    let dir = tempfile::tempdir().unwrap();
    let name: Vec<_> = "kept".encode_utf16().collect();
    let files = [dir.path().join("input.res")];
    std::fs::write(&files[0], stream(&[(&name, 0x409, b"<xml/>")])).unwrap();
    let (bytes, warnings) = emit(&files, 0x8664);
    assert!(warnings.is_empty());
    let mut objects = [CoffObject::parse("r.obj", &bytes).unwrap()];
    let opts = PeArgs {
        manifest_embed: true,
        ..Default::default()
    };
    let merged = build(
        &[],
        &mut objects,
        &opts,
        0x8664,
        (false, false),
        CacheRecorder::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .unwrap();
    assert!(objects[0].is_droppable_section(0));
    assert_eq!(leaves(&merged), vec![(name, 0x409, b"<xml/>".to_vec())]);
}

#[test]
fn res_version_and_characteristics_do_not_require_an_external_converter() {
    let dir = tempfile::tempdir().unwrap();
    let name: Vec<_> = "metadata".encode_utf16().collect();
    let file = dir.path().join("metadata.res");
    let plain = stream(&[(&name, 0x409, b"payload")]);
    std::fs::write(&file, &plain).unwrap();
    let (expected, _) = emit(std::slice::from_ref(&file), 0x8664);
    let mut metadata = plain;
    let header_size = u32::from_le_bytes(metadata[36..40].try_into().unwrap()) as usize;
    let fields = 32 + header_size - 16;
    for offset in [8, 12] {
        metadata[fields + offset..fields + offset + 4].copy_from_slice(&123u32.to_le_bytes());
    }
    std::fs::write(&file, metadata).unwrap();
    let mut objects = [CoffObject::parse("plain.obj", &expected).unwrap()];
    let actual = build(
        &[file],
        &mut objects,
        &PeArgs {
            force_multiple_res: true,
            timestamp: 0x12345678,
            ..Default::default()
        },
        0x8664,
        (true, false),
        CacheRecorder::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(leaves(&actual), leaves(&expected));
}
