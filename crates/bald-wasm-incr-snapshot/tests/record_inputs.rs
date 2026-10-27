mod reference;
use bald_wasm_incr_snapshot::Snapshot;
use bald_wasm_incr_snapshot::record::{InputFile, InputKind, Placed, record};
use bald_wasm_incr_state::stamp::OutputStamp;
const OBJECT: &[u8] = include_bytes!("fixtures/record-object.o");

fn compare(files: &[InputFile<'_>], placed_names: &[&str]) {
    let old_files: Vec<_> = files
        .iter()
        .map(|file| reference::InputFile {
            path: file.path.clone(),
            data: file.data,
            kind: match &file.kind {
                InputKind::Object => reference::InputKind::Object,
                InputKind::Opaque => reference::InputKind::Opaque,
                InputKind::Archive(members) => reference::InputKind::Archive(members.clone()),
            },
        })
        .collect();
    let placed: Vec<_> = placed_names
        .iter()
        .enumerate()
        .map(|(i, &name)| Placed {
            name: name.to_owned(),
            structure: 0,
            segments: Default::default(),
            customs: vec![i as u64, 0],
            code_offsets: i % 2 == 0,
            offsets: Vec::new(),
            code: Vec::new(),
            data: Vec::new(),
        })
        .collect();
    let old_placed: Vec<_> = placed_names
        .iter()
        .enumerate()
        .map(|(i, &name)| reference::Placed {
            name: name.to_owned(),
            structure: 0,
            segments: Default::default(),
            customs: vec![i as u64, 0],
            code_offsets: i % 2 == 0,
            offsets: Vec::new(),
            code: Vec::new(),
            data: Vec::new(),
        })
        .collect();
    let stamp = OutputStamp::from_words([8, 2, 3, 4, u64::MAX]);
    let expected = reference::record(b"\0asm\x01\0\0\0", stamp, &old_files, old_placed)
        .unwrap()
        .encode();
    let actual = record(b"\0asm\x01\0\0\0", stamp, files, placed)
        .unwrap()
        .encode();
    assert_eq!(actual, expected);
    assert_eq!(Snapshot::decode(&actual).unwrap().encode(), actual);
}

#[test]
fn file_and_member_aliases_preserve_complete_snapshots() {
    for count in [0, 1, 2, 17, 257, 4096] {
        let names: Vec<_> = (0..count * 3 + 3)
            .map(|i| {
                if i == 0 {
                    String::new()
                } else {
                    format!("name_{i}{}", "x".repeat(i % 127))
                }
            })
            .collect();
        for seed in 0..4 {
            for flags in 0..16 {
                let files: Vec<_> = (0..count)
                    .map(|i| {
                        let path = if flags & 8 != 0 {
                            &names[(i / 2) * 3]
                        } else {
                            &names[i * 3]
                        };
                        let kind = match (i + seed) % 3 {
                            0 => InputKind::Object,
                            1 => InputKind::Archive(
                                (0..(i + seed) % 4)
                                    .map(|j| {
                                        let name = if flags & 1 != 0 {
                                            &names[j % 2]
                                        } else {
                                            &names[i * 3 + j]
                                        };
                                        (name.as_str(), if j % 2 == 0 { OBJECT } else { &[] })
                                    })
                                    .collect(),
                            ),
                            _ => InputKind::Opaque,
                        };
                        InputFile {
                            path: path.clone(),
                            data: OBJECT,
                            kind,
                        }
                    })
                    .collect();
                let mut placed_names = Vec::new();
                if flags & 4 != 0 {
                    for file in &files {
                        match &file.kind {
                            InputKind::Archive(members) => {
                                placed_names.extend(members.iter().map(|&(name, _)| name))
                            }
                            InputKind::Object | InputKind::Opaque => {
                                placed_names.push(file.path.as_str())
                            }
                        }
                    }
                }
                if flags & 2 != 0 {
                    placed_names.extend(placed_names.clone());
                }
                placed_names.push("orphan placement");
                compare(&files, &placed_names);
            }
        }
    }
}

#[test]
fn packed_and_empty_archives_keep_content_hash_order() {
    let names: Vec<_> = (0..16385).map(|i| format!("member{i}")).collect();
    let files = [
        InputFile {
            path: "empty.a".into(),
            data: &[],
            kind: InputKind::Archive(Vec::new()),
        },
        InputFile {
            path: "packed.a".into(),
            data: &[],
            kind: InputKind::Archive(
                names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| (name.as_str(), if i % 2 == 0 { OBJECT } else { &[] }))
                    .collect(),
            ),
        },
        InputFile {
            path: "object.o".into(),
            data: OBJECT,
            kind: InputKind::Object,
        },
        InputFile {
            path: "tail.a".into(),
            data: &[],
            kind: InputKind::Archive(vec![("tail member", OBJECT)]),
        },
    ];
    compare(&files, &["member0", "object.o"]);
}

#[test]
fn duplicate_classification_saturates_without_wrapping() {
    for inputs in [0, 1, 2, 255, 256, 257] {
        let files: Vec<_> = (0..inputs)
            .map(|_| InputFile {
                path: "same".into(),
                data: OBJECT,
                kind: InputKind::Object,
            })
            .collect();
        for placements in [0, 1, 2, 255, 256, 257] {
            compare(&files, &vec!["same"; placements]);
        }
    }
}
