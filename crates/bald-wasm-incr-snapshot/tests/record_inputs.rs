use bald_wasm_incr_snapshot::record::{InputFile, InputKind, Placed, record};
use bald_wasm_incr_snapshot::{FileKind, MemberKind, Snapshot};
use bald_wasm_incr_state::stamp::OutputStamp;
use std::collections::HashMap;
const OBJECT: &[u8] = include_bytes!("fixtures/record-object.o");

/// A member's name, whether the link used it, and its content hash.
type Member = (String, bool, u64);

/// What a snapshot should record for `files`: inputs and placements match by
/// name, and a name given twice on either side cannot say which placement is
/// whose, so its input stays opaque. Archive members carry a hash of their
/// bytes (here, by which of the two fixtures they hold); loose objects zero.
fn expected(files: &[InputFile<'_>], placed: &[&str]) -> Vec<(String, FileKind, Vec<Member>)> {
    let mut inputs = HashMap::<&str, usize>::new();
    for file in files {
        match &file.kind {
            InputKind::Archive(members) => members.iter().for_each(|&(name, _)| *inputs.entry(name).or_default() += 1),
            InputKind::Object | InputKind::Opaque => *inputs.entry(&file.path).or_default() += 1,
        }
    }
    let ambiguous = |name: &str| inputs[name] > 1 || placed.iter().filter(|&&p| p == name).count() > 1;
    let linked = |name: &str| placed.contains(&name);
    let hash = |data: &[u8]| if data.is_empty() { 1 } else { 2 };
    files
        .iter()
        .map(|file| match &file.kind {
            InputKind::Archive(members) if !members.iter().any(|&(name, _)| ambiguous(name)) => {
                let members = members.iter().map(|&(name, data)| (name.to_owned(), linked(name), hash(data))).collect();
                (file.path.clone(), FileKind::Archive, members)
            }
            InputKind::Object if !ambiguous(&file.path) => {
                (file.path.clone(), FileKind::Object, vec![(String::new(), linked(&file.path), 0)])
            }
            InputKind::Object | InputKind::Archive(_) | InputKind::Opaque => {
                (file.path.clone(), FileKind::Opaque, Vec::new())
            }
        })
        .collect()
}

fn compare(files: &[InputFile<'_>], placed_names: &[&str]) {
    let placed: Vec<_> = placed_names
        .iter()
        .enumerate()
        .map(|(i, &name)| Placed {
            replace: Default::default(),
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
    let snapshot = record(b"\0asm\x01\0\0\0", stamp, files, placed).unwrap();
    assert_eq!(snapshot.customs, (0..placed_names.len() as u64).collect::<Vec<_>>());
    assert_eq!(snapshot.code_offsets, !placed_names.is_empty());
    assert!(snapshot.offsets.is_empty());
    let hashes = bald_wasm_incr_state::hashes::parallel_hashes(&[&[], OBJECT]);
    let actual: Vec<_> = snapshot
        .files
        .iter()
        .map(|file| {
            let members = file
                .members
                .iter()
                .map(|member| {
                    let content = match member.content {
                        0 => 0,
                        hash if hash == hashes[0] => 1,
                        hash if hash == hashes[1] => 2,
                        hash => panic!("unexpected content hash {hash:#x}"),
                    };
                    (member.name.clone(), matches!(member.kind, MemberKind::Linked(_)), content)
                })
                .collect();
            (file.path.clone(), file.kind, members)
        })
        .collect();
    assert!(actual == expected(files, placed_names), "{placed_names:?}");
    let encoded = snapshot.encode();
    assert_eq!(Snapshot::decode(&encoded).unwrap().encode(), encoded);
}

#[test]
fn file_and_member_aliases_preserve_complete_snapshots() {
    for count in [0, 1, 2, 17, 257, 4096] {
        let names: Vec<_> = (0..count * 3 + 3)
            .map(|i| if i == 0 { String::new() } else { format!("name_{i}{}", "x".repeat(i % 127)) })
            .collect();
        for seed in 0..4 {
            for flags in 0..16 {
                let files: Vec<_> = (0..count)
                    .map(|i| {
                        let path = if flags & 8 != 0 { &names[(i / 2) * 3] } else { &names[i * 3] };
                        let kind = match (i + seed) % 3 {
                            0 => InputKind::Object,
                            1 => InputKind::Archive(
                                (0..(i + seed) % 4)
                                    .map(|j| {
                                        let name = if flags & 1 != 0 { &names[j % 2] } else { &names[i * 3 + j] };
                                        (name.as_str(), if j % 2 == 0 { OBJECT } else { &[] })
                                    })
                                    .collect(),
                            ),
                            _ => InputKind::Opaque,
                        };
                        InputFile { path: path.clone(), data: OBJECT, kind }
                    })
                    .collect();
                let mut placed_names = Vec::new();
                if flags & 4 != 0 {
                    for file in &files {
                        match &file.kind {
                            InputKind::Archive(members) => placed_names.extend(members.iter().map(|&(name, _)| name)),
                            InputKind::Object | InputKind::Opaque => placed_names.push(file.path.as_str()),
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
        InputFile { path: "empty.a".into(), data: &[], kind: InputKind::Archive(Vec::new()) },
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
        InputFile { path: "object.o".into(), data: OBJECT, kind: InputKind::Object },
        InputFile { path: "tail.a".into(), data: &[], kind: InputKind::Archive(vec![("tail member", OBJECT)]) },
    ];
    compare(&files, &["member0", "object.o"]);
}

#[test]
fn duplicate_classification_saturates_without_wrapping() {
    for inputs in [0, 1, 2, 255, 256, 257] {
        let files: Vec<_> =
            (0..inputs).map(|_| InputFile { path: "same".into(), data: OBJECT, kind: InputKind::Object }).collect();
        for placements in [0, 1, 2, 255, 256, 257] {
            compare(&files, &vec!["same"; placements]);
        }
    }
}
