use bald_wasm_incr_snapshot::{
    ChunkRecord, CodeRecord, FileKind, FileRecord, MemberKind, MemberRecord, ObjectRecord, Place,
    Snapshot,
};
use bald_wasm_incr_state::stamp::OutputStamp;

#[test]
fn snapshots_round_trip_and_reject_truncation() {
    let chunk = |content, place| ChunkRecord { content, place };
    let snapshot = Snapshot {
        output: OutputStamp::from_words([1, 2, 3, 4, 5]),
        code_offsets: true,
        customs: vec![1, 3],
        offsets: vec![bald_wasm_incr_state::offsets::Reference {
            at: 1,
            body: 2,
            addend: -1,
            delta: 3,
            previous_delta: 3,
            width: 4,
        }],
        files: vec![
            FileRecord {
                path: "lib.a".into(),
                kind: FileKind::Archive,
                members: vec![
                    MemberRecord {
                        name: "a.o".into(),
                        content: 8,
                        kind: MemberKind::Linked(ObjectRecord {
                            structure: 1,
                            segments: bald_wasm_incr_state::segments::Plan(vec![
                                (false, 0, 130),
                                (true, 1, 131),
                            ]),
                            code: vec![
                                CodeRecord {
                                    chunk: chunk(2, Place::At(6)),
                                    span: 24,
                                    relocations: 5,
                                    offsets: vec![1, 7],
                                },
                                CodeRecord {
                                    chunk: chunk(3, Place::Dead),
                                    span: 0,
                                    relocations: 0,
                                    offsets: Vec::new(),
                                },
                            ],
                            data: vec![chunk(4, Place::Fixed)],
                        }),
                    },
                    MemberRecord {
                        name: "b.o".into(),
                        content: 10,
                        kind: MemberKind::Unlinked { definitions: 9 },
                    },
                ],
            },
            FileRecord {
                path: "libc.so".into(),
                kind: FileKind::Opaque,
                members: Vec::new(),
            },
        ],
    };
    let bytes = snapshot.encode();
    assert_eq!(bytes, include_bytes!("fixtures/snapshot.bin"));
    let decoded = Snapshot::decode(&bytes).unwrap();
    assert!(decoded.code_offsets);
    assert_eq!(decoded.encode(), bytes);
    // Older snapshots do not prove collected functions' relocations.
    let mut legacy = bytes.clone();
    legacy[..8].copy_from_slice(b"BWAPATC5");
    assert!(Snapshot::decode(&legacy).is_none());
    let mut invalid = bytes.clone();
    invalid[48] = 2;
    assert!(Snapshot::decode(&invalid).is_none());
    invalid[48] = 0;
    assert!(!Snapshot::decode(&invalid).unwrap().code_offsets);
    for cut in 0..bytes.len() {
        assert!(Snapshot::decode(&bytes[..cut]).is_none());
    }
}
