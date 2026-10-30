use bald_input_cache_types::SectionCopyRecord;
use bald_input_name::NoteTime;
use bald_input_note::Note;
use bald_input_types::SectionId;
use bald_relink_lazy_layout::{Captured, codec};

fn note(data: &[u8]) -> Note<'_> {
    Note {
        path: "input.o".into(),
        size: data.len() as u64,
        time: NoteTime {
            mtime_ns: 1,
            stamp: 1,
        },
        racy: false,
        data,
        stable: true,
        content_hash: Default::default(),
    }
}
fn record(data: &[u8]) -> Captured<'_> {
    Captured {
        path: "input.o",
        source: data,
        hash: 42,
        jobs: vec![SectionCopyRecord::new(
            SectionId::from_usize_unchecked(2),
            4096,
            16,
        )],
    }
}
#[test]
fn blueprint_is_bound_to_the_generation_namespace_and_its_exact_payload() {
    let dir = tempfile::tempdir().unwrap();
    let compact = dir.path().join("cache.null");
    let source = vec![1u8; 80];
    let bytes = codec::prepare([3; 16], 7, vec![record(&source)], &[note(&source)]).unwrap();
    codec::publish(&compact, &bytes).unwrap();
    let loaded = codec::load(&compact, [3; 16], 7).unwrap();
    let r = loaded.records.get("input.o").unwrap();
    assert_eq!((r.size, r.hash, r.jobs[0].output_offset), (80, 42, 4096));
    assert!(codec::load(&compact, [4; 16], 7).is_none());
    assert!(codec::load(&compact, [3; 16], 8).is_none());
    for index in [0, 32, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[index] ^= 1;
        codec::publish(&compact, &damaged).unwrap();
        assert!(codec::load(&compact, [3; 16], 7).is_none());
    }
    for len in [0, 8, 47, bytes.len() - 1] {
        codec::publish(&compact, &bytes[..len]).unwrap();
        assert!(codec::load(&compact, [3; 16], 7).is_none());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    codec::publish(&compact, &trailing).unwrap();
    assert!(codec::load(&compact, [3; 16], 7).is_none());
    std::fs::File::create(codec::path(&compact))
        .unwrap()
        .set_len((16 << 20) + 1)
        .unwrap();
    assert!(codec::load(&compact, [3; 16], 7).is_none());
}
#[test]
fn publication_requires_the_same_source_view_and_unambiguous_names() {
    let source = vec![1u8; 80];
    let other = source.clone();
    assert!(codec::prepare([3; 16], 7, vec![record(&source)], &[note(&other)]).is_none());
    assert!(
        codec::prepare(
            [3; 16],
            7,
            vec![record(&source), record(&source)],
            &[note(&source)]
        )
        .is_none()
    );
}
