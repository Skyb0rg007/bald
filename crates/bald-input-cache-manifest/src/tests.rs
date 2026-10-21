use super::*;
use bald_input_cache_format::CacheOutputIdentity;
use bald_input_name::MetadataIdentity;
fn note(path: &str) -> Note {
    Note {
        path: path.into(),
        size: 7,
        time: NoteTime {
            mtime_ns: 13,
            stamp: 2,
        },
        content_hash: 19,
    }
}
fn image(notes: &[Note], direct: &[&str]) -> Vec<u8> {
    let misses = ["missing.lib", "warning: retained in order"];
    let tail = CacheHeader::data_offset(0).unwrap();
    let len = cache_notes_encoded_len(notes.iter().map(|n| &n.path), misses.iter(), direct.iter())
        .unwrap();
    let mut bytes = vec![0; tail + len];
    encode_cache_notes(
        notes.iter().map(|n| CacheNoteRecord {
            path: &n.path,
            size: n.size,
            time: n.time,
            content_hash: n.content_hash,
        }),
        misses.iter(),
        direct.iter(),
        &mut bytes[tail..],
    )
    .unwrap();
    CacheHeader {
        generation: [3; 16],
        code_root: [5; 16],
        entry_count: 0,
        args_hash: 23,
        rename_args_hash: 29,
        output: CacheOutputIdentity::new(
            MetadataIdentity {
                size: 1,
                mtime_ns: 2,
                inode: 3,
                device: 4,
            },
            5,
        ),
        notes_offset: tail,
        notes_len: len,
        build_id_offset: 0,
        build_id_len: 0,
        build_id_kind: 0,
        incremental: true,
        recent_relink: false,
        size_relocations: false,
    }
    .encode_into(NameHashContext::default().keys(), &mut bytes);
    seal_notes(&mut bytes).unwrap();
    bytes
}
fn apply(data: &mut Vec<u8>, plan: Plan) {
    if data.len() < plan.bytes.len() {
        data.resize(plan.bytes.len(), 0);
    }
    data[..plan.bytes.len()].copy_from_slice(&plan.bytes);
}
fn decoded(data: &[u8]) -> (Vec<Note>, Vec<String>, Vec<String>) {
    let h = CacheHeader::decode(data).unwrap();
    let d = DecodedCacheNotes::decode(
        &data[h.notes_offset..h.notes_offset + h.notes_len],
        h.notes_offset,
    )
    .unwrap();
    let mut c = d.cursor;
    let notes = (0..d.counts.notes)
        .map(|_| {
            let n = c.next_note().unwrap();
            Note {
                path: n.path.into(),
                size: n.size,
                time: NoteTime {
                    mtime_ns: n.mtime_ns,
                    stamp: n.stamp,
                },
                content_hash: n.content_hash,
            }
        })
        .collect();
    let misses = (0..d.counts.misses)
        .map(|_| c.next_path().unwrap().path.to_owned())
        .collect();
    let direct = (0..d.counts.direct_inputs)
        .map(|_| c.next_path().unwrap().path.to_owned())
        .collect();
    assert!(c.is_finished());
    (notes, misses, direct)
}
#[test]
fn new_inputs_and_current_paths_replace_complete_manifest_and_keep_routes_invalid() {
    let old = "/tmp/rustcAAAAAA/crate.cgu.1111111.rcgu.o";
    let new = "/tmp/rustcBBBBBB/crate.cgu.2222222.rcgu.o";
    assert_eq!(stable_input_name(old), stable_input_name(new));
    let added = "/tmp/crate.other.rcgu.o";
    let thin = "/lib/a-member.rcgu.o";
    let mut data = image(&[note(old), note("members.lib")], &[old, "members.lib"]);
    let prefix = data[216..CacheHeader::data_offset(0).unwrap()].to_vec();
    let plan = rebuild(
        data.clone(),
        &[],
        &[new, added, "members.lib"],
        &[],
        &[note(added), note(thin)],
    )
    .unwrap();
    apply(&mut data, plan);
    let (notes, misses, direct) = decoded(&data);
    assert_eq!(
        notes
            .iter()
            .map(|n| n.path.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([new, added, thin, "members.lib"])
    );
    assert_eq!(direct, [new, added, "members.lib"]);
    assert_eq!(misses, ["missing.lib", "warning: retained in order"]);
    let h = CacheHeader::decode(&data).unwrap();
    assert_eq!((h.args_hash, h.rename_args_hash), (0, 0));
    assert_eq!(h.code_root, [5; 16]);
    assert_eq!(&data[216..CacheHeader::data_offset(0).unwrap()], prefix);
    let removed = [stable_input_name(added).into_owned()];
    let plan = rebuild(data.clone(), &[], &[new, "members.lib"], &removed, &[]).unwrap();
    apply(&mut data, plan);
    let (notes, _, _) = decoded(&data);
    assert!(notes.iter().any(|n| n.path == thin));
    assert!(!notes.iter().any(|n| n.path == added));
}
#[test]
fn repeated_tail_growth_and_shrink_are_bounded_and_written_without_truncation() {
    let mut data = image(&[note("base.o")], &["base.o"]);
    let mut largest = data.len();
    for width in [1, 200, 3, 400, 2, 400, 1, 200] {
        let path = format!("{}.rcgu.o", "a".repeat(width));
        let direct = ["base.o", path.as_str()];
        let extra = [note(&path)];
        let remove: Vec<_> = decoded(&data)
            .0
            .iter()
            .filter(|n| n.path != "base.o")
            .map(|n| stable_input_name(&n.path).into_owned())
            .collect();
        let plan = rebuild(data.clone(), &[], &direct, &remove, &extra).unwrap();
        let file = tempfile::tempfile().unwrap();
        use std::io::Write;
        (&file).write_all(&data).unwrap();
        plan.write(&file).unwrap();
        let mut next = Vec::new();
        use std::io::{Seek, SeekFrom};
        let mut file = file;
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_to_end(&mut next).unwrap();
        largest = largest.max(plan.bytes.len());
        assert_eq!(next.len(), largest);
        assert_eq!(decoded(&next).2, direct);
        data = next;
    }
}
#[test]
fn note_repairs_are_preserved_and_corruption_or_aliases_fail_closed() {
    let mut data = image(&[note("unit.rcgu.o")], &["unit.rcgu.o"]);
    let h = CacheHeader::decode(&data).unwrap();
    let d = DecodedCacheNotes::decode(&data[h.notes_offset..], h.notes_offset).unwrap();
    let mut cursor = d.cursor;
    let n = cursor.next_note().unwrap();
    let plan = rebuild(
        data.clone(),
        &[(n.size_field_offset, 77u64.to_le_bytes().to_vec())],
        &["unit.rcgu.o"],
        &[],
        &[],
    )
    .unwrap();
    apply(&mut data, plan);
    assert_eq!(decoded(&data).0[0].size, 77);
    let mut bad = data.clone();
    bad[h.notes_offset + 40] ^= 1;
    assert!(rebuild(bad, &[], &["unit.rcgu.o"], &[], &[]).is_none());
    assert!(rebuild(data.clone(), &[(0, vec![1])], &["unit.rcgu.o"], &[], &[]).is_none());
    let aliases = [
        "/tmp/rustcAAAAAA/crate.cgu.1111111.rcgu.o",
        "/tmp/rustcBBBBBB/crate.cgu.2222222.rcgu.o",
    ];
    assert!(rebuild(data, &[], &aliases, &[], &[]).is_none());
}
#[test]
fn new_source_bytes_and_note_describe_the_same_stable_read() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("new.obj");
    for length in [9, 5 << 20] {
        let bytes = vec![7; length];
        std::fs::write(&p, &bytes).unwrap();
        let source = read(p.to_str().unwrap()).unwrap();
        assert_eq!(source.bytes(), bytes);
        assert_eq!(source.note.size, length as u64);
        assert_eq!(
            source.note.content_hash,
            if length > 4 << 20 {
                bald_input_fingerprint::UNKNOWN_CONTENT_HASH
            } else {
                bald_input_fingerprint::probe_hash(&bytes)
            }
        );
    }
}

#[test]
fn thin_compiler_names_keep_their_literal_paths_and_survive_direct_retirement() {
    let loose = "/tmp/rustcAAAAAA/crate.cgu.1111111.rcgu.o";
    let thin = "/tmp/rustcAAAAAA/crate.cgu.2222222.rcgu.o";
    let renamed = "/tmp/rustcBBBBBB/crate.cgu.3333333.rcgu.o";
    assert_eq!(stable_input_name(loose), stable_input_name(thin));
    let data = image(&[note(loose), note(thin)], &[loose]);
    let mut changed = data.clone();
    apply(
        &mut changed,
        rebuild(data.clone(), &[], &[renamed], &[], &[]).unwrap(),
    );
    assert_eq!(
        decoded(&changed)
            .0
            .iter()
            .map(|n| n.path.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([renamed, thin])
    );
    let mut retired = data.clone();
    apply(
        &mut retired,
        rebuild(
            data,
            &[],
            &[],
            &[stable_input_name(loose).into_owned()],
            &[],
        )
        .unwrap(),
    );
    assert_eq!(
        decoded(&retired)
            .0
            .iter()
            .map(|n| n.path.as_str())
            .collect::<Vec<_>>(),
        [thin]
    );
}

#[test]
fn archive_records_and_payload_prefix_stay_at_their_original_offsets() {
    let original = image(&[note("members.lib")], &["members.lib"]);
    let mut header = CacheHeader::decode(&original).unwrap();
    let old_tail = header.notes_offset;
    let tail = CacheHeader::data_offset(1).unwrap() + 128;
    let mut data = original[..old_tail].to_vec();
    data.resize(tail, 37);
    data.extend_from_slice(&original[old_tail..]);
    header.entry_count = 1;
    header.notes_offset = tail;
    header.encode_into(NameHashContext::default().keys(), &mut data);
    seal_notes(&mut data).unwrap();
    let prefix = data[old_tail..tail].to_vec();
    let plan = rebuild(
        data.clone(),
        &[],
        &["members.lib", "new.rcgu.o"],
        &[],
        &[note("new.rcgu.o")],
    )
    .unwrap();
    apply(&mut data, plan);
    assert_eq!(&data[old_tail..tail], prefix);
    let header = CacheHeader::decode(&data).unwrap();
    assert_eq!((header.entry_count, header.notes_offset), (1, tail));
    assert_eq!(decoded(&data).2, ["members.lib", "new.rcgu.o"]);
}

#[test]
fn duplicate_reads_crossing_the_racy_timestamp_window_keep_a_zero_stamp() {
    for (first, second) in [(0, 2), (2, 0), (0, 0), (2, 2)] {
        let mut old = note("member.o");
        old.time.stamp = first;
        let data = image(&[old], &[]);
        let mut extra = note("member.o");
        extra.time.stamp = second;
        let plan = rebuild(data.clone(), &[], &[], &[], &[extra]).unwrap();
        let mut next = data;
        apply(&mut next, plan);
        assert_eq!(
            decoded(&next).0[0].time.stamp,
            if first == second { first } else { 0 }
        );
    }
    let data = image(&[note("member.o")], &[]);
    let mut extra = note("member.o");
    extra.time.stamp = 3;
    assert!(rebuild(data.clone(), &[], &[], &[], &[extra]).is_none());
    for field in 0..3 {
        let mut extra = note("member.o");
        extra.time.stamp = 0;
        match field {
            0 => extra.size += 1,
            1 => extra.time.mtime_ns += 1,
            _ => extra.content_hash += 1,
        }
        assert!(rebuild(data.clone(), &[], &[], &[], &[extra]).is_none());
    }
    let mut old = note("member.o");
    old.content_hash = bald_input_fingerprint::UNKNOWN_CONTENT_HASH;
    let data = image(&[old.clone()], &[]);
    old.time.stamp = 0;
    assert!(rebuild(data, &[], &[], &[], &[old]).is_none());
}
