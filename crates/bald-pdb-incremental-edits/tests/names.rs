mod reference;

use bald_pdb_incremental_edits::modules::extend_names;

fn stream(buffer: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [0xeffe_effeu32, 1, buffer.len() as u32] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(buffer);
    // The updater must continue to ignore preexisting bucket bytes.
    out.extend_from_slice(&[0xa5; 17]);
    out
}

fn compare(input: &[u8], wanted: &[String]) {
    let normalize =
        |result: anyhow::Result<Option<Vec<u8>>>| result.map_err(|error| format!("{error:#}"));
    assert_eq!(
        normalize(extend_names(input, wanted.iter().map(String::as_str))),
        normalize(reference::extend_names(
            input,
            wanted.iter().map(String::as_str)
        ))
    );
}

#[test]
fn borrowed_keys_preserve_offsets_buckets_and_no_change_results() {
    for count in [0, 1, 7, 32, 256, 4096, 65536] {
        for long in [false, true] {
            let prefix = if long {
                "directory/".repeat(25)
            } else {
                String::new()
            };
            let names: Vec<_> = (0..count).map(|i| format!("{prefix}file{i}.cpp")).collect();
            let mut buffer = vec![0];
            for (i, name) in names.iter().enumerate() {
                buffer.extend_from_slice(name.as_bytes());
                buffer.push(0);
                if i % 7 == 0 {
                    // Existing duplicate names keep their first offset.
                    buffer.extend_from_slice(name.as_bytes());
                    buffer.push(0);
                }
            }
            buffer.extend_from_slice(b"\0\xff\xfe\0");
            let input = stream(&buffer);
            let known: Vec<_> = names.iter().step_by(13).cloned().collect();
            assert!(
                extend_names(&input, known.iter().map(String::as_str))
                    .unwrap()
                    .is_none()
            );
            for added in [
                vec![],
                vec!["new.cpp".to_owned()],
                vec!["λ/新.cpp".to_owned(); 5],
                (0..257).map(|i| format!("{prefix}new{i}.cpp")).collect(),
            ] {
                let mut wanted = known.clone();
                wanted.extend(added);
                wanted.push(String::new());
                compare(&input, &wanted);
            }
        }
    }
    for buffer in [b"".as_slice(), b"\0", b"\0\0", b"x\0existing\0"] {
        for wanted in [
            vec![],
            vec!["new".to_owned()],
            vec!["a\0b".to_owned(), "\0".to_owned()],
        ] {
            compare(&stream(buffer), &wanted);
        }
    }
}

#[test]
fn truncation_and_malformed_names_keep_the_same_errors() {
    let valid = stream(b"\0first\0second\0");
    for end in 0..=valid.len() {
        for wanted in [vec![], vec!["new".to_owned()]] {
            compare(&valid[..end], &wanted);
        }
    }
    for buffer in [b"\0unterminated".as_slice(), b"\0good\0bad", b"\0\xff\xfe"] {
        compare(&stream(buffer), &["new".to_owned()]);
    }
    for field in [0, 4, 8] {
        for value in [0u32, 2, u32::MAX] {
            let mut wrong = valid.clone();
            wrong[field..field + 4].copy_from_slice(&value.to_le_bytes());
            compare(&wrong, &["new".to_owned()]);
        }
    }
}
