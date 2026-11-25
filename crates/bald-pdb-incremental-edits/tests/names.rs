use bald_pdb_incremental_edits::modules::extend_names;
use bald_pdb_model::hash_string_v1;
use std::collections::HashMap;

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

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// New names are appended once each; the table is rebuilt as an open-addressed
/// hash of every distinct name's first offset, with a power-of-two capacity
/// at least twice the name count.
fn check(input: &[u8], wanted: &[String]) {
    let result = extend_names(input, wanted.iter().map(String::as_str)).unwrap();
    let mut buffer = input[12..12 + word(input, 8) as usize].to_vec();
    let mut ids = HashMap::new();
    let mut at = 1;
    while at < buffer.len() {
        let end = at + buffer[at..].iter().position(|&b| b == 0).unwrap();
        ids.entry(buffer[at..end].to_vec()).or_insert(at as u32);
        at = end + 1;
    }
    let before = buffer.len();
    for name in wanted.iter().map(String::as_bytes) {
        if !name.is_empty() && !ids.contains_key(name) {
            if buffer.is_empty() {
                buffer.push(0);
            }
            ids.insert(name.to_vec(), buffer.len() as u32);
            buffer.extend_from_slice(name);
            buffer.push(0);
        }
    }
    let Some(out) = result else {
        assert_eq!(buffer.len(), before);
        return;
    };
    assert_eq!([word(&out, 0), word(&out, 4), word(&out, 8)], [0xeffe_effe, 1, buffer.len() as u32]);
    assert_eq!(&out[12..12 + buffer.len()], buffer);
    let table = 12 + buffer.len();
    let capacity = word(&out, table) as usize;
    assert_eq!(capacity, (ids.len() * 2).max(1).next_power_of_two());
    let buckets: Vec<_> = (0..capacity).map(|i| word(&out, table + 4 + 4 * i)).collect();
    assert_eq!(out.len(), table + 8 + 4 * capacity);
    assert_eq!(word(&out, table + 4 + 4 * capacity), ids.len() as u32 + 1);
    // Offset 0 is the empty string, never a name: a bucket holding 0 is empty.
    assert!(ids.values().all(|&id| id != 0), "a name at offset 0");
    assert_eq!(buckets.iter().filter(|&&id| id != 0).count(), ids.len());
    for (name, id) in &ids {
        let mut slot = hash_string_v1(name) as usize & (capacity - 1);
        while buckets[slot] != *id {
            assert_ne!(buckets[slot], 0, "{name:?} is not on its probe path");
            slot = (slot + 1) & (capacity - 1);
        }
    }
}

#[test]
fn added_names_keep_offsets_and_rebuild_buckets() {
    for count in [0, 1, 7, 32, 256, 4096, 65536] {
        for long in [false, true] {
            let prefix = if long { "directory/".repeat(25) } else { String::new() };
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
            assert!(extend_names(&input, known.iter().map(String::as_str)).unwrap().is_none());
            for added in [
                vec![],
                vec!["new.cpp".to_owned()],
                vec!["λ/新.cpp".to_owned(); 5],
                (0..257).map(|i| format!("{prefix}new{i}.cpp")).collect(),
            ] {
                let mut wanted = known.clone();
                wanted.extend(added);
                wanted.push(String::new());
                check(&input, &wanted);
            }
        }
    }
    for buffer in [b"".as_slice(), b"\0", b"\0\0", b"\0x\0existing\0"] {
        for wanted in [vec![], vec!["new".to_owned()], vec!["a\0b".to_owned(), "\0".to_owned()]] {
            check(&stream(buffer), &wanted);
        }
    }
}

#[test]
fn truncated_and_malformed_names_are_rejected() {
    let valid = stream(b"\0first\0second\0");
    for end in 0..=valid.len() {
        for wanted in [vec![], vec!["new".to_owned()]] {
            let result = extend_names(&valid[..end], wanted.iter().map(String::as_str));
            // Only the header and name buffer are read; old buckets are ignored.
            assert_eq!(result.is_ok(), end >= 12 + 14, "{end}");
        }
    }
    let error = |input: &[u8]| format!("{:#}", extend_names(input, ["new"]).unwrap_err());
    for buffer in [b"\0unterminated".as_slice(), b"\0good\0bad", b"\0\xff\xfe"] {
        assert_eq!(error(&stream(buffer)), "unterminated name");
    }
    // A name at offset 0 could not be found: that offset's bucket value means empty.
    assert_eq!(error(&stream(b"x\0existing\0")), "names stream does not start with the empty string");
    for (field, value, message) in [
        (0, 0, "unsupported names stream"),
        (4, 2, "unsupported names stream"),
        (8, u32::MAX, "truncated names"),
        (8, 32, "truncated names"),
    ] {
        let mut wrong = valid.clone();
        wrong[field..field + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(error(&wrong), message);
    }
}
