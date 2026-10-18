use super::*;

enum Member<'a> {
    Body(&'a [u8]),
    Thin(String),
}
fn member<'a>(data: &'a [u8], wanted: &str) -> Option<Member<'a>> {
    match directory(data)?.remove(wanted)?? {
        Entry::Body { at, len } => Some(Member::Body(bald_ar::member_body(data, at, len)?)),
        Entry::Thin(path) => Some(Member::Thin(path)),
    }
}

fn append(bytes: &mut Vec<u8>, name: &str, body: &[u8]) {
    let header = format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        0,
        0,
        0,
        0,
        body.len()
    );
    assert_eq!(header.len(), 60);
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend_from_slice(body);
    if !body.len().is_multiple_of(2) {
        bytes.push(b'\n');
    }
}

#[test]
fn selected_members_skip_indexes_and_support_both_long_name_dialects() {
    for long_name in [
        b"long-member-name.obj\0".as_slice(),
        b"long-member-name.obj/\n",
    ] {
        let mut bytes = bald_ar::ARCHIVE_MAGIC.to_vec();
        // Deliberately unreadable index: locating a retained object needs no
        // index decoding or payload validation of unrelated members.
        append(&mut bytes, "/", &[0xff; 19]);
        append(&mut bytes, "//", long_name);
        append(&mut bytes, "other.obj/", &[0xfe; 31]);
        append(&mut bytes, "/0", b"wanted");
        assert!(matches!(
            member(&bytes, "long-member-name.obj"),
            Some(Member::Body(b"wanted"))
        ));
        append(&mut bytes, "/0", b"other");
        assert!(member(&bytes, "long-member-name.obj").is_none());
    }
}

#[test]
fn malformed_extents_and_external_members_have_checked_boundaries() {
    let mut bytes = bald_ar::ARCHIVE_MAGIC.to_vec();
    append(&mut bytes, "wanted.obj/", b"wanted");
    bytes.pop();
    assert!(member(&bytes, "wanted.obj").is_none());
    let mut bytes = bald_ar::THIN_MAGIC.to_vec();
    append(&mut bytes, "//", b"dir/wanted.obj/\n");
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        "/0", 0, 0, 0, 0, 12_345
    );
    bytes.extend_from_slice(header.as_bytes());
    assert!(
        matches!(member(&bytes, "dir/wanted.obj"), Some(Member::Thin(path)) if path == "dir/wanted.obj")
    );
}

#[test]
fn digest_proof_survives_renaming_and_rejects_changed_sources() {
    let mut object = vec![0; 20];
    object[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    object[8..12].copy_from_slice(&20u32.to_le_bytes());
    object.extend_from_slice(&4u32.to_le_bytes());
    let digest = bald_pe_write_plan::coff_bytes_digest(&object).unwrap();
    let input = Input {
        name: "recorded.obj".into(),
        digest,
        archive: None,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "bald-live-user-{}-{unique}.obj",
        std::process::id()
    ));
    std::fs::write(&path, &object).unwrap();
    let resolve = |name: &str| {
        assert_eq!(name, "recorded.obj");
        path.to_string_lossy().into_owned()
    };
    let mut sources = Sources::default();
    let mut changed = BTreeMap::<String, Vec<u8>>::new();
    assert_eq!(sources.load(&input, &changed, &resolve).unwrap(), object);
    // Header timestamp is deliberately outside the semantic input digest.
    object[4..8].copy_from_slice(&123u32.to_le_bytes());
    changed.insert(input.name.clone(), object.clone());
    assert_eq!(sources.load(&input, &changed, &resolve).unwrap(), object);
    object[18] = 1;
    changed.insert(input.name.clone(), object);
    assert!(sources.load(&input, &changed, &resolve).is_err());
    drop(sources);
    std::fs::remove_file(path).unwrap();
}
