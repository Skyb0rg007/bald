use bald_coff_archive::{Archive, Member};
use bald_input_name::stable_input_name;
use bald_test_support_codecs::fixtures::archive_member;
use std::{borrow::Cow, collections::BTreeMap};

fn check(names: &[String], gnu: bool, metadata: usize, thin: bool) {
    let mut table = Vec::new();
    let mut offsets = Vec::new();
    for name in names {
        offsets.push(table.len());
        table.extend_from_slice(name.as_bytes());
        table.extend_from_slice(if gnu { b"/\n" } else { b"\0" });
    }
    let mut bytes = if thin {
        b"!<thin>\n".to_vec()
    } else {
        b"!<arch>\n".to_vec()
    };
    for _ in 0..metadata {
        archive_member(&mut bytes, "//", &table);
    }
    let mut positions = Vec::new();
    for (i, offset) in offsets.into_iter().enumerate() {
        positions.push(bytes.len() as u64);
        let start = bytes.len();
        archive_member(
            &mut bytes,
            &format!("/{offset}"),
            format!("payload_{i}").as_bytes(),
        );
        if thin {
            bytes.truncate(start + 60);
        }
    }
    let stable: Vec<Cow<'_, str>> = names
        .iter()
        .map(|name| {
            if thin {
                Cow::Borrowed(name.as_str())
            } else {
                stable_input_name(name)
            }
        })
        .collect();
    let mut counts = BTreeMap::new();
    for name in &stable {
        *counts.entry(name.as_ref()).or_insert(0usize) += 1;
    }
    let archive = Archive::parse(&bytes).unwrap();
    assert!(archive.index.is_empty());
    assert!(!archive.sorted_index);
    assert_eq!(archive.names.len(), names.len() + metadata);
    assert_eq!(archive.members.len(), names.len() + metadata);
    for i in 0..metadata {
        assert!(archive.names[i].is_empty());
        assert!(matches!(archive.members[i].1, Member::Meta));
    }
    for (i, (original, expected)) in names.iter().zip(&stable).enumerate() {
        let actual = &archive.names[i + metadata];
        if counts[expected.as_ref()] > 1 {
            assert!(actual.is_empty());
            assert!(matches!(actual, Cow::Borrowed(_)));
        } else {
            assert_eq!(actual.as_ref(), expected.as_ref());
            assert_eq!(
                matches!(actual, Cow::Owned(_)),
                matches!(expected, Cow::Owned(_))
            );
        }
        assert_eq!(archive.members[i + metadata].0, positions[i]);
        match &archive.members[i + metadata].1 {
            Member::Thin(path) => {
                assert!(thin);
                assert_eq!(*path, std::path::Path::new(original));
            }
            Member::Coff(body) => {
                assert!(!thin);
                assert_eq!(*body, format!("payload_{i}").as_bytes());
            }
            Member::Import(_) | Member::Meta => panic!("unexpected member kind"),
        }
    }
}

#[test]
fn borrowed_and_owned_stable_names_share_duplicate_rules() {
    for count in [0, 1, 2, 17, 257, 4096] {
        for seed in [0, 1, 7] {
            let names: Vec<_> = (0..count)
                .map(|i| match (i + seed) % 8 {
                    0 => format!("crate_{}.unit.abc1234.rcgu.o", i / 8),
                    1 => format!("crate_{}.unit.rcgu.o", i / 8),
                    2 => format!("dir_{}/rustcABC123/symbols.o", i / 8),
                    3 => format!("dir_{}/rustc/symbols.o", i / 8),
                    4 => format!("λ/path_{i}/plain.obj"),
                    5 => format!("unique_{i}.unit.123abcd.rcgu.o"),
                    6 => "duplicated.obj".to_owned(),
                    _ => String::new(),
                })
                .collect();
            for gnu in [false, true] {
                for metadata in [1, 3] {
                    check(&names, gnu, metadata, false);
                }
            }
        }
    }
}

#[test]
fn thin_member_paths_remain_borrowed_and_unnormalized() {
    let names = [
        "plain.o",
        "same.o",
        "crate.unit.abc1234.rcgu.o",
        "same.o",
        "crate.unit.def5678.rcgu.o",
        "path/rustcABC123/symbols.o",
    ]
    .map(str::to_owned);
    for gnu in [false, true] {
        check(&names, gnu, 1, true);
    }
}

#[test]
fn raw_regular_member_labels_do_not_reject_byte_named_import_libraries() {
    let name = b"long-import-library-name-\xff.dll";
    for terminator in [b"/\n".as_slice(), b"\0"] {
        let mut bytes = b"!<arch>\n".to_vec();
        archive_member(&mut bytes, "//", &[name.as_slice(), terminator].concat());
        archive_member(&mut bytes, "/0", b"payload");
        let archive = Archive::parse(&bytes).unwrap();
        assert_eq!(
            bald_input_file_name::decode(&archive.names[1]).as_ref(),
            name
        );
        assert!(matches!(archive.members[1].1, Member::Coff(b"payload")));
    }
    let mut bytes = b"!<arch>\n".to_vec();
    archive_member(
        &mut bytes,
        &format!("#1/{}", name.len()),
        &[name.as_slice(), b"payload"].concat(),
    );
    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(
        bald_input_file_name::decode(&archive.names[0]).as_ref(),
        name
    );
    assert!(matches!(archive.members[0].1, Member::Coff(b"payload")));
}

#[cfg(unix)]
#[test]
fn thin_external_paths_preserve_raw_bytes_and_do_not_alias_unicode_labels() {
    use std::os::unix::ffi::OsStrExt;
    for name in [b"dir/member-\xff.obj".as_slice(), b"/tmp/member-\xc3.obj"] {
        let mut bytes = b"!<thin>\n".to_vec();
        archive_member(&mut bytes, "//", &[name, b"/\n"].concat());
        let at = bytes.len();
        archive_member(&mut bytes, "/0", b"external");
        bytes.truncate(at + 60);
        let archive = Archive::parse(&bytes).unwrap();
        let Member::Thin(path) = &archive.members[1].1 else {
            panic!("not thin")
        };
        assert_eq!(path.as_os_str().as_bytes(), name);
        assert_eq!(
            bald_input_file_name::decode(&archive.names[1]).as_ref(),
            name
        );
        assert_ne!(archive.names[1], String::from_utf8_lossy(name));
    }
}

#[cfg(unix)]
#[test]
fn short_thin_raw_paths_and_distinct_raw_labels_are_lossless() {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = b"!<thin>\n".to_vec();
    for byte in [0xff, 0xc3] {
        let at = bytes.len();
        archive_member(&mut bytes, "a.obj/", b"external");
        bytes.truncate(at + 60);
        bytes[at + 1] = byte;
    }
    let archive = Archive::parse(&bytes).unwrap();
    for (index, byte) in [0xff, 0xc3].into_iter().enumerate() {
        let Member::Thin(path) = &archive.members[index].1 else {
            panic!("not thin")
        };
        assert_eq!(path.as_os_str().as_bytes(), &[b'a', byte, b'o', b'b', b'j']);
    }
    assert_ne!(archive.names[0], archive.names[1]);
    assert!(archive.names.iter().all(|n| !n.is_empty()));
}
