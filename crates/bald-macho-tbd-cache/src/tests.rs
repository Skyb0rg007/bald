use crate::{key, wire};
use bald_macho_dylib::{Inlined, MachoDylib};

fn row() -> MachoDylib {
    MachoDylib {
        app_extension_unsafe: true,
        warnings: vec!["test warning".into()],
        dead_strippable: true,
        install_name: "/usr/lib/libouter.dylib".into(),
        exports: [
            b"_a".as_slice(),
            b"_weak",
            b"_tls",
            b"_inner",
            b"_inner_weak",
        ]
        .map(Vec::from)
        .to_vec(),
        weak_exports: [b"_weak".as_slice(), b"_inner_weak"]
            .map(Vec::from)
            .to_vec(),
        thread_local_exports: vec![b"_tls".to_vec()],
        reexported: vec!["/usr/lib/libmore.dylib".into()],
        compatibility_version: 0x10203,
        current_version: 0x20304,
        own_exports: 3,
        inlined: vec![Inlined {
            install_name: "/usr/lib/libinner.dylib".into(),
            exports: 3..5,
            weak_exports: 1..2,
            compatibility_version: 0x30405,
            current_version: 0x40506,
            reexported: true,
            allowable_clients: true,
        }],
        allowable_clients: vec!["AllowedClient".into()],
    }
}

#[test]
fn rows_preserve_versions_weak_tls_ownership_and_clients() {
    let expected = row();
    let bytes = wire::encode(&expected, 17, &[3; 32]);
    let parsed = wire::decode(&bytes, 17, &[3; 32]).unwrap();
    assert_eq!(wire::encode(&parsed, 17, &[3; 32]), bytes);
    assert!(parsed.dead_strippable && parsed.app_extension_unsafe);
    assert_eq!(parsed.warnings, expected.warnings);
    assert_eq!(parsed.exports, expected.exports);
    assert_eq!(parsed.weak_exports, expected.weak_exports);
    assert_eq!(parsed.thread_local_exports, expected.thread_local_exports);
    assert!(parsed.inlined[0].reexported && parsed.inlined[0].allowable_clients);
    assert_eq!(parsed.inlined[0].exports, 3..5);
    assert_eq!(parsed.inlined[0].weak_exports, 1..2);
}

#[test]
fn corrupt_truncated_wrong_identity_and_wrong_key_rows_are_misses() {
    let bytes = wire::encode(&row(), 17, &[3; 32]);
    for end in 0..bytes.len() {
        assert!(wire::decode(&bytes[..end], 17, &[3; 32]).is_none());
    }
    for index in [0, 8, 16, 48, 80, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(wire::decode(&bad, 17, &[3; 32]).is_none());
    }
    assert!(wire::decode(&bytes, 0, &[3; 32]).is_none());
    assert!(wire::decode(&bytes, 18, &[3; 32]).is_none());
    assert!(wire::decode(&bytes, 17, &[4; 32]).is_none());
}

#[test]
fn checksummed_rows_still_bound_counts_flags_and_inlined_ranges() {
    let source = row();
    let own = 80 + 8 + source.install_name.len() + 16;
    let bytes = wire::encode(&source, 17, &[3; 32]);
    for (at, value) in [(own, u64::MAX), (own + 8, u64::MAX), (bytes.len() - 8, 2)] {
        let mut bad = bytes.clone();
        bad[at..at + 8].copy_from_slice(&value.to_le_bytes());
        let hash = bald_sha256::sha256(&bad[80..]);
        bad[48..80].copy_from_slice(&hash);
        assert!(wire::decode(&bad, 17, &[3; 32]).is_none());
    }
    let mut bad = row();
    bad.inlined[0].exports = 3..6;
    assert!(wire::decode(&wire::encode(&bad, 17, &[3; 32]), 17, &[3; 32]).is_none());
    let mut bad = row();
    bad.inlined.push(bad.inlined[0].clone());
    assert!(wire::decode(&wire::encode(&bad, 17, &[3; 32]), 17, &[3; 32]).is_none());
}

#[test]
fn keys_separate_content_target_and_metadata_mode() {
    let base = key(b"stub", Some("arm64-macos"), false);
    for other in [
        key(b"stub2", Some("arm64-macos"), false),
        key(b"stub", Some("x86_64-macos"), false),
        key(b"stub", Some("arm64-ios"), false),
        key(b"stub", Some("arm64-macos"), true),
        key(b"stub", None, false),
    ] {
        assert_ne!(base, other);
    }
    assert_ne!(key(b"stub", None, false), key(b"stub", Some(""), false));
}
