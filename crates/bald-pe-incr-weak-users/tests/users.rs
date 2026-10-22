use bald_coff::CoffObject;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_pe_incr_state::state::name_key;
use bald_pe_incr_weak_users::{record, referenced, update, users};
use bald_relink_reuse::Session;
use bald_relink_state_map::initial;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
fn session(dir: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let state = open_for_output(
        &storage,
        &CacheMode::Path(dir.join("cache")),
        &dir.join("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&state)).commit().read(),
        "weak-users-test",
    )
    .unwrap()
}
fn object(section: &[u8], metadata: u32, reloc: Option<u32>) -> Vec<u8> {
    let mut out = vec![0; 64];
    out[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    out[2..4].copy_from_slice(&1u16.to_le_bytes());
    out[12..16].copy_from_slice(&2u32.to_le_bytes());
    out[20..20 + section.len()].copy_from_slice(section);
    out[36..40].copy_from_slice(&4u32.to_le_bytes());
    out[40..44].copy_from_slice(&60u32.to_le_bytes());
    out[60..64].copy_from_slice(&metadata.to_le_bytes());
    if let Some(index) = reloc {
        out[44..48].copy_from_slice(&64u32.to_le_bytes());
        out[52..54].copy_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
    }
    let at = out.len() as u32;
    out[8..12].copy_from_slice(&at.to_le_bytes());
    for name in [b"one", b"two"] {
        let mut symbol = [0; 18];
        symbol[..3].copy_from_slice(name);
        symbol[16] = 2;
        out.extend_from_slice(&symbol);
    }
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}
#[test]
fn declarations_and_local_same_spelled_symbols_do_not_materialize_uses() {
    let bytes = object(b".data", 0, None);
    assert!(
        referenced(&CoffObject::parse("decl", &bytes).unwrap())
            .unwrap()
            .is_empty()
    );
    let mut bytes = object(b".data", 0, Some(0));
    let at = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    bytes[at + 12..at + 14].copy_from_slice(&(-1i16).to_le_bytes());
    bytes[at + 16] = 3;
    assert!(
        referenced(&CoffObject::parse("private", &bytes).unwrap())
            .unwrap()
            .is_empty()
    );
}
#[test]
fn relocations_debug_and_all_implicit_symbol_index_tables_are_covered() {
    for section in [b".data".as_slice(), b".debug$S"] {
        let bytes = object(section, 0, Some(1));
        assert_eq!(
            referenced(&CoffObject::parse("reloc", &bytes).unwrap()),
            Some(BTreeSet::from([name_key(b"two")]))
        );
    }
    for section in [
        b".gfids$y".as_slice(),
        b".giats$y",
        b".gljmp$y",
        b".gehcont$y",
        b".sxdata",
    ] {
        // .gehcont$y needs the COFF long-name table.
        let mut bytes = object(if section.len() > 8 { b"/4" } else { section }, 0, None);
        if section.len() > 8 {
            let end = bytes.len();
            bytes[end - 4..].copy_from_slice(&((section.len() + 5) as u32).to_le_bytes());
            bytes.extend_from_slice(section);
            bytes.push(0);
        }
        assert_eq!(
            referenced(&CoffObject::parse("metadata", &bytes).unwrap()),
            Some(BTreeSet::from([name_key(b"one")]))
        );
        bytes[60..64].copy_from_slice(&9u32.to_le_bytes());
        assert!(referenced(&CoffObject::parse("bad", &bytes).unwrap()).is_none());
    }
}
#[test]
fn many_declarers_have_one_numeric_user_and_repeated_edits_retire_edges() {
    let dir = tempfile::tempdir().unwrap();
    let decl = object(b".data", 0, None);
    let use_one = object(b".data", 0, Some(0));
    let use_two = object(b".data", 0, Some(1));
    let objects: Vec<_> = (0..2048)
        .map(|i| {
            CoffObject::parse(format!("o{i}"), if i == 2047 { &use_one } else { &decl }).unwrap()
        })
        .collect();
    let keys = BTreeSet::from([name_key(b"one"), name_key(b"two")]);
    let s = session(dir.path());
    let (mut directory, mut owners) = record(&s, &objects, &keys).unwrap();
    let groups = initial(&s, keys.iter().map(|key| (*key, vec![1])).collect()).unwrap();
    assert!(
        users(&s, directory, name_key(b"one")).is_none(),
        "unpublished pages cannot prove users"
    );
    s.save();
    for step in 0..64 {
        let s = session(dir.path());
        let current = if step % 2 == 0 { b"one" } else { b"two" };
        let other = if step % 2 == 0 { b"two" } else { b"one" };
        assert_eq!(users(&s, directory, name_key(current)), Some(vec![2047]));
        assert_eq!(users(&s, directory, name_key(other)), Some(vec![]));
        let changed = vec![(
            2047,
            CoffObject::parse("caller", if step % 2 == 0 { &use_two } else { &use_one }).unwrap(),
        )];
        (directory, owners) = update(&s, directory, owners, groups, &changed, 2048).unwrap();
        s.save();
    }
    let s = session(dir.path());
    let added = vec![(2048, CoffObject::parse("new", &use_one).unwrap())];
    (directory, owners) = update(&s, directory, owners, groups, &added, 2048).unwrap();
    s.save();
    let s = session(dir.path());
    assert_eq!(
        users(&s, directory, name_key(b"one")),
        Some(vec![2047, 2048])
    );
    let removed = vec![(2047, CoffObject::parse("no-use", &decl).unwrap())];
    let (directory, _) = update(&s, directory, owners, groups, &removed, 2049).unwrap();
    s.save();
    assert_eq!(
        users(&session(dir.path()), directory, name_key(b"one")),
        Some(vec![2048])
    );
    assert!(users(&s, [9; 16], name_key(b"one")).is_none());
}
