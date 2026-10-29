use bald_input_origin::Origin;
use bald_input_origin::native::{get, register};
use std::sync::Arc;

#[test]
fn same_display_names_and_replacement_character_decoys_are_distinct() {
    let first = String::from("input-\\xff.o");
    let second = first.clone();
    let decoy = String::from("input-\u{fffd}.o");
    let a = register(&first, b"input-\xff.o".to_vec(), 0);
    let b = register(&second, b"input-\xc3.o".to_vec(), 0);
    assert_eq!(get(&first).unwrap().bytes, b"input-\xff.o");
    assert_eq!(get(&second).unwrap().bytes, b"input-\xc3.o");
    assert!(get(&decoy).is_none());
    assert!(Origin::default().native(&first).is_none());
    assert_eq!(
        Origin::default()
            .with_native(true)
            .native(&first)
            .unwrap()
            .bytes,
        b"input-\xff.o"
    );
    drop(a);
    assert!(get(&first).is_none());
    assert!(get(&second).is_some());
    drop(b);
    assert!(get(&second).is_none());
}

#[test]
fn snapshots_survive_cleanup_and_old_guards_do_not_erase_replacements() {
    let name = String::from("archive(member)");
    let first = register(&name, b"lib\xff.a(member.o)".to_vec(), 6);
    let snapshot = get(&name).unwrap();
    let second = register(&name, b"lib\xc3.a(member.o)".to_vec(), 6);
    let current = get(&name).unwrap();
    assert!(!Arc::ptr_eq(&snapshot, &current));
    drop(first);
    assert!(Arc::ptr_eq(&get(&name).unwrap(), &current));
    drop(second);
    assert!(get(&name).is_none());
    assert_eq!(
        snapshot.parts(),
        (b"lib\xff.a".as_slice(), Some(b"member.o".as_slice()))
    );
    assert_eq!(
        current.parts(),
        (b"lib\xc3.a".as_slice(), Some(b"member.o".as_slice()))
    );
}

#[test]
fn native_load_order_keeps_extraction_identity_and_twelve_byte_origin() {
    use bald_input_origin::Origin;
    assert_eq!(std::mem::size_of::<Origin>(), 12);
    let regular = Origin::default().with_load_order(7, false);
    assert_eq!((regular.load_order(), regular.extraction_order()), (7, 0));
    let member = Origin::default().with_load_order(8, true);
    assert_eq!((member.load_order(), member.extraction_order()), (8, 8));
    let whole = Origin::default()
        .with_archive_name_len(4)
        .with_load_order(3, false);
    assert_eq!((whole.load_order(), whole.extraction_order()), (3, 0));
}
