use super::{Request, extend, set_strengths};
use bald_binary_read::read_u32_le;

fn initial() -> Vec<u8> {
    let mut blob = vec![0; 32];
    for (at, value) in [(4, 28u32), (8, 32), (12, 36), (16, 1), (20, 1)] {
        blob[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(b"_x\0\0");
    blob
}
fn request(addend: i64, inline: bool) -> Request<'static> {
    Request {
        name: b"_x",
        ordinal: 1,
        weak: false,
        record_addend: if inline { 0 } else { addend },
    }
}
#[test]
fn strength_changes_preserve_indices_in_all_addend_formats() {
    for addend in [0, 300, 1 << 40] {
        let mut blob = initial();
        let indices = extend(&mut blob, &[request(addend, false)]).unwrap();
        let original = blob.clone();
        let changes = rustc_hash::FxHashMap::from_iter([("_x".to_owned(), true)]);
        set_strengths(&mut blob, &changes).unwrap();
        let weak = Request {
            weak: true,
            ..request(addend, false)
        };
        assert_eq!(extend(&mut blob, &[weak]).unwrap(), indices);
        assert_eq!(read_u32_le(&blob, 16), read_u32_le(&original, 16));
        let changes = rustc_hash::FxHashMap::from_iter([("_x".to_owned(), false)]);
        set_strengths(&mut blob, &changes).unwrap();
        assert_eq!(blob, original);
    }
}
#[test]
fn unchanged_records_do_not_reencode_the_blob() {
    let mut blob = initial();
    let old = blob.clone();
    let bindings = extend(&mut blob, &[request(7, true), request(0, false)]).unwrap();
    assert_eq!(blob, old);
    assert_eq!(bindings[0], 0);
    assert_eq!(bindings[1], 0);
}
#[test]
fn addend_upgrades_preserve_existing_pointer_indices() {
    let mut blob = initial();
    let bindings = extend(&mut blob, &[request(300, false), request(-8, false)]).unwrap();
    assert_eq!(bindings[0], 1);
    assert_eq!(bindings[1], 2);
    assert_eq!(read_u32_le(&blob, 20), Some(2));
    let bindings = extend(
        &mut blob,
        &[
            request(300, false),
            request(1 << 40, false),
            request(0, true),
        ],
    )
    .unwrap();
    assert_eq!(bindings[0], 1);
    assert_eq!(bindings[1], 3);
    assert_eq!(bindings[2], 0);
    assert_eq!(read_u32_le(&blob, 20), Some(3));
    let bindings = extend(&mut blob, &[request(-8, false), request(1 << 40, false)]).unwrap();
    assert_eq!(bindings[0], 2);
    assert_eq!(bindings[1], 3);
    assert_eq!(read_u32_le(&blob, 16), Some(4));
}
#[test]
fn binding_strength_and_library_are_part_of_the_record_identity() {
    let mut blob = initial();
    let weak = Request {
        weak: true,
        ..request(0, true)
    };
    let special = Request {
        ordinal: -2,
        ..request(0, true)
    };
    let wide = Request {
        ordinal: 241,
        name: b"_y",
        ..request(0, true)
    };
    let bindings = extend(&mut blob, &[weak, special, wide]).unwrap();
    assert_eq!(bindings, vec![1, 2, 3]);
    assert_eq!(read_u32_le(&blob, 20), Some(3));
    let bindings = extend(
        &mut blob,
        &[
            Request {
                ordinal: -2,
                ..request(0, true)
            },
            Request {
                ordinal: 241,
                name: b"_y",
                ..request(0, true)
            },
        ],
    )
    .unwrap();
    assert_eq!(bindings[0], 2);
    assert_eq!(bindings[1], 3);
}
#[test]
fn malformed_tables_leave_the_original_blob_untouched() {
    for (field, value) in [(0, 1u32), (12, 1), (16, u32::MAX), (20, 99), (24, 1)] {
        let mut blob = initial();
        blob[field..field + 4].copy_from_slice(&value.to_le_bytes());
        let old = blob.clone();
        assert!(extend(&mut blob, &[request(300, false)]).is_err());
        assert_eq!(blob, old);
    }
}
