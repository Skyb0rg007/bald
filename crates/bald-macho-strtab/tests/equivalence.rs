mod reference;
use bald_macho_strtab::{InternedNames, Pending, commit_pending, intern_deferred, intern_hashed};

#[test]
fn direct_and_deferred_offsets_and_bytes_match_the_frozen_implementation() {
    let inputs: Vec<_> = (0..600)
        .map(|i| format!("symbol_{}", i * 7919 % 317).into_bytes())
        .collect();
    for (collision, reserve) in [
        (false, 0),
        (false, inputs.len()),
        (true, 0),
        (true, inputs.len()),
    ] {
        let hash = |bytes: &[u8]| {
            if collision {
                7
            } else {
                bald_name_table::hash_bytes(bytes)
            }
        };
        let (mut bytes, mut old_bytes) = (vec![0], vec![0]);
        let mut names = InternedNames::default();
        let mut old_names = reference::InternedNames::default();
        names.reserve(reserve);
        old_names.reserve(reserve);
        for name in &inputs[..80] {
            assert_eq!(
                intern_hashed(&mut bytes, &mut names, name, hash(name)).unwrap(),
                reference::intern_hashed(&mut old_bytes, &mut old_names, name, hash(name)).unwrap()
            );
        }
        // Commit batches so duplicate hits can refer to both pending and committed names.
        for chunk in inputs[80..].chunks(37) {
            let mut pending = Pending::new(bytes.len());
            let mut old_pending = reference::Pending::new(old_bytes.len());
            for (i, name) in chunk.iter().enumerate() {
                let record = i % 3 != 0;
                assert_eq!(
                    intern_deferred(&bytes, &mut names, &mut pending, name, hash(name), record)
                        .unwrap(),
                    reference::intern_deferred(
                        &old_bytes,
                        &mut old_names,
                        &mut old_pending,
                        name,
                        hash(name),
                        record
                    )
                    .unwrap()
                );
            }
            commit_pending(&mut bytes, pending);
            reference::commit_pending(&mut old_bytes, old_pending);
            assert_eq!(bytes, old_bytes);
        }
        for name in inputs.iter().rev() {
            assert_eq!(
                intern_hashed(&mut bytes, &mut names, name, hash(name)).unwrap(),
                reference::intern_hashed(&mut old_bytes, &mut old_names, name, hash(name)).unwrap()
            );
        }
        assert_eq!(bytes, old_bytes);
    }
}

#[test]
fn rejected_pending_insert_does_not_publish_a_name_or_move_the_pending_end() {
    for record in [false, true] {
        let mut names = InternedNames::default();
        let mut pending = Pending::new(u32::MAX as usize);
        for _ in 0..2 {
            assert!(intern_deferred(&[], &mut names, &mut pending, b"x", 7, record).is_err());
        }
        let mut bytes = vec![0];
        assert_eq!(intern_hashed(&mut bytes, &mut names, b"x", 7).unwrap(), 1);
        let mut pending = Pending::new(u32::MAX as usize);
        // A colliding miss also must leave the collision list unchanged on failure.
        assert!(intern_deferred(&bytes, &mut names, &mut pending, b"y", 7, record).is_err());
        assert_eq!(intern_hashed(&mut bytes, &mut names, b"y", 7).unwrap(), 3);
        assert_eq!(bytes, b"\0x\0y\0");
    }
}

#[test]
fn empty_public_names_keep_the_zero_offset() {
    let mut bytes = vec![0];
    let mut names = InternedNames::default();
    assert_eq!(
        bald_macho_strtab::intern(&mut bytes, &mut names, b"").unwrap(),
        reference::intern(&mut bytes, &mut reference::InternedNames::default(), b"").unwrap()
    );
    assert_eq!(bytes, [0]);
}
