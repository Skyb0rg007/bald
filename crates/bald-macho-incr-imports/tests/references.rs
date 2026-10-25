//! Oracle for the rejected collection candidate retained in the performance audit.
use rustc_hash::FxHashMap;

#[test]
fn audited_reference_collection_matches_original() {
    let mut cases = 0;
    for count in [0, 1, 2, 16, 31, 32, 33, 128, 1024] {
        let names: Vec<_> = (0..count)
            .map(|i| match i {
                0 => String::new(),
                1 => "é\0".into(),
                _ => format!("_import_{i}"),
            })
            .collect();
        let new: FxHashMap<_, _> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), i as i64 - 2))
            .collect();
        for slots in [0, 1, 2, 16, 31, 32, 33, 64] {
            for mode in 0..4 {
                let slot_names: Vec<_> = (0..slots)
                    .map(|i| match mode {
                        1 if count != 0 => names[i % count].as_bytes().to_vec(),
                        2 if count != 0 => names[0].as_bytes().to_vec(),
                        3 => vec![0xff, i as u8, 0],
                        _ => format!("_slot_{i}").into_bytes(),
                    })
                    .collect();
                let mut actual: Vec<_> = slot_names
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (n.as_slice(), i as i64 + 1, i % 2 == 0))
                    .collect();
                let mut expected = actual.clone();
                // Frozen original growing-vector scan; compare every tuple in order.
                for (name, &ordinal) in &new {
                    if !expected.iter().any(|(n, _, _)| *n == name.as_bytes()) {
                        expected.push((name.as_bytes(), ordinal, false));
                    }
                }
                append_new_references(&mut actual, &new);
                assert_eq!(actual, expected, "{count}/{slots}/{mode}");
                for (actual, expected) in actual.iter().zip(&expected) {
                    assert!(std::ptr::eq(actual.0, expected.0));
                }
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 288);
}

fn append_new_references<'a>(
    references: &mut Vec<(&'a [u8], i64, bool)>,
    new_imports: &'a FxHashMap<String, i64>,
) {
    if new_imports.is_empty() {
        return;
    }
    // A singleton needs one iterator step, without a growing-vector loop.
    if new_imports.len() == 1 {
        if let Some((name, &ordinal)) = new_imports.iter().next()
            && !references.iter().any(|(n, _, _)| *n == name.as_bytes())
        {
            references.push((name.as_bytes(), ordinal, false));
        }
        return;
    }
    // Keep small and slot-heavy scans inline; outline the map-heavy batch path.
    if new_imports.len() >= 32 && references.len() < new_imports.len() {
        append_slot_unique_references(references, new_imports);
        return;
    }
    for (name, &ordinal) in new_imports {
        if !references.iter().any(|(n, _, _)| *n == name.as_bytes()) {
            references.push((name.as_bytes(), ordinal, false));
        }
    }
}

#[cold]
#[inline(never)]
fn append_slot_unique_references<'a>(
    references: &mut Vec<(&'a [u8], i64, bool)>,
    new_imports: &'a FxHashMap<String, i64>,
) {
    // Map keys are unique, so only the original slot references can overlap.
    let slots = references.len();
    for (name, &ordinal) in new_imports {
        if !references[..slots]
            .iter()
            .any(|(n, _, _)| *n == name.as_bytes())
        {
            references.push((name.as_bytes(), ordinal, false));
        }
    }
}
