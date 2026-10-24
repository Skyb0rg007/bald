use bald_pdb_incremental_edits::{
    edits::{has_linker_module, module_count},
    modules::add_modules,
};

type Module<'a> = ((&'a str, &'a str), u16, u16);

fn encode(((module, object), stream, files): Module<'_>) -> Vec<u8> {
    let name_end = 64 + module.len() + 1 + object.len() + 1;
    let mut bytes = vec![0; name_end.next_multiple_of(4)];
    bytes[34..36].copy_from_slice(&stream.to_le_bytes());
    bytes[36..40].copy_from_slice(&4u32.to_le_bytes());
    bytes[48..50].copy_from_slice(&files.to_le_bytes());
    bytes[64..64 + module.len()].copy_from_slice(module.as_bytes());
    let second = 65 + module.len();
    bytes[second..second + object.len()].copy_from_slice(object.as_bytes());
    bytes
}

#[test]
fn inserted_modules_match_wire_records_and_preserve_linker_and_tail() {
    for old_count in [0, 2, 17] {
        for linker in [false, true] {
            for count in [0, 1, 17, 1024] {
                let names: Vec<_> = (0..count)
                    .map(|i| {
                        (
                            format!("{}{}", "目录/".repeat(i % 5), "m".repeat(i % 8)),
                            "o".repeat((i * 7) % 19),
                        )
                    })
                    .collect();
                let new: Vec<_> = names
                    .iter()
                    .enumerate()
                    .map(|(i, (a, b))| {
                        (
                            (a.as_str(), b.as_str()),
                            if i == 0 { u16::MAX } else { i as u16 },
                            if i.is_multiple_of(2) { 0 } else { u16::MAX },
                        )
                    })
                    .collect();
                let mut dbi = vec![0x5a; 64];
                let mut prefix = Vec::new();
                for _ in 0..old_count {
                    prefix.extend(encode((("old", "object"), 7, 3)));
                }
                let last = if linker {
                    encode((("* Linker *", ""), 9, 0))
                } else {
                    vec![]
                };
                dbi[24..28].copy_from_slice(&((prefix.len() + last.len()) as u32).to_le_bytes());
                dbi.extend_from_slice(&prefix);
                dbi.extend_from_slice(&last);
                let tail: Vec<_> = (0..259).map(|i| (i * 71) as u8).collect();
                dbi.extend_from_slice(&tail);
                let mut expected = dbi[..64].to_vec();
                expected.extend_from_slice(&prefix);
                for &entry in &new {
                    expected.extend(encode(entry));
                }
                expected.extend_from_slice(&last);
                let module_size = (expected.len() - 64) as u32;
                expected[24..28].copy_from_slice(&module_size.to_le_bytes());
                expected.extend_from_slice(&tail);
                add_modules(&mut dbi, &new).unwrap();
                assert_eq!(dbi, expected, "old={old_count} linker={linker} new={count}");
                assert_eq!(
                    module_count(&dbi).unwrap(),
                    old_count + usize::from(linker) + count
                );
                assert_eq!(has_linker_module(&dbi).unwrap(), linker);
            }
        }
    }
}

#[test]
fn malformed_existing_modules_fail_before_insertion() {
    for mut dbi in [vec![], vec![0; 27], {
        let mut bytes = vec![0x5a; 128];
        bytes[24..28].copy_from_slice(&64u32.to_le_bytes());
        bytes
    }] {
        let original = dbi.clone();
        assert!(add_modules(&mut dbi, &[(("new", "new.obj"), 1, 1)]).is_err());
        assert_eq!(dbi, original);
    }
}
