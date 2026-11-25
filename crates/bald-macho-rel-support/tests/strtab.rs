use bald_macho_rel_support::Strtab;

/// Offsets are where each new name is appended after byte zero, NUL-terminated.
#[test]
fn names_get_append_offsets_and_repeats_reuse_them() {
    let mut table = Strtab::default();
    let names: [(&[u8], u32); 9] = [
        (b"", 0),
        (b"a", 1),
        (b"a", 1),
        (b"ab", 3),
        (b"", 0),
        (b"a\0b", 6),
        (b"\xff\xfe", 10),
        (b"ab", 3),
        (b"a\0b", 6),
    ];
    for (name, offset) in names {
        assert_eq!(table.intern(name).unwrap(), offset, "{name:?}");
    }
    assert_eq!(table.intern(b"next").unwrap(), 13);
}

#[test]
fn many_names_keep_their_offsets_through_growth() {
    for long in [false, true] {
        let name = |id: usize| {
            let mut name = if long { b"_ZN17component_name".repeat(12) } else { Vec::new() };
            name.extend_from_slice(format!("symbol_{id}").as_bytes());
            if id.is_multiple_of(7) {
                name.extend_from_slice(&[0, 0xff, 0]);
            }
            name
        };
        let mut table = Strtab::new();
        let mut next = 1;
        let mut offsets = Vec::new();
        for id in 0..1024 {
            let name = name(id);
            assert_eq!(table.intern(&name).unwrap(), next);
            offsets.push(next);
            next += name.len() as u32 + 1;
        }
        for id in (0..1024).rev() {
            assert_eq!(table.intern(&name(id)).unwrap(), offsets[id]);
        }
        assert_eq!(table.intern(b"").unwrap(), 0);
    }
}
