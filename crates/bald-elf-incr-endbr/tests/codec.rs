use bald_elf_incr_endbr::codec::{Head, Member, decode, encode};

#[test]
fn members_preserve_pre_rewrite_bytes_and_source_guards() {
    let members = vec![
        Member {
            name: String::new(),
            heads: Vec::new(),
        },
        Member {
            name: "unit.o".into(),
            heads: vec![
                Head {
                    offset: 0x200,
                    section: 3,
                    value: 4,
                    rewritten: true,
                },
                Head {
                    offset: 0x210,
                    section: 6,
                    value: 0,
                    rewritten: false,
                },
            ],
        },
    ];
    let bytes = encode(&members);
    assert_eq!(decode(&bytes).unwrap(), members);
    for end in 0..bytes.len() {
        assert!(decode(&bytes[..end]).is_none(), "accepted {end}");
    }
    let mut bad_flag = bytes.clone();
    *bad_flag.last_mut().unwrap() = 2;
    assert!(decode(&bad_flag).is_none());
    let mut duplicated = members;
    duplicated[1].heads[1].offset = duplicated[1].heads[0].offset;
    assert!(decode(&encode(&duplicated)).is_none());
}

#[test]
fn compact_and_wide_coordinates_preserve_every_bit() {
    for wide in [false, true] {
        for values in [false, true] {
            let members = vec![Member {
                name: String::new(),
                heads: vec![
                    Head {
                        offset: 1,
                        section: 0,
                        value: if values { u64::MAX } else { 0 },
                        rewritten: true,
                    },
                    Head {
                        offset: if wide { u64::MAX } else { 17 },
                        section: u32::MAX,
                        value: 0,
                        rewritten: false,
                    },
                ],
            }];
            assert_eq!(decode(&encode(&members)).unwrap(), members);
        }
    }
    let dense = vec![Member {
        name: String::new(),
        heads: (0..1024)
            .map(|i| Head {
                offset: 0x2000 + 96 * i,
                section: i as u32,
                value: 0,
                rewritten: i % 2 == 0,
            })
            .collect(),
    }];
    let bytes = encode(&dense);
    assert!(bytes.len() < 9300);
    assert_eq!(decode(&bytes).unwrap(), dense);
    let mut bad = encode(&[Member {
        name: String::new(),
        heads: vec![
            Head {
                offset: 1,
                section: 1,
                value: 0,
                rewritten: false,
            },
            Head {
                offset: 2,
                section: 1,
                value: 0,
                rewritten: false,
            },
        ],
    }]);
    bad[33..41].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(decode(&bad).is_none());
    bad[32] = 4;
    assert!(decode(&bad).is_none());
}
