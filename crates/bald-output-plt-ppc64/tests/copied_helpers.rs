use bald_elf_ppc64::ThunkPolicy;
use bald_output_plt_ppc64::{copied_helper_len, thunk_reaches_with_policy, write_copied_helper};

#[test]
fn helper_copies_preserve_each_register_contract_in_both_byte_orders() {
    let cases: &[(u64, &[u32])] = &[
        (60, &[0xfba1_ffe8, 0xfbc1_fff0, 0xfbe1_fff8, 0xf801_0010, 0x4e80_0020]),
        (140, &[0xe801_0010, 0xeba1_ffe8, 0x7c08_03a6, 0xebc1_fff0, 0xebe1_fff8, 0x4e80_0020]),
        (244, &[0xfbac_ffe8, 0xfbcc_fff0, 0xfbec_fff8, 0x4e80_0020]),
        (320, &[0xebac_ffe8, 0xebcc_fff0, 0xebec_fff8, 0x4e80_0020]),
        (396, &[0xdba1_ffe8, 0xdbc1_fff0, 0xdbe1_fff8, 0xf801_0010, 0x4e80_0020]),
        (476, &[0xe801_0010, 0xcba1_ffe8, 0x7c08_03a6, 0xcbc1_fff0, 0xcbe1_fff8, 0x4e80_0020]),
        (592, &[0x3980_ffd0, 0x7fac_01ce, 0x3980_ffe0, 0x7fcc_01ce, 0x3980_fff0, 0x7fec_01ce, 0x4e80_0020]),
        (692, &[0x3980_ffd0, 0x7fac_00ce, 0x3980_ffe0, 0x7fcc_00ce, 0x3980_fff0, 0x7fec_00ce, 0x4e80_0020]),
    ];
    for base in [0x4000, 0xffff_ffff_ffff_f000] {
        for power10 in [false, true] {
            let policy = ThunkPolicy { toc: 0, power10, save_restore: Some(base) };
            for &(offset, words) in cases {
                for kind in [0, 1, 2] {
                    for (big, v1) in [(false, false), (true, false), (true, true)] {
                        let mut expected = Vec::new();
                        if kind == 2 {
                            expected.push(if v1 { 0xf841_0028 } else { 0xf841_0018 });
                        }
                        expected.extend_from_slice(words);
                        let expected: Vec<u8> = expected
                            .into_iter()
                            .flat_map(|w| if big { w.to_be_bytes() } else { w.to_le_bytes() })
                            .collect();
                        let mut out = [0xa5; 128];
                        let target = base + offset;
                        assert_eq!(copied_helper_len(target, kind, policy), Some(expected.len()));
                        assert!(thunk_reaches_with_policy(0x103c, target, kind, policy));
                        assert_eq!(write_copied_helper(&mut out, target, kind, policy, big, v1), Some(expected.len()));
                        assert_eq!(&out[..expected.len()], expected);
                        assert!(out[expected.len()..].iter().all(|&b| b == 0xa5));
                    }
                }
            }
        }
    }
}

#[test]
fn ordinary_targets_are_never_copied() {
    for base in [None, Some(0x4000)] {
        let policy = ThunkPolicy { toc: 0, power10: true, save_restore: base };
        for target in [0x3ffc, 0x4001, 0x42d0, 0xffff_ffff_ffff_ffff] {
            let mut out = [0xa5; 128];
            assert_eq!(copied_helper_len(target, 0, policy), None);
            assert_eq!(write_copied_helper(&mut out, target, 0, policy, false, false), None);
            assert_eq!(out, [0xa5; 128]);
        }
    }
}
