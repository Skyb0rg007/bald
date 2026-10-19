use bald_pe_write_reloc::{RelocInput, apply_reloc};
use bald_relink_reuse::Key;

fn proof(input: RelocInput, seed: u64) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(&seed.to_le_bytes());
    crate::dependencies::append(&mut key, input, &seed.to_le_bytes());
    key.finish()
}
type Transformed = (Vec<u8>, Vec<(u64, u16)>);
fn transform(input: RelocInput, seed: u64) -> Option<Transformed> {
    let mut bytes = seed.to_le_bytes().to_vec();
    let mut records = Vec::new();
    apply_reloc(&mut bytes, input, &mut records).ok()?;
    Some((bytes, records))
}
#[test]
fn equal_proofs_preserve_actual_bytes_and_loader_side_writes() {
    let mut compared = 0;
    // Cover each supported form, absolute handling, original addends, ARM
    // instruction fields and loader records. Mutate each environment value
    // independently: an omitted dependency must leave the actual result equal.
    for machine in [0x8664, 0xaa64, 0x14c] {
        for rtype in 0..=20 {
            for target_absolute in [false, true] {
                let input = RelocInput {
                    target_absolute,
                    machine,
                    rtype,
                    field: 0,
                    target_rva: 0x2400,
                    site_rva: 0x2000,
                    image_base: 0x100000,
                    target_section_offset: Some(0x400),
                    target_section_number: Some(2),
                };
                for seed in [
                    0, 1, 0x14000000, 0x90000000, 0x91000000, 0xf9400000, 0x7fffffff,
                ] {
                    let Some(expected) = transform(input, seed) else {
                        continue;
                    };
                    for (field, delta) in
                        (0..5).flat_map(|field| [1, 4, 15, 4096, 8192].map(|delta| (field, delta)))
                    {
                        let mut changed = input;
                        match field {
                            0 => changed.target_rva += delta,
                            1 => changed.site_rva += delta,
                            2 => changed.image_base += 0x100000,
                            3 => changed.target_section_offset = Some(0x400 + delta),
                            _ => changed.target_section_number = Some(3),
                        }
                        if proof(input, seed) == proof(changed, seed) {
                            assert_eq!(
                                transform(changed, seed),
                                Some(expected.clone()),
                                "machine={machine:x} kind={rtype} absolute={target_absolute} changed={field} seed={seed:x}"
                            );
                            compared += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(compared > 1000, "coverage unexpectedly shrank: {compared}");
}

#[test]
fn arm64_proofs_preserve_implicit_carries_and_range_checks() {
    let input = RelocInput {
        target_absolute: false,
        machine: 0xaa64,
        rtype: 4,
        field: 0,
        target_rva: 0x1ffe,
        site_rva: 0x1000,
        image_base: 0x100000,
        target_section_offset: Some(0xffe),
        target_section_number: Some(2),
    };
    for (rtype, seed) in [(4, 0xb0000000), (10, 0x91000400)] {
        let a = RelocInput { rtype, ..input };
        let b = RelocInput {
            target_rva: a.target_rva + 1,
            target_section_offset: Some(0xfff),
            ..a
        };
        assert_ne!(transform(a, seed), transform(b, seed));
        assert_ne!(proof(a, seed), proof(b, seed));
    }
    for (rtype, seed, shift) in [(4, 0x90000000, 33), (10, 0x91000000, 24)] {
        let a = RelocInput {
            rtype,
            target_rva: 0x1000,
            target_section_offset: Some(0),
            ..input
        };
        let b = RelocInput {
            target_rva: a.target_rva + (1 << shift),
            target_section_offset: Some(1 << shift),
            ..a
        };
        assert!(transform(a, seed).is_some());
        assert!(transform(b, seed).is_none());
        assert_ne!(proof(a, seed), proof(b, seed));
    }
}

#[test]
fn arm64_fields_reuse_across_changes_to_unconsumed_address_bits() {
    let input = RelocInput {
        target_absolute: false,
        machine: 0xaa64,
        rtype: 4,
        field: 0,
        target_rva: 0x2400,
        site_rva: 0x2000,
        image_base: 0x100000,
        target_section_offset: Some(0x400),
        target_section_number: Some(2),
    };
    for (rtype, seed, target_delta, site_delta, offset_delta) in [
        (4, 0x90000000, 4, 4, 0),
        (4, 0x90000000, 4096, 4096, 0),
        (6, 0x91000000, 4096, 0, 0),
        (7, 0xf9400000, 4096, 0, 0),
        (9, 0x91000000, 0, 0, 4096),
        (10, 0x91400000, 0, 0, 4),
        (11, 0xf9400000, 0, 0, 4096),
    ] {
        let a = RelocInput { rtype, ..input };
        let b = RelocInput {
            target_rva: a.target_rva + target_delta,
            site_rva: a.site_rva + site_delta,
            target_section_offset: Some(0x400 + offset_delta),
            ..a
        };
        assert!(transform(a, seed).is_some(), "kind={rtype}");
        assert_eq!(transform(a, seed), transform(b, seed), "kind={rtype}");
        assert_eq!(proof(a, seed), proof(b, seed), "kind={rtype}");
    }
}

#[test]
fn relative_fields_prove_displacements_and_preserve_range_checks() {
    for (machine, kinds) in [
        (0x8664, &[4, 5, 6, 7, 8, 9][..]),
        (0x14c, &[20][..]),
        (0xaa64, &[3, 5, 15, 16, 17][..]),
    ] {
        for &rtype in kinds {
            let input = RelocInput {
                target_absolute: false,
                machine,
                rtype,
                field: 0,
                target_rva: 0x2400,
                site_rva: 0x2000,
                image_base: 0x100000,
                target_section_offset: Some(0x400),
                target_section_number: Some(2),
            };
            for seed in [
                0, 0x14000000, 0xb0000000, 0x10000000, 0x54000000, 0x36000000,
            ] {
                let Some(expected) = transform(input, seed) else {
                    continue;
                };
                for shift in [4, 4096, 1 << 28, 1 << 32] {
                    let moved = RelocInput {
                        target_rva: input.target_rva + shift,
                        site_rva: input.site_rva + shift,
                        ..input
                    };
                    assert_eq!(
                        transform(moved, seed),
                        Some(expected.clone()),
                        "machine={machine:x} kind={rtype}"
                    );
                    assert_eq!(
                        proof(input, seed),
                        proof(moved, seed),
                        "machine={machine:x} kind={rtype}"
                    );
                }
                let moved = RelocInput {
                    target_rva: input.target_rva + (1 << 32),
                    ..input
                };
                if machine == 0x14c {
                    assert_eq!(transform(moved, seed), Some(expected));
                } else {
                    assert!(
                        transform(moved, seed).is_none(),
                        "machine={machine:x} kind={rtype}"
                    );
                }
                assert_ne!(proof(input, seed), proof(moved, seed));
            }
        }
    }
}

#[test]
fn arm64_relative_proofs_observe_implicit_target_wraparound() {
    let input = RelocInput {
        target_absolute: false,
        machine: 0xaa64,
        rtype: 3,
        field: 0,
        target_rva: u64::MAX - 3,
        site_rva: u64::MAX - 0x103,
        image_base: 0,
        target_section_offset: None,
        target_section_number: None,
    };
    let moved = RelocInput {
        target_rva: input.target_rva.wrapping_add(0x200),
        site_rva: input.site_rva.wrapping_add(0x200),
        ..input
    };
    // Both unadjusted displacements are 0x100, but the implicit +8 wraps
    // only the first target. A valid cached branch must not hide its error.
    let seed = 0x14000002;
    assert!(transform(input, seed).is_none());
    assert!(transform(moved, seed).is_some());
    assert_ne!(proof(input, seed), proof(moved, seed));
}

#[test]
fn absolute_u32_fields_prove_wrapping_differences() {
    for (machine, kinds) in [
        (0x8664, &[3, 4, 5, 6, 7, 8, 9][..]),
        (0x14c, &[7, 20][..]),
        (0xaa64, &[2][..]),
    ] {
        for &rtype in kinds {
            for target_rva in [0, 0x10002000, u64::MAX - 7] {
                for image_base in [0, 0x10000000, u64::MAX - 0xffff] {
                    for site_rva in [0, 0x1000, 0xffff_ff00] {
                        let input = RelocInput {
                            target_absolute: true,
                            machine,
                            rtype,
                            field: 0,
                            target_rva,
                            site_rva,
                            image_base,
                            target_section_offset: None,
                            target_section_number: None,
                        };
                        for seed in [0, 1, 0x7fff_ffff, 0xffff_ffff] {
                            let expected = transform(input, seed).unwrap();
                            for shift in [4, 0x10000, 1 << 32, 1 << 48] {
                                let changed = [
                                    RelocInput {
                                        target_rva: target_rva.wrapping_add(shift),
                                        image_base: image_base.wrapping_add(shift),
                                        ..input
                                    },
                                    RelocInput {
                                        target_rva: target_rva.wrapping_add(1 << 32),
                                        ..input
                                    },
                                    RelocInput {
                                        image_base: image_base.wrapping_add(1 << 32),
                                        ..input
                                    },
                                ];
                                for changed in changed {
                                    assert_eq!(proof(input, seed), proof(changed, seed));
                                    assert_eq!(transform(changed, seed), Some(expected.clone()));
                                }
                                if matches!((machine, rtype), (0x8664, 4..=9) | (0x14c, 20)) {
                                    let changed = RelocInput {
                                        target_rva: target_rva.wrapping_add(shift),
                                        site_rva: site_rva + shift,
                                        ..input
                                    };
                                    assert_eq!(proof(input, seed), proof(changed, seed));
                                    assert_eq!(transform(changed, seed), Some(expected.clone()));
                                }
                            }
                            let changed = RelocInput {
                                target_rva: target_rva.wrapping_add(1),
                                ..input
                            };
                            assert_ne!(proof(input, seed), proof(changed, seed));
                            assert_ne!(transform(changed, seed), Some(expected));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn absolute_relative_proofs_keep_malformed_next_pcs_distinct() {
    for (machine, rtype) in [(0x8664, 4), (0x8664, 9), (0x14c, 20)] {
        let input = RelocInput {
            target_absolute: true,
            machine,
            rtype,
            field: 0,
            target_rva: 0x2000,
            site_rva: 0x1000,
            image_base: 0,
            target_section_offset: None,
            target_section_number: None,
        };
        let changed = RelocInput {
            site_rva: u64::MAX,
            ..input
        };
        assert!(crate::dependencies::absolute_u32(input).is_some());
        assert!(crate::dependencies::absolute_u32(changed).is_none());
        assert_ne!(proof(input, 0), proof(changed, 0));
    }
}
