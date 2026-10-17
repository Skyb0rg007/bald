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
