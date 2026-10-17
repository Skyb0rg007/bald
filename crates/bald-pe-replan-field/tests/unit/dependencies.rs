use bald_pe_write_reloc::{RelocInput, apply_reloc};
use bald_relink_reuse::Key;

fn proof(input: RelocInput) -> [u8; 16] {
    let mut key = Key::default();
    crate::dependencies::append(&mut key, input);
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
                    for field in 0..5 {
                        let mut changed = input;
                        match field {
                            0 => changed.target_rva += 0x1000,
                            1 => changed.site_rva += 0x1000,
                            2 => changed.image_base += 0x100000,
                            3 => changed.target_section_offset = Some(0x1400),
                            _ => changed.target_section_number = Some(3),
                        }
                        if proof(input) == proof(changed) {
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
