use bald_macho_fat::fat_slice_for;
use bald_macho_types::{CPU_TYPE_ARM64, CPU_TYPE_X86_64};

fn universal(wide: bool, cpu: i32, subtypes: &[u32]) -> Vec<u8> {
    let stride = if wide { 32 } else { 20 };
    let end = 8 + stride * subtypes.len();
    let mut bytes = vec![0; end + subtypes.len()];
    bytes[..4].copy_from_slice(&(if wide { 0xcafebabfu32 } else { 0xcafebabe }).to_be_bytes());
    bytes[4..8].copy_from_slice(&(subtypes.len() as u32).to_be_bytes());
    for (i, &subtype) in subtypes.iter().enumerate() {
        let at = 8 + stride * i;
        bytes[at..at + 4].copy_from_slice(&cpu.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&subtype.to_be_bytes());
        if wide {
            bytes[at + 8..at + 16].copy_from_slice(&((end + i) as u64).to_be_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&1u64.to_be_bytes());
        } else {
            bytes[at + 8..at + 12].copy_from_slice(&((end + i) as u32).to_be_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&1u32.to_be_bytes());
        }
        bytes[end + i] = (subtype & 0xff) as u8;
    }
    bytes
}

#[test]
fn exact_subtype_is_order_independent_in_both_widths_with_capability_bits() {
    for wide in [false, true] {
        for (cpu, baseline, specialized) in [(CPU_TYPE_ARM64, 0, 2), (CPU_TYPE_X86_64, 3, 8)] {
            for capability in [0, 0x80000000] {
                for order in [[baseline, specialized], [specialized, baseline]] {
                    let bytes = universal(wide, cpu, &order.map(|s| s | capability));
                    for requested in [baseline, specialized] {
                        assert_eq!(
                            fat_slice_for(
                                "fat",
                                &bytes,
                                cpu,
                                Some((requested | capability) as i32)
                            )
                            .unwrap(),
                            [requested as u8]
                        );
                    }
                    assert_eq!(
                        fat_slice_for("fat", &bytes, cpu, None).unwrap(),
                        [baseline as u8]
                    );
                }
            }
        }
    }
}
