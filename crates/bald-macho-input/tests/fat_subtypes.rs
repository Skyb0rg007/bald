use bald_binary_read::endian::{Be, ByteOrder};
use bald_macho_fat::fat_slice_for;
use bald_macho_types::{CPU_TYPE_ARM64, CPU_TYPE_X86_64};

fn universal(wide: bool, cpu: i32, subtypes: &[u32]) -> Vec<u8> {
    let stride = if wide { 32 } else { 20 };
    let end = 8 + stride * subtypes.len();
    let mut bytes = vec![0; end + subtypes.len()];
    Be::put_at::<u32>(&mut bytes, 0, if wide { 0xcafebabfu32 } else { 0xcafebabe });
    Be::put_at(&mut bytes, 4, subtypes.len() as u32);
    for (i, &subtype) in subtypes.iter().enumerate() {
        let at = 8 + stride * i;
        Be::put_at(&mut bytes, at, cpu);
        Be::put_at::<u32>(&mut bytes, at + 4, subtype);
        if wide {
            Be::put_at(&mut bytes, at + 8, (end + i) as u64);
            Be::put_at(&mut bytes, at + 16, 1u64);
        } else {
            Be::put_at(&mut bytes, at + 8, (end + i) as u32);
            Be::put_at(&mut bytes, at + 12, 1u32);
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
                            fat_slice_for("fat", &bytes, cpu, Some((requested | capability) as i32)).unwrap(),
                            [requested as u8]
                        );
                    }
                    assert_eq!(fat_slice_for("fat", &bytes, cpu, None).unwrap(), [baseline as u8]);
                }
            }
        }
    }
}
