use bald_output_rel_metadata::unwind::{BridgeSpan, bridge};
use std::borrow::Cow;

#[test]
fn copied_and_relaxed_contributions_bridge_padding_in_both_formats_and_orders() {
    for big in [false, true] {
        for extended in [false, true] {
            let mut data = if extended {
                u32::MAX.to_le_bytes().to_vec()
            } else if big {
                4u32.to_be_bytes().to_vec()
            } else {
                4u32.to_le_bytes().to_vec()
            };
            if extended {
                data.extend_from_slice(&if big {
                    8u64.to_be_bytes()
                } else {
                    8u64.to_le_bytes()
                });
            }
            data.extend_from_slice(&vec![0; if extended { 8 } else { 4 }]);
            let record_end = data.len();
            data.extend_from_slice(&[0; 4]);
            let next = if extended { 32 } else { 16 };
            for owned in [false, true] {
                let mut output = vec![0x55; 16 + next + 3];
                output[16..16 + data.len()].copy_from_slice(&data);
                let untouched_last = [1, 2, 3];
                output[16 + next..].copy_from_slice(&untouched_last);
                let spans = vec![
                    BridgeSpan {
                        section: 1,
                        start: next as u64,
                        size: 3,
                        align: next as u64,
                        big,
                        data: Cow::Borrowed(&untouched_last),
                    },
                    BridgeSpan {
                        section: 1,
                        start: 0,
                        size: data.len() as u64,
                        align: 1,
                        big,
                        data: if owned {
                            Cow::Owned(data.clone())
                        } else {
                            Cow::Borrowed(&data)
                        },
                    },
                ];
                bridge(spans, &[0, 16], &mut output).unwrap();
                let length = if extended {
                    let bytes = output[20..28].try_into().unwrap();
                    if big {
                        u64::from_be_bytes(bytes)
                    } else {
                        u64::from_le_bytes(bytes)
                    }
                } else {
                    let bytes = output[16..20].try_into().unwrap();
                    u64::from(if big {
                        u32::from_be_bytes(bytes)
                    } else {
                        u32::from_le_bytes(bytes)
                    })
                };
                assert_eq!(length, next as u64 - if extended { 12 } else { 4 });
                assert!(output[..16].iter().all(|&byte| byte == 0x55));
                assert!(
                    output[16 + record_end..16 + next]
                        .iter()
                        .all(|&byte| byte == 0)
                );
                assert_eq!(&output[16 + next..], &untouched_last);
            }
        }
    }
}
