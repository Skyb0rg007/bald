//! Chained-fixup construction, with sorted rebases and untimed setup/validation.
use bald_macho_chain_encoding::{Fixup, FixupKind, PreparedFixupKind, SegmentSpan, pack};
use bald_macho_chained::build;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("65536-16384-1");
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let page_size: u64 = parts[1].parse().unwrap();
    let segment_count: usize = parts[2].parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let mut image = vec![0u8; count * 8];
    let segments: Vec<_> = (0..segment_count)
        .map(|i| {
            let first = count * i / segment_count;
            let last = count * (i + 1) / segment_count;
            SegmentSpan {
                offset: (first * 8) as u64,
                size: ((last - first) * 8) as u64,
                file_offset: (first * 8) as u64,
            }
        })
        .collect();
    let mut fixups: Vec<_> = (0..count)
        .map(|i| Fixup {
            offset: (i * 8) as u64,
            kind: FixupKind::Rebase {
                target: 0x1000 + i as u64,
            },
            auth: None,
        })
        .collect();
    let blob = build(&mut image, &segments, &mut fixups, &[], page_size, false).unwrap();
    // Check each chain link using the original quotient definition of a page.
    for segment in &segments {
        let first = segment.offset as usize / 8;
        let last = (segment.offset + segment.size) as usize / 8;
        for i in first..last {
            let page = ((i * 8) as u64 - segment.offset) / page_size;
            let next =
                if i + 1 < last && (((i + 1) * 8) as u64 - segment.offset) / page_size == page {
                    2
                } else {
                    0
                };
            let expected = pack(
                PreparedFixupKind::Rebase {
                    target: 0x1000 + i as u64,
                },
                next,
            )
            .unwrap();
            assert_eq!(
                u64::from_le_bytes(image[i * 8..i * 8 + 8].try_into().unwrap()),
                expected
            );
        }
    }
    let fingerprint = image
        .iter()
        .chain(&blob)
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(
            build(
                black_box(&mut image),
                black_box(&segments),
                black_box(&mut fixups),
                &[],
                black_box(page_size),
                false,
            )
            .unwrap(),
        );
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fixups\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
