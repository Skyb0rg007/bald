mod rebase_reference;
use bald_macho_dyld::{Rebase, encode_rebase};
use bald_macho_ids::OutputSegmentId;
use bald_test_support_macho::rebase::actions;

fn entry(segment: usize, offset: u64) -> Rebase {
    Rebase {
        seg: OutputSegmentId::from_usize_unchecked(segment),
        seg_off: offset,
        auth: None,
    }
}
fn check(input: Vec<Rebase>) {
    let expected = rebase_reference::encode_rebase(input.clone());
    let actual = encode_rebase(input.clone());
    match (expected, actual) {
        (Ok(expected), Ok(actual)) => {
            let mut sites: Vec<_> = input.iter().map(|r| (r.seg.raw(), r.seg_off)).collect();
            sites.sort();
            assert_eq!(actions(&actual), sites);
            assert_eq!(actions(&actual), actions(&expected));
            assert!(actual.len() <= expected.len());
            assert_eq!(actual.len() % 8, 0);
        }
        (Err(expected), Err(actual)) => assert_eq!(format!("{expected:?}"), format!("{actual:?}")),
        (expected, actual) => panic!("rebase status differs: {expected:?} {actual:?}"),
    }
}
#[test]
fn counted_runs_preserve_all_actions_and_error_diagnostics() {
    for count in [
        0usize, 1, 2, 14, 15, 16, 17, 63, 127, 128, 129, 16383, 16384, 65536,
    ] {
        for base in [0u64, 127, 128, 16383, 16384, 1 << 32] {
            check((0..count).map(|i| entry(1, base + i as u64 * 8)).collect());
        }
    }
    let mut seed = 1u64;
    for count in 0..300 {
        let mut input: Vec<_> = (0..count)
            .map(|i| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                entry(
                    (seed >> 32) as usize % 16,
                    match count % 3 {
                        0 => i as u64 / 3 * 8,
                        1 => i as u64 * 4096,
                        _ => (seed >> 32) % 10000,
                    },
                )
            })
            .collect();
        input.reverse();
        check(input);
    }
    let mut runs = Vec::new();
    for seg in 0..16 {
        for (base, count) in [(0, 15), (4096, 16), (8192, 128)] {
            runs.extend((0..count).map(|i| entry(seg, base + i * 8)));
        }
    }
    runs.reverse();
    check(runs);
    check(vec![entry(0, 0), entry(0, 0), entry(0, 8), entry(1, 16)]);
    check(vec![entry(15, u64::MAX - 8), entry(0, 0)]);
    for seg in [16, 17, 255] {
        check(vec![entry(1, 0), entry(seg, 8)]);
    }
}
#[test]
fn count_operands_cross_immediate_and_uleb_boundaries() {
    for (count, expected) in [
        (15, vec![0x5f]),
        (16, vec![0x60, 16]),
        (127, vec![0x60, 127]),
        (128, vec![0x60, 0x80, 1]),
    ] {
        let stream = encode_rebase((0..count).map(|i| entry(0, i * 8)).collect()).unwrap();
        assert_eq!(&stream[..3], &[0x11, 0x20, 0]);
        assert_eq!(&stream[3..3 + expected.len()], expected);
        assert!(stream[3 + expected.len()..].iter().all(|&b| b == 0));
    }
}
