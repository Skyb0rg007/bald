use super::write_globals;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::GlobalId;

fn entry(global: u32, offset: u64) -> (GotEntry, u64) {
    (
        GotEntry::Addr(GotTarget::global(GlobalId::from_u32(global))),
        offset,
    )
}

#[test]
fn fixed_words_preserve_prefix_and_full_tagged_pointer_bits() {
    let entries = [entry(0, 8), entry(1, 16)];
    let mut output = [0xa5; 32];
    let values = [0xff00_0000_0040_1010, 0x1234_5678_9abc_def0];
    assert!(write_globals(&mut output, &entries, |g| Ok(values[g.index()])).unwrap());
    assert_eq!(&output[..8], &[0xa5; 8]);
    assert_eq!(&output[8..16], &values[0].to_le_bytes());
    assert_eq!(&output[16..24], &values[1].to_le_bytes());
    assert_eq!(&output[24..], &[0xa5; 8]);
}

#[test]
fn rare_kinds_gaps_and_overlaps_retain_generic_writer() {
    for entries in [
        vec![entry(0, 0), (GotEntry::TlsLdIndex, 8)],
        vec![entry(0, 0), entry(1, 16)],
        vec![entry(0, 0), entry(1, 0)],
    ] {
        let mut output = [0xa5; 24];
        assert!(
            !write_globals(&mut output, &entries, |_| panic!(
                "fallback must not resolve"
            ))
            .unwrap()
        );
        assert_eq!(output, [0xa5; 24]);
    }
}

#[test]
fn malformed_ranges_fail_before_writing() {
    for entries in [vec![entry(0, 8)], vec![entry(0, u64::MAX - 7), entry(1, 0)]] {
        let mut output = [0xa5; 8];
        assert!(write_globals(&mut output, &entries, |_| Ok(3)).is_err());
        assert_eq!(output, [0xa5; 8]);
    }
}
