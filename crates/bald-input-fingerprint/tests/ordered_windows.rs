//! Online union proofs must survive backward windows, duplicates and later runs.
use bald_elf_types::{Arch, R_X86_64_64, R_X86_64_NONE, R_X86_64_TLSGD};
use bald_input_fingerprint::relocation_windows;

fn windows(records: &[(u64, u32, u64)]) -> Vec<(usize, usize)> {
    let table: Vec<_> = records
        .iter()
        .flat_map(|&(at, kind, addend)| [at, u64::from(kind), addend])
        .flat_map(u64::to_le_bytes)
        .collect();
    relocation_windows(Arch::X86_64, &table, 256, true).unwrap()
}

fn check(records: &[(u64, u32, u64)]) {
    let mut covered = [false; 256];
    for &record in records {
        for (start, end) in windows(&[record]) {
            covered[start..end].fill(true);
        }
    }
    let mut expected = Vec::new();
    let mut at = 0;
    while at < covered.len() {
        if !covered[at] {
            at += 1;
            continue;
        }
        let start = at;
        while at < covered.len() && covered[at] {
            at += 1;
        }
        expected.push((start, at));
    }
    assert_eq!(windows(records), expected, "{records:?}");
}

#[test]
fn all_orders_preserve_the_byte_union_across_early_and_late_backtracking() {
    fn permute(records: &mut [(u64, u32, u64)], at: usize) {
        if at == records.len() {
            check(records);
            return;
        }
        for next in at..records.len() {
            records.swap(at, next);
            permute(records, at + 1);
            records.swap(at, next);
        }
    }
    // The first and third fields overlap; TLSGD extends behind its offset.
    // A duplicate inside an earlier run and a later distant run stress both
    // sides of an ordering failure, rather than only a reversed table.
    permute(
        &mut [
            (32, R_X86_64_64, 0),
            (36, R_X86_64_TLSGD, 0),
            (40, R_X86_64_64, 0),
            (32, R_X86_64_64, 0),
            (128, R_X86_64_64, 0),
            (80, R_X86_64_NONE, 0),
        ],
        0,
    );
}

#[test]
fn increasing_relocation_offsets_do_not_imply_increasing_window_starts() {
    assert_eq!(
        windows(&[
            (32, R_X86_64_64, 0),
            (36, R_X86_64_TLSGD, 0),
            (128, R_X86_64_64, 0)
        ]),
        [(28, 52), (128, 136)]
    );
}
