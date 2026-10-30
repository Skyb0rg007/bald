use bald_elf_types::{Arch, R_X86_64_64};
use bald_input_fingerprint::relocation_windows;

fn records(offsets: &[usize]) -> Vec<u8> {
    offsets
        .iter()
        .flat_map(|&offset| [offset as u64, u64::from(R_X86_64_64), 0])
        .flat_map(u64::to_le_bytes)
        .collect()
}

#[test]
fn dense_tables_keep_a_small_buffer_and_fragmented_tables_preserve_every_gap() {
    for count in [0, 1, 7, 8, 9, 16, 513, 4096] {
        for stride in [8, 9, 16] {
            let offsets: Vec<_> = (0..count).map(|i| i * stride).collect();
            let table = records(&offsets);
            let len = count * stride;
            let windows = relocation_windows(Arch::X86_64, &table, len, true).unwrap();
            let expected: Vec<_> = if stride == 8 && count != 0 {
                vec![(0, len)]
            } else {
                offsets.iter().map(|&at| (at, at + 8)).collect()
            };
            assert_eq!(windows, expected, "count={count}, stride={stride}");
            if stride == 8 {
                assert!(windows.capacity() <= 8);
            }
            let mut reversed = offsets;
            reversed.reverse();
            let backward =
                relocation_windows(Arch::X86_64, &records(&reversed), len, true).unwrap();
            assert_eq!(
                backward, expected,
                "reversed count={count}, stride={stride}"
            );
            assert!(backward.capacity() >= backward.len());
        }
    }
}

#[test]
fn an_early_dense_run_can_fragment_late_without_truncating_the_union() {
    let mut offsets: Vec<_> = (0..256).map(|i| i * 8).collect();
    offsets.extend((0..257).map(|i| 4096 + i * 16));
    let mut expected = vec![(0, 2048)];
    expected.extend((0..257).map(|i| (4096 + i * 16, 4104 + i * 16)));
    let windows = relocation_windows(Arch::X86_64, &records(&offsets), 8192 + 8, true).unwrap();
    assert_eq!(windows, expected);
}
