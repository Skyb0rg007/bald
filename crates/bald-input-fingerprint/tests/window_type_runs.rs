use bald_elf_types::{
    Arch, R_X86_64_32, R_X86_64_64, R_X86_64_NONE, R_X86_64_SIZE64, R_X86_64_TLSGD,
};
use bald_elf_x86_64::patch_window;
use bald_input_fingerprint::relocation_windows;

#[test]
fn a_late_type_change_keeps_the_full_prefix_and_checks_each_offset() {
    for kind in [
        R_X86_64_32,
        R_X86_64_64,
        R_X86_64_NONE,
        R_X86_64_SIZE64,
        R_X86_64_TLSGD,
        u32::MAX,
    ] {
        for at in [0, 9, 8192, 16384, usize::MAX] {
            let mut records: Vec<_> = (0..513).map(|i| (i * 16, R_X86_64_64)).collect();
            records.extend([(at, kind), (24, R_X86_64_64), (48, R_X86_64_NONE)]);
            let mut protected = vec![false; 16384];
            for &(offset, rtype) in &records {
                if let Some((start, end)) = patch_window(rtype, offset, protected.len()) {
                    protected[start..end].fill(true);
                }
            }
            let mut expected = Vec::new();
            let mut start = None;
            for (at, keep) in protected.into_iter().chain([false]).enumerate() {
                match (start, keep) {
                    (None, true) => start = Some(at),
                    (Some(from), false) => {
                        expected.push((from, at));
                        start = None;
                    }
                    _ => {}
                }
            }
            let bytes: Vec<_> = records
                .into_iter()
                .flat_map(|(offset, rtype)| [offset as u64, u64::from(rtype), u64::MAX])
                .flat_map(u64::to_le_bytes)
                .collect();
            let mut actual = relocation_windows(Arch::X86_64, &bytes, 16384, true).unwrap();
            // Out-of-bounds fields are historically clipped to an empty window.
            actual.retain(|&(start, end)| start != end);
            assert_eq!(actual, expected, "kind={kind}, at={at}");
        }
    }
}
