use bald_elf_types::Arch;
use bald_output_patch_validate::patched_exec_ranges;

fn fixture(wide: bool, be: bool, machine: u16) -> Vec<u8> {
    let mut bytes = vec![0; 0x210];
    bytes[..7].copy_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        if wide { 2 } else { 1 },
        if be { 2 } else { 1 },
        1,
    ]);
    let mut put = |at: usize, width: usize, value: u64| {
        let value = if be {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        bytes[at..at + width].copy_from_slice(if be {
            &value[8 - width..]
        } else {
            &value[..width]
        });
    };
    put(18, 2, u64::from(machine));
    let (shoff, word, stride) = if wide { (64, 8, 64) } else { (52, 4, 40) };
    put(if wide { 40 } else { 32 }, word, shoff as u64);
    put(if wide { 58 } else { 46 }, 2, stride as u64);
    put(if wide { 60 } else { 48 }, 2, 2);
    let section = shoff + stride;
    put(section + 4, 4, 1);
    put(section + 8, word, 4);
    put(section + if wide { 24 } else { 16 }, word, 0x200);
    put(section + if wide { 32 } else { 20 }, word, 16);
    bytes
}

#[test]
fn ranges_use_original_file_offsets_for_each_width_and_byte_order() {
    for (wide, be, machine, arch) in [
        (false, false, 3, Arch::X86),
        (true, false, 62, Arch::X86_64),
        (true, true, 183, Arch::Aarch64Be),
        (true, false, 21, Arch::Ppc64),
    ] {
        let bytes = fixture(wide, be, machine);
        let (actual, ranges) = patched_exec_ranges(&bytes).unwrap();
        assert_eq!(actual, arch);
        assert_eq!(ranges, [(0x200, 0x210)]);
        for len in 0..bytes.len() {
            assert!(
                patched_exec_ranges(&bytes[..len]).is_err(),
                "truncation {len}"
            );
        }
        let mut invalid = bytes;
        invalid[if wide { 60 } else { 48 }..if wide { 62 } else { 50 }].fill(0xff);
        assert!(patched_exec_ranges(&invalid).is_err());
    }
}
