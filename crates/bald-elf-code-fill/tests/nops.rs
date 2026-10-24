use bald_elf_code_fill::code_fill_for;
use bald_elf_types::Arch;

#[test]
fn gnu_nops_match_original_sequence_for_every_tail_and_alignment() {
    let nops: [&[u8]; 10] = [
        &[0x90],
        &[0x66, 0x90],
        &[0x0f, 0x1f, 0x00],
        &[0x0f, 0x1f, 0x40, 0x00],
        &[0x0f, 0x1f, 0x44, 0x00, 0x00],
        &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
        &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    for arch in [Arch::X86_64, Arch::X86] {
        for size in (0..256).chain(4090..4110).chain(65530..65550) {
            let mut expected = Vec::new();
            while expected.len() < size {
                expected.extend_from_slice(nops[(size - expected.len()).min(10) - 1]);
            }
            for at in 0..16 {
                let mut actual = vec![0xa5; size + 2];
                code_fill_for(arch, false, &mut actual[1..size + 1], at);
                assert_eq!(&actual[1..size + 1], expected);
                assert_eq!((actual[0], actual[size + 1]), (0xa5, 0xa5));
                code_fill_for(arch, true, &mut actual[1..size + 1], at);
                assert!(actual[1..size + 1].iter().all(|&byte| byte == 0xcc));
                assert_eq!((actual[0], actual[size + 1]), (0xa5, 0xa5));
            }
        }
    }
}
