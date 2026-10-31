use bald_elf_types::R_386_TLS_GOTIE;
use bald_output_apply_i386::{ApplyInput, apply};

#[test]
fn initial_exec_rewrites_preserve_destination_and_operation() {
    for (opcode, immediate, group) in [(0x8b, 0xc7, 0), (0x03, 0x81, 0), (0x2b, 0x81, 5)] {
        for register in 0..8 {
            let mut bytes = [opcode, 0x83 | register << 3, 0, 0, 0, 0];
            assert!(bald_elf_i386::ie_relaxable(&bytes, 2, R_386_TLS_GOTIE));
            apply(
                &mut bytes,
                ApplyInput {
                    offset: 2,
                    rtype: R_386_TLS_GOTIE,
                    symbol: 0x10,
                    addend: 0,
                    place: 0,
                    thread_pointer: 0x14,
                    tls_base: 0,
                    got: 0,
                    got_slot: None,
                    relax_desc: false,
                    lld: false,
                },
                &|message| anyhow::anyhow!("{message}"),
            )
            .unwrap();
            assert_eq!(
                bytes,
                [
                    immediate,
                    0xc0 | group << 3 | register,
                    0xfc,
                    0xff,
                    0xff,
                    0xff
                ]
            );
        }
    }
}
