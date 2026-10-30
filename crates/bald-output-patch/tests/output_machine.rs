use bald_elf_types::Arch;
use bald_output_patch::{ElfHeaderLayout, write_elf_headers};

#[test]
fn generic_machine_header_preserves_relocation_architecture_shape() {
    for arch in [Arch::X86, Arch::X86_64, Arch::ArmBe, Arch::S390x] {
        for output_machine in [0, arch.e_machine()] {
            let mut bytes = vec![0; 256];
            let layout = ElfHeaderLayout {
                paged: true,
                arch,
                output_machine,
                osabi: 0,
                lld: false,
                pie: false,
                gnu_pie_executable: false,
                entry_addr: 0x1234,
                e_flags: 42,
                phnum: 0,
                spare_program_headers: 0,
                script_phdrs: Some(&[]),
                dynamic: None,
                base: 0,
                outsecs: &[],
                segments: &[],
                load_align: 0x1000,
                phdr: false,
                relro: None,
                gnu_property_sec: None,
                note_segments: &[],
                eh_hdr_sec: None,
                sframe_sec: None,
                tls: None,
                stack_exec: false,
                s390_pgste: false,
                gnu_stack: None,
            };
            write_elf_headers(&mut bytes, layout, 0, 0).unwrap();
            assert_eq!(bytes[4], if arch.is_32bit() { 1 } else { 2 });
            assert_eq!(bytes[5], if arch.big_endian() { 2 } else { 1 });
            let machine = [bytes[18], bytes[19]];
            assert_eq!(
                if arch.big_endian() {
                    u16::from_be_bytes(machine)
                } else {
                    u16::from_le_bytes(machine)
                },
                output_machine
            );
            assert_eq!(layout.arch, arch);
        }
    }
}
