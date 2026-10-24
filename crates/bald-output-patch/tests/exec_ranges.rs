use bald_elf_abi::Ehdr;
use bald_elf_abi::Shdr;
use bald_elf_types::SHF_EXECINSTR;
use bald_elf_types::{Arch, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT};
use bald_layout_placement::EHDR_SIZE;
use bald_output_patch_validate::patched_exec_ranges;
use bytemuck::Zeroable;

fn output_with_section(section: Shdr) -> Vec<u8> {
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    let header = Ehdr {
        e_ident: ident,
        e_machine: Arch::X86_64.e_machine(),
        e_shoff: EHDR_SIZE,
        e_ehsize: u16::try_from(EHDR_SIZE).expect("ELF header size fits u16"),
        e_shentsize: u16::try_from(std::mem::size_of::<Shdr>())
            .expect("section-header size fits u16"),
        e_shnum: 1,
        ..Ehdr::zeroed()
    };
    let mut output = vec![0u8; 512];
    let section_start = usize::try_from(EHDR_SIZE).expect("ELF header size fits usize");
    output[..section_start].copy_from_slice(bytemuck::bytes_of(&header));
    output[section_start..section_start + std::mem::size_of::<Shdr>()]
        .copy_from_slice(bytemuck::bytes_of(&section));
    output
}

#[test]
fn reads_executable_ranges_from_valid_output() {
    let section = Shdr {
        sh_flags: SHF_EXECINSTR,
        sh_offset: 256,
        sh_size: 32,
        ..Shdr::zeroed()
    };
    let (arch, ranges) = patched_exec_ranges(&output_with_section(section)).unwrap();
    assert_eq!(arch, Arch::X86_64);
    assert_eq!(ranges, [(256, 288)]);
}

#[test]
fn reads_extended_section_count_from_section_zero() {
    let section = Shdr {
        sh_flags: SHF_EXECINSTR,
        sh_offset: 256,
        sh_size: 32,
        ..Shdr::zeroed()
    };
    let mut output = output_with_section(section);
    let section_start = usize::try_from(EHDR_SIZE).unwrap();
    let mut header: Ehdr = bytemuck::pod_read_unaligned(&output[..section_start]);
    header.e_shnum = 0;
    output[..section_start].copy_from_slice(bytemuck::bytes_of(&header));
    let zero = Shdr {
        sh_size: 2,
        ..Shdr::zeroed()
    };
    let section_size = std::mem::size_of::<Shdr>();
    output[section_start..section_start + section_size].copy_from_slice(bytemuck::bytes_of(&zero));
    output[section_start + section_size..section_start + section_size * 2]
        .copy_from_slice(bytemuck::bytes_of(&section));

    let (_, ranges) = patched_exec_ranges(&output).unwrap();
    assert_eq!(ranges, [(256, 288)]);
}

#[test]
fn rejects_malformed_output_metadata() {
    assert!(patched_exec_ranges(&[]).is_err());

    let section = Shdr {
        sh_flags: SHF_EXECINSTR,
        sh_offset: 500,
        sh_size: 32,
        ..Shdr::zeroed()
    };
    assert!(patched_exec_ranges(&output_with_section(section)).is_err());
}
