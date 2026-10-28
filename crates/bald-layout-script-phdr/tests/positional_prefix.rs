use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::Phdr;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_phdr::apply_at_padding;

fn output(name: &[u8], address: u64, lma: u64, offset: u64, command: Option<u32>) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.to_vec().into_boxed_slice(),
        flags: if name == b".text" { 6 } else { 3 },
        sh_type: 1,
        script_command: command.and_then(std::num::NonZeroU32::new),
        align: 1,
        size: if name == b".text" { 43 } else { 1 },
        entsize: 0,
        addr: address,
        lma: Lma::new(lma),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn physical_prefix_rebase_retains_logical_queries_and_default_rodata_offsets() {
    let mut script = bald_script_parse::parse_linking_for(
        "PHDRS { a PT_LOAD AT(0x900000) FLAGS(5); } SECTIONS {
          .text : { *(.text) } :a .probe : { *(.probe) } .tail : { *(.tail) }
        }",
        None,
        false,
        false,
    )
    .unwrap()
    .sections
    .unwrap();
    script.default_precedes = true;
    for rodata in [false, true] {
        let mut sections = vec![output(b".text", 0x400000, 0x400000, 4096, None)];
        if rodata {
            sections.push(output(b".rodata", 0x401000, 0x401000, 8192, None));
        }
        sections.extend([
            output(b".probe", 0x500000, 0xa00000, 0x601000, Some(2)),
            output(b".tail", 0x600000, 0xb00000, 0x701000, Some(3)),
        ]);
        let order = (0..sections.len())
            .map(OutputSectionId::from_usize_unchecked)
            .collect::<Vec<_>>();
        let mut headers = [Phdr {
            p_type: 1,
            p_flags: 5,
            p_offset: 4096,
            p_vaddr: 0x400000,
            p_paddr: 0x900000,
            p_filesz: 0x700001,
            p_memsz: 0x700001,
            p_align: 4096,
        }];
        let mut file_end = 0x701001;
        apply_at_padding(
            &script,
            &mut sections,
            &order,
            &[],
            &mut headers,
            &mut file_end,
        )
        .unwrap();
        assert_eq!(sections[0].offset, FileOffset::new(4096));
        assert_eq!(sections[0].lma, Lma::new(0x400000));
        if rodata {
            assert_eq!(
                (sections[1].offset.get(), sections[1].lma.get()),
                (8192, 0x401000)
            );
        }
        let probe = sections.len() - 2;
        assert_eq!(
            (sections[probe].offset.get(), sections[probe].lma.get()),
            (0x101000, 0xa00000)
        );
        assert_eq!(
            (
                sections[probe + 1].offset.get(),
                sections[probe + 1].lma.get()
            ),
            (0x201000, 0xb00000)
        );
        assert_eq!(
            (headers[0].p_filesz, headers[0].p_memsz),
            (0x200001, 0x200001)
        );
        assert_eq!(file_end, 0x201001);
    }
}
