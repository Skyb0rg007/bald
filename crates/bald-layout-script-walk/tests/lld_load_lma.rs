use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_script_sections::Command;
use std::num::NonZeroU32;

#[test]
fn declared_loads_use_first_member_lma_independently_of_phdr_at() {
    for (lld, phdrs, first_at, probe_at, tail_at, probe_flags, tail_align, tail_address, expected) in [
        (
            false,
            "PHDRS { a PT_LOAD; }",
            "",
            "AT(0x800000)",
            "AT(0x900000)",
            2,
            1,
            0x600000,
            [0x400000, 0x800000, 0x900000],
        ),
        (true, "", "", "AT(0x800000)", "AT(0x900000)", 2, 1, 0x600000, [0x400000, 0x800000, 0x900000]),
        (
            true,
            "PHDRS { a PT_LOAD; }",
            "",
            "AT(0x800000)",
            "AT(0x900000)",
            2,
            1,
            0x600000,
            [0x400000, 0x500000, 0x600000],
        ),
        (true, "PHDRS { a PT_LOAD AT(0x900000); }", "", "", "", 2, 1, 0x600000, [0x400000, 0x500000, 0x600000]),
        (
            true,
            "PHDRS { a PT_LOAD AT(0x900000); }",
            "AT(0x700000)",
            "AT(0x800000)",
            "AT(0x900000)",
            2,
            1,
            0x600000,
            [0x700000, 0x800000, 0x900000],
        ),
        (false, "", "", "AT>rom", "AT>rom", 2, 1, 0x600000, [0x400000, 0x800000, 0x800001]),
        (
            true,
            "",
            "",
            "AT>rom",
            "AT>rom",
            // Pinned LLD 23 keeps the VMA/LMA delta within one load region;
            // GNU's preceding case advances that region by section size.
            2,
            1,
            0x600000,
            [0x400000, 0x800000, 0x900000],
        ),
        (true, "", "AT>rom", "AT>other", "AT>rom", 2, 1, 0x600000, [0x800000, 0x1000000, 0x80000c]),
        (true, "", "AT>rom", "AT(0x1000000)", "AT>rom", 2, 1, 0x600000, [0x800000, 0x1000000, 0x80000c]),
        (true, "", "AT>rom", "NONALLOC", "AT>rom", 2, 1, 0x600000, [0x800000, 0, 0x80000c]),
        // A permission transition starts a new implicit LOAD and consumes the
        // AT> cursor, even when consecutive outputs use the same pair of regions.
        (true, "", "AT>rom", "AT>rom", "AT>rom", 6, 8, 0x600000, [0x800000, 0x80000c, 0x800010]),
        (true, "", "AT>rom", "AT>rom", "AT>rom", 6, 4096, 0x600000, [0x800000, 0x80000c, 0x801000]),
        (true, "", "AT>rom", "AT>rom", "AT>rom", 6, 8, 0x600020, [0x800000, 0x80000c, 0x800010]),
    ] {
        let tag = if phdrs.is_empty() { "" } else { ":a" };
        let clauses: Vec<_> = [first_at, probe_at, tail_at]
            .iter()
            .map(|at| {
                if *at == "NONALLOC" {
                    ("", "")
                } else if at.starts_with("AT>") {
                    ("", *at)
                } else {
                    (*at, "")
                }
            })
            .collect();
        let mut source = format!(
            "{phdrs} MEMORY {{ ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x4000000 rom : ORIGIN = 0x800000, LENGTH = 0x4000000 other : ORIGIN = 0x1000000, LENGTH = 0x4000000 }} SECTIONS {{ "
        );
        for (index, (name, address)) in
            [(".text", 0x400000), (".probe", 0x500000), (".tail", tail_address)].iter().enumerate()
        {
            let (header, trailer) = clauses[index];
            source.push_str(&format!(
                "{name} {address:#x} : {header} {{ *({name}) }} >ram {trailer} {} ",
                if index == 0 { tag } else { "" }
            ));
        }
        source.push_str("} check = LOADADDR(.probe);");
        let sections = bald_script_parse::parse_linking_for(&source, None, false, lld).unwrap().sections.unwrap();
        let mut outputs: Vec<_> = [(b".text".as_slice(), 12), (b".probe".as_slice(), 1), (b".tail".as_slice(), 1)]
            .into_iter()
            .map(|(name, size)| {
                let command = sections
                    .commands()
                    .iter()
                    .position(|command| matches!(command, Command::Output(section) if section.name == name))
                    .unwrap();
                OutputSection {
                    mbind_node: 0,
                    name: name.to_vec().into_boxed_slice(),
                    flags: if name == b".probe" { if probe_at == "NONALLOC" { 0 } else { probe_flags } } else { 2 },
                    sh_type: 1,
                    script_command: NonZeroU32::new(command as u32 + 1),
                    align: if name == b".tail" { tail_align } else { 1 },
                    size,
                    entsize: 0,
                    addr: 0,
                    lma: Lma::new(0),
                    offset: FileOffset::new(0),
                    rank: 0,
                    inputs: bald_output_section_bits::HostedInputs::ORDINARY,
                    script_name_primary: true,
                    backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
                    script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
                }
            })
            .collect();
        let (result, _) = bald_layout_script_walk::one_pass(
            &mut outputs,
            &mut [],
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
                reuse: None,
                layout: ScriptLayoutInputs {
                    by_command: &[],
                    early_defined: None,
                    sections: &sections,
                    order: &[OutputSectionId::from_u32(0), OutputSectionId::from_u32(1), OutputSectionId::from_u32(2)],
                    script_dots: &[],
                    object_symbols: &Default::default(),
                    provided_symbols: &Default::default(),
                    base: 0x400000,
                    page: 4096,
                    segments: bald_layout_placement::SegmentRules {
                        separate_code: false,
                        lld: bald_layout_placement::LldSegments::when(true, true, None),
                        paging: bald_layout_placement::Paging::Demand,
                    },
                    headerless: false,
                    load_headers: false,
                    always_made: &[],
                },
                plans: &[],
                anchors: &[0, 0, 0],
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 64,
                assign_addresses: true,
                relocatable: false,
                lld,
                injected_tails: &[],
                linker_made: &[],
            },
            bald_elf_types::Arch::X86_64,
        )
        .unwrap();
        assert_eq!(outputs.iter().map(|output| output.lma.get()).collect::<Vec<_>>(), expected, "{source}, lld={lld}");
        assert_eq!(result.symbols.get(b"check".as_slice()), Some(&expected[1]));
    }
}
