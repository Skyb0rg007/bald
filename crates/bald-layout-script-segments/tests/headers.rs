use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{LldSegments, Paging, SegmentRules};
use bald_layout_script_segments::{SegmentPolicy, layout};

fn output(name: &[u8], addr: u64, flags: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.to_vec().into_boxed_slice(),
        flags,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 4,
        entsize: 0,
        addr,
        lma: Lma::new(addr),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn lld_headers_use_lowest_allocated_vma_instead_of_first_script_output() {
    for lld in [false, true] {
        for (data, size) in [
            (None, 4),
            (Some(0x400000), 4),
            (Some(0x4fff20), 4),
            (Some(0x600000), 4),
            (Some(0x400000), 0),
        ] {
            for required in [false, true] {
                for headerless in [false, true] {
                    for separate in [false, true] {
                        let mut outputs = vec![output(b".text", 0x500123, 6)];
                        if let Some(addr) = data {
                            let mut data = output(b".data", addr, 3);
                            data.size = size;
                            outputs.push(data);
                        }
                        let order: Vec<_> = (0..outputs.len())
                            .map(|i| OutputSectionId::from_u32(i as u32))
                            .collect();
                        let mut script = bald_script_sections::Sections::default();
                        script.lld = lld;
                        let laid = layout(
                            &mut outputs,
                            &order,
                            120,
                            0x400000,
                            SegmentPolicy {
                                anchors: &[],
                                physical: &[],
                                headerless,
                                page: 4096,
                                rules: SegmentRules {
                                    separate_code: separate,
                                    lld: LldSegments::when(lld, separate, None),
                                    paging: Paging::Demand,
                                },
                                load_headers: required,
                                script: &script,
                                regions: &[],
                                assigned_regions: &[],
                                relro_padding: None,
                            },
                        )
                        .unwrap();
                        let minimum = if lld || size != 0 {
                            data.unwrap_or(0x500123).min(0x500123)
                        } else {
                            0x500123
                        };
                        // GNU sorts by physical address; its first section is the minimum too.
                        let mapped = !headerless && (minimum & 4095 >= 120 || required);
                        let headers = laid.segments.iter().find(|seg| seg.offset == 0);
                        assert_eq!(
                            headers.is_some(),
                            mapped,
                            "lld={lld} data={data:?} required={required} headerless={headerless} separate={separate}"
                        );
                        if lld && let Some(headers) = headers {
                            assert_eq!(headers.vaddr, (minimum - 120) & !4095);
                            assert_eq!(headers.paddr, headers.vaddr);
                        }
                        for out in outputs.iter().filter(|out| out.size != 0) {
                            let segment = laid
                                .segments
                                .iter()
                                .find(|seg| {
                                    seg.vaddr <= out.addr
                                        && out.addr + out.size <= seg.vaddr + seg.memsz
                                        && seg.offset <= out.offset.get()
                                        && out.offset.get() + out.size <= seg.offset + seg.filesz
                                })
                                .unwrap();
                            assert_eq!(out.addr - segment.vaddr, out.offset.get() - segment.offset);
                            assert_eq!(out.offset.get() & 4095, out.addr & 4095);
                            let permissions = if out.name.as_ref() == b".text" { 5 } else { 6 };
                            assert_eq!(segment.flags & permissions, permissions);
                            if lld {
                                assert_eq!(segment.flags, permissions);
                            }
                        }
                    }
                }
            }
        }
    }
}
