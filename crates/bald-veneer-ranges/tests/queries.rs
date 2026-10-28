use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_veneer_ranges::AllocatedRanges;

fn section(addr: u64, size: u64, flags: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: Box::default(),
        flags,
        addr,
        size,
        sh_type: 1,
        align: 1,
        entsize: 0,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_command: None,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn constructor_queries_match_naive_counts_in_arbitrary_section_order() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for count in [0, 1, 2, 8, 32, 127] {
        let mut sections: Vec<_> = (0..count)
            .map(|i| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                section(
                    state % 256,
                    (state >> 8) % 64,
                    if i % 7 == 0 { 0 } else { SHF_ALLOC },
                )
            })
            .collect();
        sections.extend([
            section(0, 0, SHF_ALLOC),
            section(0, 8, SHF_ALLOC),
            section(256, 16, SHF_ALLOC),
            section(272, 16, SHF_ALLOC),
            section(512, 64, SHF_ALLOC),
            section(528, 16, SHF_ALLOC),
            section(640, 32, SHF_ALLOC),
            section(640, 32, SHF_ALLOC),
            section(u64::MAX - 16, 32, SHF_ALLOC),
            section(u64::MAX, 8, SHF_ALLOC),
            section(900, 20, 0),
        ]);
        for _ in 0..3 {
            let index = AllocatedRanges::new(&sections);
            for (i, source) in sections.iter().enumerate() {
                let end = source.addr.saturating_add(source.size);
                for target in [
                    0,
                    source.addr.saturating_sub(1),
                    source.addr,
                    source.addr.saturating_add(source.size / 2),
                    end.saturating_sub(1),
                    end,
                    u64::MAX,
                ] {
                    let contains = |s: &OutputSection| {
                        s.flags & SHF_ALLOC != 0
                            && s.addr <= target
                            && target < s.addr.saturating_add(s.size)
                    };
                    let expected = (contains(source)
                        && sections.iter().filter(|s| contains(s)).count() == 1)
                        .then(|| target - source.addr);
                    assert_eq!(
                        index.local_target_offset(
                            OutputSectionId::from_usize_unchecked(i),
                            source,
                            target
                        ),
                        expected,
                        "count={count} source={i} target={target:#x}"
                    );
                }
            }
            sections.reverse();
            sections.rotate_left(3);
        }
    }
}
