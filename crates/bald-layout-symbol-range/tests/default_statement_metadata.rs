use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_layout_symbol_range::{default_statement_metadata, empty_tls_base, readonly_dot};

fn section(seed: usize, index: usize, len: usize) -> OutputSection {
    let flags = [
        0,
        SHF_ALLOC,
        SHF_ALLOC | SHF_WRITE,
        SHF_ALLOC | SHF_TLS,
        SHF_ALLOC | SHF_TLS | SHF_WRITE,
        SHF_TLS,
        SHF_WRITE,
        SHF_WRITE | SHF_TLS,
    ][(seed >> (index % 5)) & 7];
    let addr = 0x400000 + ((seed * 19 + index * 7) % 32) as u64 * 64;
    let mut output = OutputSection {
        mbind_node: 0,
        name: b".generated".as_slice().into(),
        flags,
        sh_type: SHT_PROGBITS,
        size: [0, 1, 64][(seed + index) % 3],
        align: 1,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        rank: [0, 12, 13, 14, 26, 27, 28, u16::MAX][(seed + index * 3) % 8],
        inputs: Default::default(),
        script_command: if seed & 1 == 0 { None } else { std::num::NonZeroU32::new(((len - index) % 4 + 1) as u32) },
        entsize: 0,
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    };
    match (seed + index) % 3 {
        0 => output.inputs.add_ordinary(),
        1 => output.inputs.set_boundary(true),
        _ => {}
    }
    output
}

#[test]
fn one_walk_matches_the_existing_queries_for_flags_ranks_hosts_and_real_tls() {
    let fallbacks = [0x900000, 0x800000];
    for seed in 0..1024 {
        let len = seed % 9;
        let mut outputs: Vec<_> = (0..len).map(|index| section(seed, index, len)).collect();
        for _ in 0..2 {
            for tls in [None, Some(0), Some(0x700000)] {
                let expected = (
                    [readonly_dot(&outputs, 27, fallbacks[0]), readonly_dot(&outputs, 13, fallbacks[1])],
                    tls.unwrap_or_else(|| empty_tls_base(&outputs)),
                );
                assert_eq!(default_statement_metadata(&outputs, fallbacks, tls), expected, "seed {seed}, TLS {tls:?}");
            }
            outputs.reverse();
        }
    }
}

#[test]
fn ineligible_readonly_ranges_do_not_evaluate_their_overflowing_end() {
    let mut outputs = [section(0, 0, 1), section(1, 0, 1)];
    for section in &mut outputs {
        section.addr = u64::MAX;
        section.size = 1;
    }
    outputs[0].flags = SHF_ALLOC;
    outputs[0].rank = 28;
    outputs[1].flags = SHF_ALLOC | SHF_WRITE;
    outputs[1].rank = 0;
    assert_eq!(default_statement_metadata(&outputs, [3, 7], Some(11)), ([3, 7], 11));
}
