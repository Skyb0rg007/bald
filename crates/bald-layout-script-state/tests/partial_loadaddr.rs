use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::LayoutEnv;
use bald_script_env::Env;
use bald_script_sections::Sections;
use bald_script_symbol_types::snapshots::SectionSnapshot;
use std::cell::Cell;

#[test]
fn only_lld_partial_loadaddr_reads_vma_across_expression_phases() {
    let output = OutputSection {
        mbind_node: 0,
        name: b".data".to_vec().into_boxed_slice(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 4,
        entsize: 0,
        addr: 0x500000,
        lma: Lma::new(0x800000),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    };
    for tls in [false, true] {
        let mut output = output.clone();
        if tls {
            output.flags |= bald_elf_types::SHF_TLS;
            output.sh_type = bald_elf_types::SHT_NOBITS;
        }
        let outputs = [output];
        let snapshots = [(
            b".data".to_vec(),
            SectionSnapshot::new(0x600000, 0x900000, 4),
        )]
        .into_iter()
        .collect();
        let mut empty = EmptySections::default();
        empty.listed.insert(b".empty".to_vec(), (0x400000, 1));
        empty.load_addresses.insert(b".empty".to_vec(), 0x700000);
        for (lld, default_precedes) in [(false, false), (true, false), (false, true)] {
            let mut sc = Sections::default();
            sc.lld = lld;
            sc.default_precedes = default_precedes;
            for relocatable in [false, true] {
                for placed in [false, true] {
                    let env = LayoutEnv {
                        relocatable,
                        sc: &sc,
                        assignment: None,
                        defined_at: None,
                        dot: 0,
                        dot_section: None,
                        syms: &Default::default(),
                        sym_sections: &Default::default(),
                        previous: None,
                        asserts: None,
                        body: &Default::default(),
                        outsecs: &outputs,
                        placed: &[placed],
                        regions: &[],
                        prev: &snapshots,
                        objsyms: &Default::default(),
                        relro_end: &Cell::new(None),
                        dataseg: &Cell::new(None),
                        headers_used: &std::cell::Cell::new(false),
                        prev_relro_len: None,
                        headers_size: 0,
                        page: 4096,
                        empty: &empty,
                    };
                    let vma = if placed { 0x500000 } else { 0x600000 };
                    let lma = if placed { 0x800000 } else { 0x900000 };
                    assert_eq!(
                        env.section_lma(b".data"),
                        Some(if !lld && relocatable && default_precedes && placed {
                            0
                        } else if lld && (relocatable || tls) {
                            vma
                        } else {
                            lma
                        })
                    );
                    assert_eq!(
                        env.section_lma(b".empty"),
                        Some(if lld && relocatable {
                            0x400000
                        } else {
                            0x700000
                        })
                    );
                    assert_eq!(env.section_lma(b".forward"), Some(0));
                }
            }
        }
    }
}
