use bald_address_domains::{FileOffset, Lma};
use bald_elf_abi::Sym;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_TLS, SHF_WRITE, SHN_ABS, SHT_NOBITS, SHT_PROGBITS, STT_TLS};
use bald_input_name::NameHashContext;
use bald_layout_assign_symbols::prep::{GlobalPrep, GlobalPrepRequest, prepare_globals};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::TlsInfo;
use bald_resolve_types::{RejectedSymbols, Resolution};

fn empty_tls(addr: u64, kind: u32) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: b".empty.tls".as_slice().into(),
        flags: SHF_ALLOC | SHF_WRITE | SHF_TLS,
        sh_type: kind,
        size: 0,
        align: 1,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_command: None,
        entsize: 0,
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

fn prepare(outputs: &[OutputSection], order: &[OutputSectionId], lld: bool, tls: Option<TlsInfo>) -> GlobalPrep {
    let keys = NameHashContext::default();
    keys.install(&[0; bald_input_name::NH_KEY_WORDS]);
    let mut resolution = Resolution {
        lld_symbol_ranks: Vec::new(),
        name_hash_keys: keys.keys(),
        globals: Vec::new(),
        file_globals: Vec::new(),
        shards: Vec::new(),
        start_stop_defined: Vec::new(),
        start_stop_renamed: Vec::new(),
        linker_aliases: Vec::new(),
        defsym_aliases: Vec::new(),
        has_common: false,
        undefined: Vec::new(),
        undefined_tail: 0,
        positional_history: Vec::new(),
        strong_dynamic_references: Vec::new(),
        absolute_assigned: Vec::new(),
        fixed_assigned: Vec::new(),
        moving_absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        rejected_symbols: RejectedSymbols::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: Default::default(),
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: None,
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        gc_parents: None,
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
    };
    prepare_globals(GlobalPrepRequest {
        crossrefs: false,
        script: None,
        vaddr: 0x900000,
        base: 0x400000,
        headers_end: 0x400100,
        outsecs: outputs,
        by_name: &Default::default(),
        arch: Arch::X86_64,
        relax_gp: false,
        shared: false,
        strip_all: false,
        emit_relocs: false,
        resolution: &mut resolution,
        dyn_info: &mut None,
        common_sec: None,
        tls_common_sec: None,
        common_sec_base: None,
        common_offsets: &[],
        order,
        tls,
        script_gp: None,
        incremental_recording: false,
        pac_iplt: false,
        lld,
        ldata_segment: None,
        bss_placed: false,
        data_cursor_placed: false,
        empty_text_cursor: None,
        empty_rodata_cursor: None,
        empty_data_cursor: Default::default(),
        empty_data_alignment: 4096,
        empty_data_skew: false,
        relro_range: (0, 0),
    })
}

#[test]
fn omitted_empty_tls_symbols_use_the_first_description_even_without_a_tls_header() {
    for (kind, boundary_only) in [(SHT_PROGBITS, false), (SHT_NOBITS, false), (SHT_PROGBITS, true), (SHT_NOBITS, true)]
    {
        let mut outputs = [empty_tls(0x400000, kind), empty_tls(0x500000, kind)];
        if boundary_only {
            for output in &mut outputs {
                output.inputs = bald_output_section_bits::HostedInputs::NONE;
                output.inputs.set_boundary(true);
            }
        }
        for order in [[0, 1], [1, 0]] {
            for (position, &id) in order.iter().enumerate() {
                outputs[id as usize].script_command = std::num::NonZeroU32::new(position as u32 + 1);
            }
            let prep = prepare(&outputs, &[], false, None);
            let base = outputs[order[0] as usize].addr;
            assert_eq!(prep.tls_vaddr, base);
            for shndx in [1, SHN_ABS] {
                let symbol =
                    Sym { st_name: 0, st_info: STT_TLS, st_other: 0, st_shndx: shndx, st_value: 0, st_size: 0 };
                for output in &outputs {
                    let value = output.addr + 7;
                    // Absolute TLS symbols already carry a module-relative offset.
                    let expected = if shndx == SHN_ABS { value } else { value.wrapping_sub(base) };
                    assert_eq!(prep.tls_offset(&symbol, value, "input").unwrap(), expected);
                    assert_eq!(prep.local_tls_offset(&symbol, value, 0), expected);
                }
            }
            prep.check_local_tls(|_| "input").unwrap();
        }
    }
}

#[test]
fn real_tls_segments_and_lld_missing_segment_rules_keep_their_existing_base() {
    let outputs = [empty_tls(0x400000, SHT_PROGBITS)];
    let order = [OutputSectionId::from_u32(0)];
    let tls = TlsInfo { vaddr: 0x700000, paddr: 0x700000, offset: 0, filesz: 8, memsz: 8, align: 8 };
    for lld in [false, true] {
        assert_eq!(prepare(&outputs, &order, lld, Some(tls)).tls_vaddr, tls.vaddr);
    }
    let prep = prepare(&outputs, &order, true, None);
    let mut symbol = Sym { st_name: 0, st_info: STT_TLS, st_other: 0, st_shndx: SHN_ABS, st_value: 0, st_size: 0 };
    assert_eq!(prep.tls_offset(&symbol, 0x400007, "input").unwrap(), 0x400007);
    symbol.st_shndx = 1;
    assert!(prep.tls_offset(&symbol, 0x400007, "input").is_err());
}
