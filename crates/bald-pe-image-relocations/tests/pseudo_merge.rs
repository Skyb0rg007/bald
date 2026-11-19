use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32, IMAGE_REL_ARM64_ADDR32,
};
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_image_relocations::pseudo_reloc;
use bald_pe_incr_pseudo_state::View;
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{OutSec, PeOptions, Placement};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;

fn fixture() -> Prepared<'static> {
    let mut p = Prepared {
        script_outputs: Vec::new(),
        deferred_merges: Default::default(),
        merged: Default::default(),
        original_sizes: Default::default(),
        warnings: Default::default(),
        runtime_pseudo_reloc: None,
        edata_offset: 0,
        script_reloc: None,
        comdats: Default::default(),
        gnu_ld: false,
        demangle: true,
        file_align: Default::default(),
        sect_align: Default::default(),
        arm64: Default::default(),
        i386: Default::default(),
        fixed: false,
        thunk_size: Default::default(),
        thunk_offsets: Default::default(),
        outsecs: Default::default(),
        out_index: Default::default(),
        placements: Default::default(),
        traditional_import: None,
        directive_aliases: Default::default(),
        alternate_by_source: Default::default(),
        weak_aliases: Default::default(),
        local_weak: Default::default(),
        coff_weak_by_source: Default::default(),
        one_hop_alternates: Default::default(),
        ctor_list_out: None,
        dtor_list_out: None,
        common_place: Default::default(),
        common_out: None,
        common_spans: Default::default(),
        forced_symbols: Default::default(),
        forced_imports: Default::default(),
        thunk_syms: Default::default(),
        idata_plan: bald_pe_import::plan(&[], 8).unwrap(),
        delay_plan: bald_pe_import::delay::plan(&[], false, false).unwrap(),
        delay_layout: None,
        idata_section: None,
        export_requests: Default::default(),
        dropped_exports: Default::default(),
        edata_plan: None,
        thunk_base: Default::default(),
        text_idx: None,
        edata_idx: None,
        debug_plan: None,
        arm64_range_thunks: Default::default(),
        order: Default::default(),
        reserves: Default::default(),
    };
    let source = OutputSectionId::from_usize_unchecked(0);
    let target = OutputSectionId::from_usize_unchecked(1);
    for (name, align, size) in [(b".data".as_slice(), 64, 76), (b".rdata".as_slice(), 8, 24)] {
        let id = OutputSectionId::from_usize_unchecked(p.outsecs.len());
        p.out_index.insert(name, id);
        p.outsecs.push(OutSec {
            name: name.to_vec(),
            chars: 0xc0000040,
            align,
            size,
            rva: 0,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        });
        p.order.push(id);
    }
    p.deferred_merges = vec![(b".data", b".rdata")];
    p.placements = vec![vec![
        Placement { out: source, off: 0, ..Default::default() },
        Placement { out: source, off: 64, ..Default::default() },
    ]];
    p.comdats = vec![vec![None, None]];
    assert_eq!(target.index(), 1);
    p
}

fn object(machine: u16, kind: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 20 + 2 * 40];
    bytes[..2].copy_from_slice(&machine.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    for (index, (name, chars)) in [(b".data$A\0", 0xc0300040u32), (b".data$B\0", 0xc0700040)].into_iter().enumerate() {
        let header = 20 + index * 40;
        bytes[header..header + 8].copy_from_slice(name);
        bytes[header + 16..header + 20].copy_from_slice(&12u32.to_le_bytes());
        let raw = bytes.len() as u32;
        bytes[header + 20..header + 24].copy_from_slice(&raw.to_le_bytes());
        bytes.resize(bytes.len() + 12, 0);
        let reloc = bytes.len() as u32;
        bytes[header + 24..header + 28].copy_from_slice(&reloc.to_le_bytes());
        bytes[header + 32..header + 34].copy_from_slice(&1u16.to_le_bytes());
        bytes[header + 36..header + 40].copy_from_slice(&chars.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&kind.to_le_bytes());
    }
    let symbols = bytes.len() as u32;
    bytes[8..12].copy_from_slice(&symbols.to_le_bytes());
    bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(b"values\0\0");
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&[2, 0]);
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes
}

#[test]
fn runtime_table_and_snapshot_follow_individually_repacked_native_contributions() {
    for (machine, kind) in
        [(IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32), (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32)]
    {
        let bytes = object(machine, kind);
        let objects = [CoffObject::parse("mixed.obj", &bytes).unwrap()];
        let mut prepared = fixture();
        prepared.arm64 = machine == IMAGE_FILE_MACHINE_ARM64;
        let options = PeOptions {
            auto_import: true,
            auto_import_symbols: vec![b"values".to_vec()],
            runtime_relocator_known: true,
            ..Default::default()
        };
        let table = pseudo_reloc::reserve(&objects, &mut prepared, &options, true).unwrap();
        // The runtime table makes the destination 60 bytes long. Its first
        // 4-byte native source then lands at 60, and its 64-byte sibling at 128.
        assert_eq!(prepared.outsecs[1].size, 60);
        bald_pe_directory_merge::apply_objects(&mut prepared, &[], &objects, 32).unwrap();
        assert_eq!(
            prepared.placements[0].iter().map(|p| (p.out.index(), p.off)).collect::<Vec<_>>(),
            [(1, 60), (1, 128)]
        );
        assert_eq!(prepared.merged[0].unwrap().offset, 0);
        prepared.outsecs[1].rva = 0x2000;
        bald_pe_directory_merge::place_virtual(&mut prepared).unwrap();
        let symbols = Symbols {
            absolutes: Default::default(),
            unresolved: Default::default(),
            definitions: NameMap::from_groups(&[], |_, _| {}),
            local_rvas: vec![],
            public_sources: None,
            local_import_publics: vec![],
            alias_publics: vec![],
            warnings: vec![],
        };
        let imports = ImportAddresses {
            idata_rva: 0x3000,
            slots: [(b"values".to_vec().into(), 0x3080)].into_iter().collect(),
            thunks: Default::default(),
        };
        let mut image = vec![0u8; prepared.outsecs[1].size as usize];
        table.write(&mut image, &prepared, &symbols, &imports).unwrap();
        let records: Vec<_> = image[36..60]
            .as_chunks::<12>()
            .0
            .iter()
            .map(|row| {
                std::array::from_fn::<_, 3, _>(|i| u32::from_le_bytes(row[4 * i..4 * i + 4].try_into().unwrap()))
            })
            .collect();
        assert_eq!(records, [[0x3080, 0x2044, 32], [0x3080, 0x2088, 32]]);
        let encoded = table.snapshot(&prepared, Some(15)).unwrap().unwrap();
        let ledger = View::parse(&encoded).unwrap();
        let rows = ledger.sites(0).unwrap();
        assert_eq!(
            rows.iter().map(|row| (row.offset, row.rva, row.ordinal)).collect::<Vec<_>>(),
            [(8, 0x2044, 0), (8, 0x2088, 1)]
        );
        assert_eq!(ledger.table.rva, 0x2018);
    }
}
