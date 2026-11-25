//! Prepared PE write-state fixtures for crate-level tests and benchmarks.
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;

/// Prepared state with no sections, placements, imports, exports or merges.
pub fn empty_prepared() -> Prepared<'static> {
    Prepared {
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
        demangle: false,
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
    }
}

/// Four 64-byte sections (`.pdata`, `middle`, `.rdata`, `.text`) with `count`
/// placements spread across them in rows of 32, every seventh dropped, and
/// deferred merges in one of the `shape`s `none`, `missing`, `single`,
/// `chain` or `fan`.
pub fn merge_fixture(count: usize, shape: &str) -> Prepared<'static> {
    let mut p = empty_prepared();
    for name in [b".pdata".as_slice(), b"middle", b".rdata", b".text"] {
        let id = OutputSectionId::from_usize_unchecked(p.outsecs.len());
        p.out_index.insert(name, id);
        p.outsecs.push(OutSec {
            name: name.to_vec(),
            chars: 0x40000040,
            align: 16,
            size: 64,
            rva: 0,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        });
    }
    p.deferred_merges = match shape {
        "none" => vec![],
        "missing" => vec![(b"absent", b".rdata")],
        "single" => vec![(b".pdata", b".rdata")],
        "chain" => vec![(b".pdata", b"middle"), (b"middle", b".rdata"), (b".rdata", b".text")],
        "fan" => vec![(b".pdata", b".text"), (b"middle", b".text"), (b".rdata", b".text")],
        _ => panic!("unknown shape"),
    };
    p.placements = (0..count.div_ceil(32))
        .map(|o| {
            (0..32.min(count - o * 32))
                .map(|i| Placement {
                    out: OutputSectionId::from_usize_unchecked((o * 32 + i) % 4),
                    off: (i % 4) as u64,
                    dropped: i % 7 == 0,
                    ..Default::default()
                })
                .collect()
        })
        .collect();
    p
}
